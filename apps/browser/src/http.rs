// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The browser's bounded HTTP/1.1 protocol layer.
//!
//! This module owns the parts of HTTP that sit between the transport and the
//! reader: redirect resolution, the cookie jar, form bodies, conditional
//! requests, charset conversion and the gateway request/envelope format. It
//! is `no_std`, allocates nothing and puts every buffer size in a constant so
//! a hostile header cannot grow the app's memory.
//!
//! What is deliberately *not* here: HTML parsing and CSS layout. The reader
//! pipeline in `lib.rs` owns that, and this module hands it bytes in UTF-8.
//!
//! THE TRANSPORT CEILING, stated because it was stated nowhere else: this
//! browser speaks HTTP/1.1 over a TCP byte stream, optionally under TLS 1.3.
//! Nothing in this crate can issue, negotiate or parse HTTP/2 or HTTP/3, and
//! the TLS client offers no ALPN extension at all -- see
//! `sdk/rust/interos-std/src/tls/handshake.rs`, whose ClientHello writer emits
//! exactly five extensions and none of them names an application protocol.
//! The consequence is a real one and not a theoretical one: an origin that
//! answers only over h2 will not be served by this browser, and the screen
//! will say the answer could not be parsed rather than that it could not be
//! spoken to.

use crate::{parse_uri, parse_network_uri, UriScheme};
use interos_std::tls::{
    HandshakeReader, TlsClient, TlsError, TlsStream, MAX_HANDSHAKE_MESSAGE_BYTES,
};

// =============================================================================
// Transport and TLS 1.3 Client Integration
// =============================================================================

/// Where handshake messages wait for the record that completes them.
///
/// WHY a static rather than a frame in the handshake function: this is the room a
/// server's whole certificate chain takes -- 4113 bytes for the chain
/// `developer.mozilla.org` sent when this was measured -- and a chain arrives on
/// every navigation, so the buffer is taken once instead of rebuilt on the stack
/// each time the address bar is used.
///
/// WHY one buffer is enough: the browser fetches from a single task, exactly as
/// it reads a single document at a time.
static mut HANDSHAKE_MESSAGES: [u8; MAX_HANDSHAKE_MESSAGE_BYTES] = [0; MAX_HANDSHAKE_MESSAGE_BYTES];

/// How many records one handshake may arrive in.
///
/// WHY 64 rather than the sixteen this used to allow: a record carries whatever
/// part of a message the server felt like writing, and the chain that decided
/// this number arrives in one 4 KiB record on every server measured here, so 64
/// is far past any real handshake while still ending a peer that streams records
/// forever.
const MAX_HANDSHAKE_RECORDS: usize = 64;

/// The specific stage or nature of transport/connection failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchErrorKind {
    None,
    /// std::tcp_connect failed: no transport capability, network down, or DNS failure.
    NoTransport,
    /// Connection was refused by the destination.
    ConnectionRefused,
    /// Connection handshake timed out.
    ConnectionTimeout,
    /// Connection stalled during transfer.
    ConnectionStalled,
    /// Connection closed by remote with 0 bytes sent.
    ZeroBytes,
    /// TLS 1.3 handshake failed (certificate rejected, unsupported cipher, verify mismatch, bad record).
    TlsHandshakeFailed,
    /// The server name was refused before the handshake began.
    ///
    /// WHY this is not a handshake failure: the handshake never started. The
    /// name was one the browser would not store -- too long for the buffer it
    /// advertises in SNI, or not text -- so there was nothing to verify
    /// against, and reporting it as a rejected certificate would describe a
    /// fault that did not happen.
    TlsNameRefused,
    /// The TRNG refused the read that picks the initial sequence number, so no
    /// connection was opened.
    ///
    /// WHY this is not `TlsEntropyRefused`: that names a fault inside a secure
    /// handshake. Here the hop is plaintext and the handshake is a TCP one that
    /// never began -- a sequence number the device could not choose, which is a
    /// different question from a key it could not generate.
    ///
    /// WHY this is not `NoTransport`: that says the network could not carry a
    /// connection. The network was never asked. The refusal came from this
    /// device, one call before the socket, and a screen that blamed the path
    /// would send the operator to check a gateway that was never dialled.
    EntropyRefused,
    /// The TRNG refused the reads that seed the handshake, so no hello was sent.
    ///
    /// WHY this is not a handshake failure: nothing was put on the wire. The
    /// alternative was to fold the tick counter into a key, which builds a
    /// well-formed x25519 share and a well-formed hello, so the connection
    /// succeeds and both peers hold a shared secret an observer can derive
    /// from the boot time. A refusal has to look like a refusal.
    TlsEntropyRefused,
    /// The wall clock answered nothing, so no expiry date could be checked.
    ///
    /// WHY this is not folded into a handshake failure: the browser sent no
    /// certificate rejection and received none. It declined to judge a
    /// certificate's validity window at all, which is a different fact -- and
    /// the fix belongs to the clock, not to the peer's key.
    TlsClockUnavailable,
    /// The kernel would not hand over the device's trust anchors.
    ///
    /// WHY this is not the empty store: an empty store is a fact the browser can
    /// read and report ("no trust anchor"), while a refused read means it does not
    /// know what the device holds. Saying "no anchor" on a refusal would describe
    /// an anchor the operator may well have installed.
    TlsTrustStoreRefused,
    /// The handshake completed and the request was written, but the encrypted
    /// stream then held a record this client will not accept, so no byte of a
    /// response was read.
    ///
    /// WHY this is not `ZeroBytes`: that wording tells the operator the gateway
    /// answered with nothing. Here the gateway answered, the client decrypted
    /// the answer and refused it. The fault is in this reader, and a screen that
    /// blames the destination sends the operator to check a server that did its
    /// job.
    TlsRecordRefused,
}

/// A `TlsStream` transport adapter wrapping an InterOS kernel TCP connection socket.
pub struct TcpSocketStream {
    pub connection: u32,
    pub timeout_ticks: u64,
}

impl TcpSocketStream {
    pub const fn new(connection: u32, timeout_ticks: u64) -> Self {
        Self {
            connection,
            timeout_ticks,
        }
    }
}

impl TlsStream for TcpSocketStream {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, TlsError> {
        let start = interos_std::get_ticks().ok();
        let mut attempts = 0usize;
        loop {
            match interos_std::tcp_recv(self.connection, buf) {
                Ok(n) => return Ok(n),
                Err(code) if code == -30 /* NOT_READY */ => {}
                Err(_) => return Err(TlsError::IoError),
            }
            attempts += 1;
            let expired = match (interos_std::get_ticks(), start) {
                (Ok(now), Some(start)) => now.saturating_sub(start) >= self.timeout_ticks,
                _ => attempts >= 20_000,
            };
            if expired {
                return Err(TlsError::IoError);
            }
            interos_std::yield_now();
        }
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), TlsError> {
        let start = interos_std::get_ticks().ok();
        let mut offset = 0usize;
        while offset < buf.len() {
            let end = (offset + 1200).min(buf.len());
            let mut attempts = 0usize;
            loop {
                match interos_std::tcp_send(self.connection, &buf[offset..end]) {
                    Ok(()) => break,
                    Err(code) if code == -30 /* NOT_READY */ => {}
                    Err(_) => return Err(TlsError::IoError),
                }
                attempts += 1;
                let expired = match (interos_std::get_ticks(), start) {
                    (Ok(now), Some(start)) => now.saturating_sub(start) >= self.timeout_ticks,
                    _ => attempts >= 20_000,
                };
                if expired {
                    return Err(TlsError::IoError);
                }
                interos_std::yield_now();
            }
            offset = end;
        }
        Ok(())
    }
}

/// Performs a complete TLS 1.3 client handshake over `client.stream`.
///
/// Sends ClientHello, reads ServerHello and encrypted handshake records,
/// processes peer certificate and signature verification, and sends
/// Client Finished. On any failure, fails closed with `FetchErrorKind::TlsHandshakeFailed`.
pub fn perform_tls_handshake<S: TlsStream>(
    client: &mut TlsClient<'_, S>,
) -> Result<(), FetchErrorKind> {
    // WHY 4096 bytes: a hybrid X25519MLKEM768 ClientHello carries a 1216-byte
    // key_share (plus X25519 fallback and SNI, ~1.6 KiB total), and ServerHello
    // / Finished writes also pass through this frame.
    let mut out_buf = [0u8; 4096];

    // 1. Emit and send ClientHello
    let hello_len = client
        .session
        .start_handshake(&mut out_buf)
        .map_err(|_| FetchErrorKind::TlsHandshakeFailed)?;
    client
        .stream_mut()
        .write_all(&out_buf[..hello_len])
        .map_err(|_| FetchErrorKind::TlsHandshakeFailed)?;

    // 2. Read the ServerHello, and any compatibility record in front of it
    client
        .read_server_hello()
        .map_err(|_| FetchErrorKind::TlsHandshakeFailed)?;

    // 3. Rejoin the encrypted handshake messages, however the server split them
    // into records, and apply each one until Finished installs the application
    // keys.
    //
    // WHY the bound is on records rather than on rounds: one certificate chain
    // arrives as one message, but a message is only ever as big as the record
    // the server chose to write, so a chain that fills two frames needs two
    // records and the rejoiner still has work to do after the last one.
    let mut messages =
        unsafe { HandshakeReader::new(&mut *core::ptr::addr_of_mut!(HANDSHAKE_MESSAGES)) };
    let mut records = 0usize;
    while client.session.app_send_cipher.is_none() {
        records += 1;
        if records > MAX_HANDSHAKE_RECORDS {
            return Err(FetchErrorKind::TlsHandshakeFailed);
        }
        let arrived = client
            .read_handshake_payload(messages.tail())
            .map_err(|_| FetchErrorKind::TlsHandshakeFailed)?;
        if arrived == 0 {
            return Err(FetchErrorKind::TlsHandshakeFailed);
        }
        messages
            .commit(arrived)
            .map_err(|_| FetchErrorKind::TlsHandshakeFailed)?;
        messages
            .drain(|message| client.session.handle_handshake_message(message))
            .map_err(|_| FetchErrorKind::TlsHandshakeFailed)?;
    }

    // 4. Emit and send Client Finished
    let fin_len = client
        .session
        .emit_client_finished(&mut out_buf)
        .map_err(|_| FetchErrorKind::TlsHandshakeFailed)?;
    client
        .stream_mut()
        .write_all(&out_buf[..fin_len])
        .map_err(|_| FetchErrorKind::TlsHandshakeFailed)?;

    if !client.session.is_connected() {
        return Err(FetchErrorKind::TlsHandshakeFailed);
    }

    Ok(())
}

/// Parses an IPv4 literal like "10.0.2.2" or "127.0.0.1".
pub fn parse_ipv4(host: &[u8]) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut octet_idx = 0;
    let mut current_val: u16 = 0;
    let mut has_digit = false;

    for &b in host {
        if b == b'.' {
            if !has_digit || octet_idx >= 3 || current_val > 255 {
                return None;
            }
            octets[octet_idx] = current_val as u8;
            octet_idx += 1;
            current_val = 0;
            has_digit = false;
        } else if b.is_ascii_digit() {
            has_digit = true;
            current_val = current_val
                .saturating_mul(10)
                .saturating_add((b - b'0') as u16);
            if current_val > 255 {
                return None;
            }
        } else {
            return None;
        }
    }
    if !has_digit || octet_idx != 3 || current_val > 255 {
        return None;
    }
    octets[3] = current_val as u8;
    Some(octets)
}

/// Validates a TLS `server_name` (SNI) per RFC 6066 §3 and RFC 1035.
///
/// A browser must not place an IP literal in SNI, and must not verify a
/// certificate against a name it would refuse to store. Returns `true` only for
/// a syntactically valid DNS host name of 1..=253 bytes whose labels are 1..=63
/// bytes of `[A-Za-z0-9-]` with no leading/trailing hyphen. IP literals (IPv4 or
/// bracketed IPv6) are rejected.
pub fn is_valid_tls_server_name(host: &[u8]) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if parse_ipv4(host).is_some() || host.starts_with(b"[") {
        return false;
    }
    for label in host.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label[0] == b'-' || label[label.len() - 1] == b'-' {
            return false;
        }
        for &c in label {
            if !(c.is_ascii_alphanumeric() || c == b'-') {
                return false;
            }
        }
    }
    true
}

// =============================================================================
// Header access
// =============================================================================

/// The largest URL a redirect or cache key will be stored as.
pub const MAX_URL_BYTES: usize = 512;

/// Returns the header section of a raw HTTP response (without the status
/// line and without the terminating blank line).
pub fn header_section(raw: &[u8]) -> &[u8] {
    if let Some(position) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return &raw[..position];
    }
    if let Some(position) = raw.windows(2).position(|w| w == b"\n\n") {
        return &raw[..position];
    }
    raw
}

/// Calls `visit(name, value)` for each header field in a raw response.
///
/// The status line is skipped, obs-fold continuation lines are not joined
/// (the response is treated as untrusted input), and every field's name is
/// returned exactly as it arrived. Values are trimmed of surrounding spaces.
/// Header count is capped: a response that keeps listing fields has its
/// excess ignored rather than given further processing budget.
pub const MAX_HEADER_FIELDS: usize = 256;

pub fn for_each_header<'a, F: FnMut(&'a [u8], &'a [u8])>(raw: &'a [u8], mut visit: F) {
    let section = header_section(raw);
    let mut first = true;
    let mut fields = 0usize;
    for line in section.split(|&b| b == b'\n') {
        let line = if !line.is_empty() && line[line.len() - 1] == b'\r' {
            &line[..line.len() - 1]
        } else {
            line
        };
        if first {
            first = false;
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        fields += 1;
        if fields > MAX_HEADER_FIELDS {
            return;
        }
        let name = trim_ascii(&line[..colon]);
        let mut value = &line[colon + 1..];
        while !value.is_empty() && (value[0] == b' ' || value[0] == b'\t') {
            value = &value[1..];
        }
        while !value.is_empty()
            && (value[value.len() - 1] == b' ' || value[value.len() - 1] == b'\t')
        {
            value = &value[..value.len() - 1];
        }
        visit(name, value);
    }
}

/// Finds the first value of a header, case-insensitively.
pub fn find_header<'a>(raw: &'a [u8], wanted: &[u8]) -> Option<&'a [u8]> {
    let mut found = None;
    for_each_header(raw, |name, value| {
        if found.is_none() && name.eq_ignore_ascii_case(wanted) {
            found = Some(value);
        }
    });
    found
}

/// Finds every value of a repeated header, calling `visit` in wire order.
pub fn for_each_header_value<'a, F: FnMut(&'a [u8])>(raw: &'a [u8], wanted: &[u8], mut visit: F) {
    for_each_header(raw, |name, value| {
        if name.eq_ignore_ascii_case(wanted) {
            visit(value);
        }
    });
}

fn trim_ascii(raw: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = raw.len();
    while start < end && (raw[start] == b' ' || raw[start] == b'\t' || raw[start] == b'\r') {
        start += 1;
    }
    while end > start && (raw[end - 1] == b' ' || raw[end - 1] == b'\t' || raw[end - 1] == b'\r') {
        end -= 1;
    }
    &raw[start..end]
}

// =============================================================================
// Redirects
// =============================================================================

/// How many redirects a navigation follows before it stops.
///
/// WHY a small fixed number: a chain longer than this is either a loop the
/// URL comparison did not catch or a server that never settles. Both are
/// reported to the reader instead of being chased forever.
pub const MAX_REDIRECTS: u8 = 8;

/// True for the status codes that carry a `Location`.
pub fn status_is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// The method the browser uses for a redirect hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
}

impl HttpMethod {
    pub fn as_str(self) -> &'static [u8] {
        match self {
            HttpMethod::Get => b"GET",
            HttpMethod::Post => b"POST",
        }
    }
}

/// The method a redirect status requires.
///
/// 303 always becomes GET. 301 and 302 are treated the way browsers treat
/// them: a POST becomes a GET and loses its body, while a GET stays a GET.
/// 307 and 308 preserve both the method and the body. This is a deliberate
/// browser-compatible reading of RFC 7231, not a byte-for-byte copy of it.
pub fn method_for_redirect(status: u16, original: HttpMethod) -> HttpMethod {
    match status {
        303 => HttpMethod::Get,
        301 | 302 => match original {
            HttpMethod::Post => HttpMethod::Get,
            HttpMethod::Get => HttpMethod::Get,
        },
        307 | 308 => original,
        _ => original,
    }
}

fn origin_end(url: &[u8]) -> Option<usize> {
    let scheme = url.windows(3).position(|w| w == b"://")?;
    let mut end = scheme + 3;
    while end < url.len() && url[end] != b'/' && url[end] != b'?' && url[end] != b'#' {
        end += 1;
    }
    Some(end)
}

/// Normalizes a path by removing `.` and `..` segments (RFC 3986 5.2.4).
fn normalize_path(path: &[u8], out: &mut [u8]) -> Option<usize> {
    if out.is_empty() {
        return None;
    }
    out[0] = b'/';
    let mut written = 1usize;
    let mut index = 0usize;
    while index < path.len() {
        while index < path.len() && path[index] == b'/' {
            index += 1;
        }
        let start = index;
        while index < path.len() && path[index] != b'/' {
            index += 1;
        }
        let segment = &path[start..index];
        if segment.is_empty() || segment == b"." {
            continue;
        }
        if segment == b".." {
            if written > 1 {
                written -= 1;
                while written > 1 && out[written - 1] != b'/' {
                    written -= 1;
                }
                if written > 1 {
                    written -= 1;
                }
            }
            continue;
        }
        if written > 1 {
            if written >= out.len() {
                return None;
            }
            out[written] = b'/';
            written += 1;
        }
        if written + segment.len() > out.len() {
            return None;
        }
        out[written..written + segment.len()].copy_from_slice(segment);
        written += segment.len();
    }
    // A path that ended in a slash (or in `.`/`..`) names a directory and
    // keeps one trailing slash (RFC 3986 5.2.4).
    let directory_ending = path.ends_with(b"/")
        || path.ends_with(b"/.")
        || path.ends_with(b"/..")
        || path == b"."
        || path == b"..";
    if directory_ending && out[written - 1] != b'/' {
        if written >= out.len() {
            return None;
        }
        out[written] = b'/';
        written += 1;
    }
    Some(written)
}

fn normalize_absolute(url: &[u8], out: &mut [u8]) -> Option<usize> {
    if matches!(parse_uri(url).scheme, UriScheme::Http | UriScheme::Https | UriScheme::Gemini) {
        parse_network_uri(url)?;
    }
    let url = url.split(|&b| b == b'#').next()?;
    let end_of_origin = origin_end(url)?;
    let rest = &url[end_of_origin..];
    let query_at = rest.iter().position(|&b| b == b'?' || b == b'#');
    let (path, query) = match query_at {
        Some(position) => {
            let candidate = &rest[position..];
            if candidate.starts_with(b"?") {
                (&rest[..position], Some(candidate))
            } else {
                (&rest[..position], None)
            }
        }
        None => (rest, None),
    };
    let path = if path.is_empty() { b"/" as &[u8] } else { path };
    let mut normalized = [0u8; MAX_URL_BYTES];
    let path_len = normalize_path(path, &mut normalized)?;
    let query_len = query.map(|value| value.len()).unwrap_or(0);
    let total = end_of_origin + path_len + query_len;
    if total > out.len() {
        return None;
    }
    out[..end_of_origin].copy_from_slice(&url[..end_of_origin]);
    out[end_of_origin..end_of_origin + path_len].copy_from_slice(&normalized[..path_len]);
    if let Some(query) = query {
        out[end_of_origin + path_len..total].copy_from_slice(query);
    }
    Some(total)
}

/// Resolves a `Location` value against the URL that produced it.
///
/// Absolute URLs, scheme-relative `//host/path`, absolute paths, query-only
/// references and relative paths are all handled. Fragments are dropped
/// because they are never sent to a server and would make a redirect loop
/// look different on every hop.
pub fn resolve_url(base: &[u8], reference: &[u8], out: &mut [u8]) -> Option<usize> {
    let reference = trim_ascii(reference);
    if reference.is_empty() {
        return None;
    }
    if matches!(parse_uri(reference).scheme, UriScheme::Http | UriScheme::Https) {
        return normalize_absolute(reference, out);
    }
    if reference.split(|&b| matches!(b, b'/' | b'?' | b'#')).next()?.contains(&b':') {
        return None;
    }
    if base.len() > MAX_URL_BYTES { return None; }
    let end_of_origin = origin_end(base)?;
    let mut candidate = [0u8; MAX_URL_BYTES];
    if reference.starts_with(b"//") {
        let scheme_end = base.windows(3).position(|w| w == b"://")?;
        let prefix = &base[..scheme_end + 1]; // includes the ':'
        if prefix.len() + reference.len() > candidate.len() {
            return None;
        }
        candidate[..prefix.len()].copy_from_slice(prefix);
        candidate[prefix.len()..prefix.len() + reference.len()].copy_from_slice(reference);
        return normalize_absolute(&candidate[..prefix.len() + reference.len()], out);
    }

    let base_rest = &base[end_of_origin..];
    let base_path_end = base_rest
        .iter()
        .position(|&b| b == b'?' || b == b'#')
        .unwrap_or(base_rest.len());
    let base_path = &base_rest[..base_path_end];

    let mut length;
    match reference[0] {
        b'/' => {
            candidate[..end_of_origin].copy_from_slice(&base[..end_of_origin]);
            length = end_of_origin;
        }
        b'?' => {
            candidate[..end_of_origin].copy_from_slice(&base[..end_of_origin]);
            length = end_of_origin;
            let path: &[u8] = if base_path.is_empty() {
                b"/"
            } else {
                base_path
            };
            candidate[length..length + path.len()].copy_from_slice(path);
            length += path.len();
        }
        b'#' => {
            // A fragment-only reference names the same resource.
            return normalize_absolute(base, out);
        }
        _ => {
            candidate[..end_of_origin].copy_from_slice(&base[..end_of_origin]);
            length = end_of_origin;
            let directory_end = base_path
                .iter()
                .rposition(|&b| b == b'/')
                .map(|position| position + 1)
                .unwrap_or(0);
            let directory: &[u8] = if directory_end == 0 {
                b"/"
            } else {
                &base_path[..directory_end]
            };
            candidate[length..length + directory.len()].copy_from_slice(directory);
            length += directory.len();
        }
    }
    if length + reference.len() > candidate.len() {
        return None;
    }
    candidate[length..length + reference.len()].copy_from_slice(reference);
    normalize_absolute(&candidate[..length + reference.len()], out)
}

/// Which redirect rule stopped a navigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectFault {
    Loop,
    Limit,
}

/// Tracks visited URLs across one navigation.
#[derive(Clone, Copy)]
pub struct RedirectTracker {
    seen: [[u8; 192]; MAX_REDIRECTS as usize + 1],
    seen_len: [u16; MAX_REDIRECTS as usize + 1],
    count: usize,
    hops: u8,
}

impl RedirectTracker {
    pub const fn new() -> Self {
        Self {
            seen: [[0; 192]; MAX_REDIRECTS as usize + 1],
            seen_len: [0; MAX_REDIRECTS as usize + 1],
            count: 0,
            hops: 0,
        }
    }

    /// Records the first URL. A URL too long to track is still navigable;
    /// it simply cannot participate in loop detection, so the hop limit is
    /// the only bound for it.
    pub fn start(&mut self, url: &[u8]) {
        self.seen = [[0; 192]; MAX_REDIRECTS as usize + 1];
        self.seen_len = [0; MAX_REDIRECTS as usize + 1];
        self.count = 0;
        self.hops = 0;
        self.remember(url);
    }

    fn remember(&mut self, url: &[u8]) {
        if url.len() > 192 || self.count >= self.seen.len() {
            return;
        }
        self.seen[self.count][..url.len()].copy_from_slice(url);
        self.seen_len[self.count] = url.len() as u16;
        self.count += 1;
    }

    /// Classifies the next `Location` target.
    pub fn next(&mut self, url: &[u8]) -> Result<(), RedirectFault> {
        for index in 0..self.count {
            let len = self.seen_len[index] as usize;
            if self.seen[index][..len] == *url {
                return Err(RedirectFault::Loop);
            }
        }
        if self.hops >= MAX_REDIRECTS {
            return Err(RedirectFault::Limit);
        }
        self.hops += 1;
        self.remember(url);
        Ok(())
    }

    pub fn hops(&self) -> u8 {
        self.hops
    }
}

/// Decision produced by [`prepare_redirect_hop`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedirectHopPlan {
    pub next_len: usize,
    pub next_method: HttpMethod,
    pub cross_origin: bool,
    pub strip_cross_origin_credentials: bool,
    pub keep_post_body: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedirectRejection {
    InvalidLocation,
    UnsafeTargetScheme,
    InsecureDowngrade,
    Tracker(RedirectFault),
}

fn starts_with_ignore_case(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack.len() >= prefix.len() && haystack[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn has_unsafe_redirect_scheme(url: &[u8]) -> bool {
    starts_with_ignore_case(url, b"file:")
        || starts_with_ignore_case(url, b"interos:")
        || starts_with_ignore_case(url, b"javascript:")
        || starts_with_ignore_case(url, b"data:")
        || starts_with_ignore_case(url, b"about:")
}

/// Validates and plans the next HTTP redirect hop under Same-Origin, scheme,
/// downgrade, and loop/hop-limit policies.
///
/// WHY cross-origin redirects strip credentials and downgrade non-GET bodies:
/// redirecting from `https://a.test` to `https://b.test` must not leak
/// origin-scoped cookies/validators or replay sensitive POST bodies across
/// origins, and redirecting from `https://` to `http://` must fail closed.
pub fn prepare_redirect_hop(
    current_url: &[u8],
    location: &[u8],
    status: u16,
    current_method: HttpMethod,
    tracker: &mut RedirectTracker,
    next_out: &mut [u8; MAX_URL_BYTES],
) -> Result<RedirectHopPlan, RedirectRejection> {
    let location = trim_ascii(location);
    if location.is_empty() {
        return Err(RedirectRejection::InvalidLocation);
    }
    if has_unsafe_redirect_scheme(location) {
        return Err(RedirectRejection::UnsafeTargetScheme);
    }
    let next_len =
        resolve_url(current_url, location, next_out).ok_or(RedirectRejection::InvalidLocation)?;
    let next_url = &next_out[..next_len];

    // Reject local, script, or non-network redirect targets.
    if has_unsafe_redirect_scheme(next_url) {
        return Err(RedirectRejection::UnsafeTargetScheme);
    }

    // Refuse HTTPS -> HTTP protocol downgrade on redirect.
    if starts_with_ignore_case(current_url, b"https://")
        && starts_with_ignore_case(next_url, b"http://")
    {
        return Err(RedirectRejection::InsecureDowngrade);
    }

    tracker
        .next(next_url)
        .map_err(RedirectRejection::Tracker)?;

    let next_method = method_for_redirect(status, current_method);
    let same_origin = is_same_origin(current_url, next_url);
    let cross_origin = !same_origin;
    // Strip POST bodies on method conversion OR cross-origin 307/308 redirects.
    let keep_post_body = next_method == HttpMethod::Post && same_origin;

    Ok(RedirectHopPlan {
        next_len,
        next_method,
        cross_origin,
        strip_cross_origin_credentials: cross_origin,
        keep_post_body,
    })
}

/// Subresource category used for CSP directive enforcement across redirect hops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubresourceKind {
    Style,
    Image,
    Script,
    Connect,
}

/// Rejection reason for a subresource HTTP redirect hop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubresourceRedirectRejection {
    Redirect(RedirectRejection),
    CspBlocked,
    MixedContent,
}

/// Validates a subresource redirect hop against redirect safety, the page's
/// active [`CspPolicy`], and HTTPS mixed-content constraints.
pub fn prepare_subresource_redirect_hop(
    page_url: &[u8],
    current_hop_url: &[u8],
    location: &[u8],
    status: u16,
    kind: SubresourceKind,
    csp: &CspPolicy,
    document_tls_verified: bool,
    tracker: &mut RedirectTracker,
    next_out: &mut [u8; MAX_URL_BYTES],
) -> Result<RedirectHopPlan, SubresourceRedirectRejection> {
    let plan = prepare_redirect_hop(
        current_hop_url,
        location,
        status,
        HttpMethod::Get,
        tracker,
        next_out,
    )
    .map_err(SubresourceRedirectRejection::Redirect)?;
    let next_url = &next_out[..plan.next_len];

    if document_tls_verified && !starts_with_ignore_case(next_url, b"https://") {
        return Err(SubresourceRedirectRejection::MixedContent);
    }

    let csp_allowed = match kind {
        SubresourceKind::Style => csp.allows_style_url(page_url, next_url),
        SubresourceKind::Image => csp.allows_image_url(page_url, next_url),
        SubresourceKind::Script => csp.allows_script_url(page_url, next_url),
        SubresourceKind::Connect => csp.allows_connect_url(page_url, next_url),
    };
    if !csp_allowed {
        return Err(SubresourceRedirectRejection::CspBlocked);
    }

    Ok(plan)
}

/// Builds the truthful reader page shown when redirects stop.
///
/// The page names the limit and the last address. It contains no invented
/// status code and no browser-branded error copy.
pub fn redirect_error_document(fault: RedirectFault, last_url: &[u8], out: &mut [u8]) -> usize {
    let mut writer = 0usize;
    let push = |out: &mut [u8], writer: &mut usize, text: &[u8]| {
        let take = text.len().min(out.len().saturating_sub(*writer));
        out[*writer..*writer + take].copy_from_slice(&text[..take]);
        *writer += take;
    };
    match fault {
        RedirectFault::Loop => {
            push(out, &mut writer, b"Redirect loop\n\n");
            push(
                out,
                &mut writer,
                b"The browser stopped because this address redirected back to one it had already visited.\n\n",
            );
        }
        RedirectFault::Limit => {
            push(out, &mut writer, b"Too many redirects\n\n");
            push(
                out,
                &mut writer,
                b"The browser follows at most 8 redirects. This page did not settle.\n\n",
            );
        }
    }
    push(out, &mut writer, b"Last address: ");
    push(out, &mut writer, last_url);
    push(out, &mut writer, b"\n");
    writer
}

// =============================================================================
// Cookies (RFC 6265 subset)
// =============================================================================
//
// Public-suffix rules live behind [`PublicSuffixSource`] so a deployment can
// replace the bundled seed without changing the jar's call sites.
//
// The bundled seed is deliberately small and is not the Public Suffix List.
// It answers with the longest suffix it carries and, when it carries none,
// with the last label of the host, which is the Public Suffix List's own
// default rule.
//
// WHY the answer has to say where it came from: a listed suffix and the
// default rule are the same bytes and different facts, and the bytes alone
// cannot tell them apart. The difference decides how wide a cookie may
// travel, so the source says which one it gave.
//
// WHY the jar fails closed on the default rule: under `co.ke`, which the
// seed does not carry, the default rule names `ke` as the suffix, and the
// two labels in front of it may be a public suffix the browser has never
// heard of. A cookie scoped to `co.ke` would travel to every host beneath
// it, and two unrelated hosts under it would be one site. A host of three
// or more labels whose suffix came from the default rule is therefore its
// own site, and a `Domain=` attribute may never widen a cookie past its
// host: under that rule the cookie stays with the host that set it, and a
// restored cookie that claims a wider scope is refused rather than
// trusted. A deployment that needs the wider boundary installs a maintained
// list through the same seam.
//
// A source that answers [`PublicSuffixAnswer::Unavailable`] says it cannot
// establish a suffix at all, and the jar then refuses the cookie rather
// than guessing that a domain is registrable.

pub const MAX_COOKIES: usize = 24;
const COOKIE_NAME_MAX: usize = 64;
const COOKIE_VALUE_MAX: usize = 256;
const COOKIE_DOMAIN_MAX: usize = 128;
const COOKIE_PATH_MAX: usize = 128;
pub const MAX_HOST_NAME_BYTES: usize = 253;

/// How a suffix source answered a host.
///
/// WHY the answer carries where the suffix came from: a suffix the source
/// lists and a suffix that comes from the Public Suffix List's default rule
/// are the same bytes and different facts, and the jar cannot tell them
/// apart from the bytes alone. A default-rule answer for a host of three or
/// more labels may hide a multi-label public suffix, and a jar that cannot
/// see that would widen a cookie across it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicSuffixAnswer {
    /// The source carries this suffix in its own data.
    Listed { len: usize },
    /// The suffix is the default rule: the host's last label.
    DefaultRule { len: usize },
    /// The source cannot answer for this host.
    Unavailable,
}

/// Supplies the public suffix for a host.
///
/// WHY the suffix is copied into caller-owned storage: the source may be
/// backed by deployment data rather than a static string, and the browser
/// must not allocate while it decides where a cookie may travel.
pub trait PublicSuffixSource {
    /// Writes the public suffix of `host` into `out` and says how it answered.
    ///
    /// WHY the answer is more than a length: `Listed` and `DefaultRule` are
    /// different facts about the same bytes, and the jar treats them
    /// differently.
    ///
    /// [`PublicSuffixAnswer::Unavailable`] means the source cannot answer.
    /// The cookie jar treats that as a refusal so an incomplete suffix feed
    /// cannot widen cookie scope.
    fn public_suffix(&self, host: &[u8], out: &mut [u8]) -> PublicSuffixAnswer;
}

/// The deployment seed used when no other suffix source is installed.
///
/// WHY this is a seed and not the PSL: the repository carries no maintained
/// suffix feed and cannot fetch one. These entries cover common single-label
/// suffixes, common multi-label suffixes, and shared-hosting suffixes. A host
/// under a suffix the seed does not carry is answered by the default rule,
/// and the jar fails closed on that answer rather than guessing where the
/// public suffix ends. A production deployment replaces this source with its
/// own maintained data.
pub struct BuiltInPublicSuffixSeed;

/// The bounded public-suffix seed bundled with the browser.
///
/// WHY the name says seed: this list is deliberately incomplete and must not
/// be represented as the Public Suffix List.
pub const PUBLIC_SUFFIX_SEED: &[&[u8]] = &[
    b"com",
    b"net",
    b"org",
    b"edu",
    b"gov",
    b"mil",
    b"int",
    b"io",
    b"dev",
    b"app",
    b"ai",
    b"co",
    b"uk",
    b"us",
    b"ca",
    b"au",
    b"nz",
    b"de",
    b"fr",
    b"jp",
    b"cn",
    b"in",
    b"br",
    b"ru",
    b"ch",
    b"it",
    b"nl",
    b"se",
    b"no",
    b"es",
    b"eu",
    b"me",
    b"tv",
    b"cc",
    b"xyz",
    b"online",
    b"site",
    b"tech",
    b"cloud",
    b"co.uk",
    b"org.uk",
    b"gov.uk",
    b"ac.uk",
    b"sch.uk",
    b"com.au",
    b"net.au",
    b"org.au",
    b"edu.au",
    b"gov.au",
    b"id.au",
    b"co.jp",
    b"ne.jp",
    b"or.jp",
    b"ac.jp",
    b"go.jp",
    b"com.cn",
    b"net.cn",
    b"org.cn",
    b"gov.cn",
    b"edu.cn",
    b"ac.cn",
    b"co.in",
    b"net.in",
    b"org.in",
    b"gen.in",
    b"firm.in",
    b"ind.in",
    b"com.br",
    b"net.br",
    b"org.br",
    b"gov.br",
    b"com.mx",
    b"org.mx",
    b"gob.mx",
    b"co.nz",
    b"net.nz",
    b"org.nz",
    b"govt.nz",
    b"ac.nz",
    b"co.za",
    b"org.za",
    b"net.za",
    b"web.za",
    b"com.tr",
    b"net.tr",
    b"org.tr",
    b"gov.tr",
    b"edu.tr",
    b"com.sg",
    b"net.sg",
    b"org.sg",
    b"edu.sg",
    b"gov.sg",
    b"com.hk",
    b"net.hk",
    b"org.hk",
    b"edu.hk",
    b"gov.hk",
    b"com.tw",
    b"net.tw",
    b"org.tw",
    b"edu.tw",
    b"gov.tw",
    b"github.io",
    b"gitlab.io",
    b"pages.dev",
    b"workers.dev",
    b"netlify.app",
    b"vercel.app",
    b"appspot.com",
    b"herokuapp.com",
    b"cloudfront.net",
    b"s3.amazonaws.com",
    b"azurewebsites.net",
    b"blogspot.com",
];

static BUILT_IN_PUBLIC_SUFFIX_SOURCE: BuiltInPublicSuffixSeed = BuiltInPublicSuffixSeed;

fn host_has_domain_suffix(host: &[u8], suffix: &[u8]) -> bool {
    if host.eq_ignore_ascii_case(suffix) {
        return true;
    }
    host.len() > suffix.len()
        && host[host.len() - suffix.len() - 1] == b'.'
        && host[host.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

impl PublicSuffixSource for BuiltInPublicSuffixSeed {
    fn public_suffix(&self, host: &[u8], out: &mut [u8]) -> PublicSuffixAnswer {
        if !is_valid_tls_server_name(host) {
            return PublicSuffixAnswer::Unavailable;
        }
        let mut selected: Option<&[u8]> = None;
        for suffix in PUBLIC_SUFFIX_SEED {
            if host_has_domain_suffix(host, suffix)
                && selected.map_or(true, |current| suffix.len() > current.len())
            {
                selected = Some(suffix);
            }
        }
        // The PSL algorithm's default rule is the last label. It keeps an
        // unlisted TLD from turning into a registrable domain by accident,
        // and it is reported as the default rule so the jar can fail closed
        // on it instead of treating the last label as a known boundary.
        let (suffix, answer) = match selected {
            Some(suffix) => (suffix, PublicSuffixAnswer::Listed { len: suffix.len() }),
            None => {
                let start = host
                    .iter()
                    .rposition(|&byte| byte == b'.')
                    .map_or(0, |position| position + 1);
                let suffix = &host[start..];
                (
                    suffix,
                    PublicSuffixAnswer::DefaultRule { len: suffix.len() },
                )
            }
        };
        if suffix.len() > out.len() {
            return PublicSuffixAnswer::Unavailable;
        }
        out[..suffix.len()].copy_from_slice(suffix);
        answer
    }
}

/// The number of labels in a host name.
///
/// WHY the count decides the fail-closed rule: a host of two labels has no
/// two-label prefix in front of its last label, so there is nothing the
/// default rule could misread. A host of three or more labels has one, and
/// the browser cannot tell whether that prefix is a public suffix.
fn host_label_count(host: &[u8]) -> usize {
    host.iter().filter(|&&byte| byte == b'.').count() + 1
}

/// The registrable domain of `host` under a suffix the source lists.
///
/// WHY the second-to-last label: a registrable domain is the public suffix
/// plus the one label in front of it, and that label is what a site owns.
fn listed_registrable_domain<'a>(host: &'a [u8], suffix: &[u8]) -> Option<&'a [u8]> {
    if suffix.is_empty() || host.len() <= suffix.len() || !host_has_domain_suffix(host, suffix) {
        return None;
    }
    let prefix = &host[..host.len() - suffix.len() - 1];
    let start = prefix
        .iter()
        .rposition(|&byte| byte == b'.')
        .map_or(0, |position| position + 1);
    Some(&host[start..])
}

/// The registrable domain of `host` under the answer the source gave.
///
/// WHY the answer decides this and not the suffix bytes alone: a suffix
/// that came from the default rule says only where the host's last label
/// is, and a host of three or more labels may carry a two-label prefix
/// that is itself a public suffix. The browser cannot tell, so it fails
/// closed and gives that host its own site.
fn registrable_domain<'a>(
    host: &'a [u8],
    answer: PublicSuffixAnswer,
    suffix: &[u8],
) -> Option<&'a [u8]> {
    match answer {
        PublicSuffixAnswer::Unavailable => None,
        PublicSuffixAnswer::Listed { len } => {
            if len > suffix.len() {
                return None;
            }
            listed_registrable_domain(host, &suffix[..len])
        }
        PublicSuffixAnswer::DefaultRule { len } => {
            if len > suffix.len() {
                return None;
            }
            // WHY the host is its own site: the default rule is the last
            // label, so the browser has not been told where the public
            // suffix ends. The two labels in front of it may be a public
            // suffix the browser has never heard of (`co.ke`), and a cookie
            // scoped to that prefix would travel to every host beneath it.
            // A host of two labels has no such prefix, and its last label is
            // its own public suffix.
            if host_label_count(host) >= 2 {
                Some(host)
            } else {
                None
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SameSitePolicy {
    None,
    Lax,
    Strict,
}

/// Parses a `SameSite` attribute value.
///
/// WHY an unknown value stays Lax: RFC 6265bis requires the default policy
/// rather than allowing a malformed value to become the permissive `None`.
pub fn parse_same_site(value: &[u8]) -> SameSitePolicy {
    if value.eq_ignore_ascii_case(b"strict") {
        SameSitePolicy::Strict
    } else if value.eq_ignore_ascii_case(b"none") {
        SameSitePolicy::None
    } else {
        SameSitePolicy::Lax
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cookie {
    name: [u8; COOKIE_NAME_MAX],
    name_len: usize,
    value: [u8; COOKIE_VALUE_MAX],
    value_len: usize,
    domain: [u8; COOKIE_DOMAIN_MAX],
    domain_len: usize,
    path: [u8; COOKIE_PATH_MAX],
    path_len: usize,
    host_only: bool,
    secure: bool,
    http_only: bool,
    same_site: SameSitePolicy,
    /// Unix seconds; `u64::MAX` means a session cookie.
    expires: u64,
    created: u64,
}

impl Cookie {
    const EMPTY: Self = Self {
        name: [0; COOKIE_NAME_MAX],
        name_len: 0,
        value: [0; COOKIE_VALUE_MAX],
        value_len: 0,
        domain: [0; COOKIE_DOMAIN_MAX],
        domain_len: 0,
        path: [0; COOKIE_PATH_MAX],
        path_len: 0,
        host_only: true,
        secure: false,
        http_only: false,
        same_site: SameSitePolicy::Lax,
        expires: u64::MAX,
        created: 0,
    };

    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len]
    }
    pub fn value(&self) -> &[u8] {
        &self.value[..self.value_len]
    }
    pub fn domain(&self) -> &[u8] {
        &self.domain[..self.domain_len]
    }
    pub fn path(&self) -> &[u8] {
        &self.path[..self.path_len]
    }
    pub fn is_secure(&self) -> bool {
        self.secure
    }
    pub fn is_http_only(&self) -> bool {
        self.http_only
    }
    /// Whether the cookie belongs to its host alone.
    ///
    /// WHY it is asked: a host-only cookie travels to the host that set it
    /// and nowhere else, while a domain cookie travels to the hosts under
    /// the domain it names. The persisted jar has to carry the difference,
    /// because a file that lost it would widen the cookie's scope on the way
    /// back in.
    pub fn is_host_only(&self) -> bool {
        self.host_only
    }
    pub fn same_site(&self) -> SameSitePolicy {
        self.same_site
    }
    pub fn expires_at(&self) -> u64 {
        self.expires
    }
    /// The sequence number the jar gave this cookie when it was stored.
    ///
    /// WHY it is asked: the jar evicts the oldest cookie when it is full,
    /// and "oldest" is this number. A restored jar has to keep the order it
    /// was saved in, or the next eviction would throw away the wrong cookie.
    pub fn created_at(&self) -> u64 {
        self.created
    }
}

/// The result of processing one `Set-Cookie` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieOutcome {
    Stored,
    Deleted,
    Rejected,
}

// =============================================================================
// Cookie jar persistence
// =============================================================================
//
// The jar is written to the browser's app-private storage so that the cookies
// a site gave the person survive the browser being closed and opened again.
//
// WHY the format is its own: the jar's fields are not the storage's fields,
// and a format that cannot say a cookie's domain, path and expiry cannot
// restore a cookie without widening it.
//
// WHY the format is versioned: the magic names the format and the version
// names its revision, and a file that carries either one this build does not
// know is refused rather than guessed at.
//
// WHY the format is bounded: the browser has no heap, so every field has a
// fixed maximum and the whole file has a fixed maximum. A jar that does not
// fit is refused at a record boundary and the refusal is stated; it is never
// written as half a record.
//
// WHY the file is one jar and not one file per cookie: the jar is the
// browser's own state, it is bounded to a few dozen cookies, and a single
// file is one thing to write, one thing to read and one thing to refuse.

/// The magic every persisted cookie jar starts with.
pub const COOKIE_JAR_MAGIC: [u8; 4] = *b"ICKJ";

/// The revision of the persisted jar this build reads and writes.
pub const COOKIE_JAR_VERSION: u16 = 1;

/// The bytes of the persisted jar's fixed header.
pub const COOKIE_JAR_HEADER_BYTES: usize = 14;

/// The bytes of the persisted jar's trailing checksum.
pub const COOKIE_JAR_CHECKSUM_BYTES: usize = 4;

/// The bytes one persisted cookie's fixed fields take before its text.
const COOKIE_RECORD_HEADER_BYTES: usize = 24;

/// The largest number of bytes one persisted cookie record can take.
pub const MAX_COOKIE_RECORD_BYTES: usize = COOKIE_RECORD_HEADER_BYTES
    + COOKIE_NAME_MAX
    + COOKIE_VALUE_MAX
    + COOKIE_DOMAIN_MAX
    + COOKIE_PATH_MAX;

/// The largest persisted jar the browser will write or read.
///
/// WHY this size: the worst case is a header, a checksum and one maximum
/// record for each of the jar's cookies --
/// `14 + 4 + 24 * 600 = 14378` bytes -- so 16 KiB holds every jar the
/// browser is able to hold.
pub const MAX_COOKIE_JAR_BYTES: usize = 16 * 1024;

/// The flag bit that says the cookie belongs to its host alone.
const COOKIE_FLAG_HOST_ONLY: u8 = 1 << 0;

/// The flag bit that says the cookie travels only over TLS.
const COOKIE_FLAG_SECURE: u8 = 1 << 1;

/// The flag bit that says the cookie is hidden from scripts.
const COOKIE_FLAG_HTTP_ONLY: u8 = 1 << 2;

/// Every flag bit this version knows.
///
/// WHY a record may not carry another bit: a bit this build does not know
/// was set by a later browser, and a cookie whose flags cannot be read is a
/// cookie whose scope cannot be trusted.
const COOKIE_FLAG_KNOWN: u8 = COOKIE_FLAG_HOST_ONLY | COOKIE_FLAG_SECURE | COOKIE_FLAG_HTTP_ONLY;

/// The code the persisted jar gives the `SameSite` policy `None`.
const SAME_SITE_NONE_CODE: u8 = 0;

/// The code the persisted jar gives the `SameSite` policy `Lax`.
const SAME_SITE_LAX_CODE: u8 = 1;

/// The code the persisted jar gives the `SameSite` policy `Strict`.
const SAME_SITE_STRICT_CODE: u8 = 2;

/// The `SameSite` policy a persisted cookie carries.
fn same_site_code(policy: SameSitePolicy) -> u8 {
    match policy {
        SameSitePolicy::None => SAME_SITE_NONE_CODE,
        SameSitePolicy::Lax => SAME_SITE_LAX_CODE,
        SameSitePolicy::Strict => SAME_SITE_STRICT_CODE,
    }
}

/// The `SameSite` policy a persisted code names.
///
/// WHY a code is refused rather than guessed: an unknown code is a policy
/// this build does not know, and the permissive reading of an unknown
/// policy is the one that sends the cookie everywhere.
fn same_site_from_code(code: u8) -> Option<SameSitePolicy> {
    match code {
        SAME_SITE_NONE_CODE => Some(SameSitePolicy::None),
        SAME_SITE_LAX_CODE => Some(SameSitePolicy::Lax),
        SAME_SITE_STRICT_CODE => Some(SameSitePolicy::Strict),
        _ => None,
    }
}

/// What happened when the jar was written into a buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieSerializeOutcome {
    /// Every persistent cookie fitted and was written.
    ///
    /// WHY the length is carried: the caller writes exactly the bytes the
    /// jar produced, and a length it had to guess would be a guess about
    /// what the browser kept.
    Complete { bytes: usize },
    /// Some persistent cookies did not fit the bound.
    ///
    /// WHY the file is still written: the records that did fit are whole
    /// records and the header names exactly them, so the file stays a
    /// truthful record of what was kept. The cookies that did not fit are
    /// counted, so the refusal is stated rather than silent.
    Truncated {
        bytes: usize,
        written: usize,
        dropped: usize,
    },
    /// Nothing was written: the buffer could not hold the header.
    Refused,
}

/// The record count has to fit in the header's one byte.
const _: () = assert!(MAX_COOKIES <= u8::MAX as usize);

/// The checksum the persisted jar carries.
fn cookie_jar_fnv1a32(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in bytes {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

pub struct CookieJar {
    cookies: [Cookie; MAX_COOKIES],
    count: usize,
    next_created: u64,
    suffix_source: &'static dyn PublicSuffixSource,
}

impl CookieJar {
    pub const fn new() -> Self {
        Self {
            cookies: [Cookie::EMPTY; MAX_COOKIES],
            count: 0,
            next_created: 1,
            suffix_source: &BUILT_IN_PUBLIC_SUFFIX_SOURCE,
        }
    }

    /// Builds a jar that consults `suffix_source` for public-suffix rules.
    pub const fn with_suffix_source(suffix_source: &'static dyn PublicSuffixSource) -> Self {
        Self {
            cookies: [Cookie::EMPTY; MAX_COOKIES],
            count: 0,
            next_created: 1,
            suffix_source,
        }
    }

    /// Replaces the suffix source without changing the jar's other state.
    pub fn set_suffix_source(&mut self, suffix_source: &'static dyn PublicSuffixSource) {
        self.suffix_source = suffix_source;
        // WHY the cookies are cleared: their scope was admitted under the
        // previous suffix rules, and the new source may reject that scope.
        self.clear();
    }

    /// The registrable domain of `host` and the answer the suffix source gave.
    ///
    /// WHY the answer travels with the domain: a caller that may widen a
    /// cookie has to know whether the suffix was listed or came from the
    /// default rule, and the domain's own bytes cannot tell it.
    fn registrable_domain(
        &self,
        host: &[u8],
        out: &mut [u8],
    ) -> Option<(usize, PublicSuffixAnswer)> {
        let mut suffix = [0u8; MAX_HOST_NAME_BYTES];
        let answer = self.suffix_source.public_suffix(host, &mut suffix);
        let registrable = registrable_domain(host, answer, &suffix)?;
        if registrable.len() > out.len() {
            return None;
        }
        out[..registrable.len()].copy_from_slice(registrable);
        Some((registrable.len(), answer))
    }

    /// Whether a request to `request_host` is cross-site relative to the page
    /// that initiated it.
    ///
    /// WHY the comparison uses registrable domains: `www.example.com` and
    /// `shop.example.com` are one site, while `example.com` and
    /// `example.co.uk` are not. A source that cannot establish either domain
    /// makes the request cross-site, so unknown data never widens a cookie.
    /// A host whose suffix came from the default rule is its own site, so
    /// two hosts under a suffix the browser does not know are cross-site
    /// too.
    pub fn is_cross_site(&self, initiator_host: &[u8], request_host: &[u8]) -> bool {
        let mut initiator = [0u8; MAX_HOST_NAME_BYTES];
        let mut request = [0u8; MAX_HOST_NAME_BYTES];
        let Some((initiator_len, _)) = self.registrable_domain(initiator_host, &mut initiator)
        else {
            return true;
        };
        let Some((request_len, _)) = self.registrable_domain(request_host, &mut request) else {
            return true;
        };
        !initiator[..initiator_len].eq_ignore_ascii_case(&request[..request_len])
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn clear(&mut self) {
        self.cookies = [Cookie::EMPTY; MAX_COOKIES];
        self.count = 0;
    }

    pub fn cookie(&self, index: usize) -> Option<&Cookie> {
        if index < self.count {
            Some(&self.cookies[index])
        } else {
            None
        }
    }

    fn remove(&mut self, index: usize) {
        if index >= self.count {
            return;
        }
        for position in index..self.count - 1 {
            self.cookies[position] = self.cookies[position + 1];
        }
        self.count -= 1;
    }

    /// Parses and stores one `Set-Cookie` value for `url`.
    ///
    /// `now` is Unix seconds. A device with no wall clock passes zero; in
    /// that case a date-based expiry cannot honestly be evaluated, but
    /// `Max-Age=0` (the universal delete instruction) still takes effect.
    pub fn store(&mut self, url: &[u8], set_cookie: &[u8], now: u64) -> CookieOutcome {
        let Some(parsed) = parse_network_uri(url) else { return CookieOutcome::Rejected; };
        if !matches!(parsed.scheme, UriScheme::Http | UriScheme::Https) { return CookieOutcome::Rejected; }
        let host = lower_host(parsed.host);
        if host.is_empty() {
            return CookieOutcome::Rejected;
        }
        let mut registrable = [0u8; MAX_HOST_NAME_BYTES];
        let Some((registrable_len, answer)) = self.registrable_domain(host, &mut registrable)
        else {
            // WHY this refusal is fail-closed: without a registrable domain the
            // jar cannot tell a host from a public suffix, and a cookie that
            // crosses either boundary is shared with sites it never chose.
            return CookieOutcome::Rejected;
        };
        let request_path = if parsed.path.is_empty() {
            b"/" as &[u8]
        } else {
            parsed.path
        };

        let (pair, attributes) = match set_cookie.iter().position(|&b| b == b';') {
            Some(position) => (&set_cookie[..position], &set_cookie[position + 1..]),
            None => (set_cookie, &b""[..]),
        };
        let Some(equals) = pair.iter().position(|&b| b == b'=') else {
            return CookieOutcome::Rejected;
        };
        let name = trim_ascii(&pair[..equals]);
        let value = trim_ascii(&pair[equals + 1..]);
        if !is_token(name) || !is_cookie_value(value) {
            return CookieOutcome::Rejected;
        }
        if name.len() > COOKIE_NAME_MAX || value.len() > COOKIE_VALUE_MAX {
            return CookieOutcome::Rejected;
        }

        let mut domain = host;
        let mut host_only = true;
        let mut saw_domain = false;
        let mut path: &[u8] = default_cookie_path(request_path);
        let mut secure = false;
        let mut http_only = false;
        let mut same_site = SameSitePolicy::Lax;
        let mut expires = u64::MAX;
        let mut expired_now = false;
        let mut saw_max_age = false;
        // RFC 6265bis §5.5 "Set-Cookie over a non-secure channel": a cookie
        // with the Secure attribute set over plaintext HTTP is discarded, so a
        // network attacker cannot create or overwrite Secure cookies.
        let secure_origin = parsed.scheme == UriScheme::Https;

        for attribute in attributes.split(|&b| b == b';') {
            let attribute = trim_ascii(attribute);
            if attribute.is_empty() {
                continue;
            }
            let (key, value) = match attribute.iter().position(|&b| b == b'=') {
                Some(position) => (
                    trim_ascii(&attribute[..position]),
                    trim_ascii(&attribute[position + 1..]),
                ),
                None => (attribute, &b""[..]),
            };
            if key.eq_ignore_ascii_case(b"secure") {
                if !secure_origin {
                    return CookieOutcome::Rejected;
                }
                secure = true;
            } else if key.eq_ignore_ascii_case(b"httponly") {
                http_only = true;
            } else if key.eq_ignore_ascii_case(b"samesite") {
                same_site = parse_same_site(value);
            } else if key.eq_ignore_ascii_case(b"domain") {
                let mut candidate = value;
                if candidate.starts_with(b".") {
                    candidate = &candidate[1..];
                }
                let candidate = lower_host(candidate);
                // WHY only the host or its registrable domain: a Domain
                // attribute may widen a cookie to siblings, but not past the
                // boundary every site under the suffix shares. A host whose
                // suffix came from the default rule is its own registrable
                // domain, so there the attribute may not widen the cookie
                // at all.
                if candidate.is_empty()
                    || !domain_matches(host, candidate)
                    || (!candidate.eq_ignore_ascii_case(host)
                        && !candidate.eq_ignore_ascii_case(&registrable[..registrable_len]))
                {
                    return CookieOutcome::Rejected;
                }
                saw_domain = true;
                // WHY the default rule keeps the cookie with its host: the
                // browser has not been told where the public suffix ends, so
                // the host it is looking at may itself be a public suffix. A
                // cookie scoped to it would travel to every host beneath it,
                // so the attribute is read and the cookie does not widen.
                match answer {
                    PublicSuffixAnswer::DefaultRule { .. } => {}
                    _ => {
                        domain = candidate;
                        host_only = false;
                    }
                }
            } else if key.eq_ignore_ascii_case(b"path") {
                if value.starts_with(b"/") && value.len() <= COOKIE_PATH_MAX {
                    path = value;
                }
            } else if key.eq_ignore_ascii_case(b"max-age") {
                if let Some(seconds) = parse_i64(value) {
                    saw_max_age = true;
                    if seconds <= 0 {
                        expires = 0;
                        expired_now = true;
                    } else if now > 0 {
                        expires = now.saturating_add(seconds as u64);
                        expired_now = false;
                    } else {
                        expires = u64::MAX;
                        expired_now = false;
                    }
                }
            } else if key.eq_ignore_ascii_case(b"expires") {
                if !saw_max_age {
                    if let Some(stamp) = parse_http_date(value) {
                        expires = stamp;
                        if now > 0 && stamp <= now {
                            expired_now = true;
                        }
                    }
                }
            }
        }

        // RFC 6265bis §5.3: enforce __Secure- and __Host- cookie prefix invariants.
        if name.len() >= 9 && name[..9].eq_ignore_ascii_case(b"__secure-") && !secure {
            return CookieOutcome::Rejected;
        }
        if name.len() >= 7
            && name[..7].eq_ignore_ascii_case(b"__host-")
            && (!secure || saw_domain || path != b"/")
        {
            return CookieOutcome::Rejected;
        }

        // RFC 6265bis §5.6: a `SameSite=None` cookie is only accepted when it
        // is also `Secure`. Without that rule a site could set a cookie that
        // is sent on every cross-site request, over plaintext as well.
        if same_site == SameSitePolicy::None && !secure {
            return CookieOutcome::Rejected;
        }

        let existing = self.find(name, domain, path);
        if expired_now || (now > 0 && expires != u64::MAX && expires <= now) {
            if let Some(index) = existing {
                self.remove(index);
            }
            return CookieOutcome::Deleted;
        }

        let mut cookie = Cookie::EMPTY;
        cookie.name[..name.len()].copy_from_slice(name);
        cookie.name_len = name.len();
        cookie.value[..value.len()].copy_from_slice(value);
        cookie.value_len = value.len();
        cookie.domain[..domain.len()].copy_from_slice(domain);
        cookie.domain_len = domain.len();
        cookie.path[..path.len()].copy_from_slice(path);
        cookie.path_len = path.len();
        cookie.host_only = host_only;
        cookie.secure = secure;
        cookie.http_only = http_only;
        cookie.same_site = same_site;
        cookie.expires = expires;
        cookie.created = self.next_created;
        self.next_created = self.next_created.saturating_add(1);

        if let Some(index) = existing {
            self.cookies[index] = cookie;
            return CookieOutcome::Stored;
        }
        if self.count < MAX_COOKIES {
            self.cookies[self.count] = cookie;
            self.count += 1;
            return CookieOutcome::Stored;
        }
        // The jar is bounded. The oldest cookie is evicted, not the new one
        // silently dropped, so a server's newest state survives.
        let mut oldest = 0usize;
        for index in 1..self.count {
            if self.cookies[index].created < self.cookies[oldest].created {
                oldest = index;
            }
        }
        self.cookies[oldest] = cookie;
        CookieOutcome::Stored
    }

    fn find(&self, name: &[u8], domain: &[u8], path: &[u8]) -> Option<usize> {
        for index in 0..self.count {
            let cookie = &self.cookies[index];
            if cookie.name() == name
                && cookie.domain().eq_ignore_ascii_case(domain)
                && cookie.path() == path
            {
                return Some(index);
            }
        }
        None
    }

    /// Writes the `Cookie` header value for `url`, longest path first.
    ///
    /// Returns zero when no cookie applies. The caller decides whether to
    /// send the header at all.
    pub fn header_for(&mut self, url: &[u8], now: u64, out: &mut [u8]) -> usize {
        self.header_for_request(url, false, true, true, now, out)
    }

    /// Writes the `Cookie` header value for `url`, longest path first,
    /// enforcing SameSite under the request's own context.
    ///
    /// `is_cross_site` says whether the request's origin is a different site
    /// from the one that initiated it, `is_top_level_navigation` says whether
    /// the request is a navigation the person can see, and `is_safe_method`
    /// says whether the request's method is one that does not change state.
    ///
    /// WHY all three are needed: `Strict` cookies never leave their site,
    /// `Lax` cookies leave it only on a top-level navigation with a safe
    /// method, and `None` cookies leave it on any request. A request that
    /// only knows its method cannot answer that.
    pub fn header_for_request(
        &mut self,
        url: &[u8],
        is_cross_site: bool,
        is_top_level_navigation: bool,
        is_safe_method: bool,
        now: u64,
        out: &mut [u8],
    ) -> usize {
        self.remove_expired(now);
        let Some(parsed) = parse_network_uri(url) else { return 0; };
        if !matches!(parsed.scheme, UriScheme::Http | UriScheme::Https) { return 0; }
        let host = lower_host(parsed.host);
        if host.is_empty() {
            return 0;
        }
        let request_path = if parsed.path.is_empty() {
            b"/" as &[u8]
        } else {
            parsed.path
        };
        let secure_request = parsed.scheme == UriScheme::Https;

        let mut emitted = [false; MAX_COOKIES];
        let mut written = 0usize;
        let mut emitted_any = false;
        for _ in 0..self.count {
            let mut best: Option<usize> = None;
            for index in 0..self.count {
                if emitted[index] {
                    continue;
                }
                let cookie = &self.cookies[index];
                if cookie.host_only {
                    if !cookie.domain().eq_ignore_ascii_case(host) {
                        continue;
                    }
                } else if !domain_matches(host, cookie.domain()) {
                    continue;
                }
                if !path_matches(request_path, cookie.path()) {
                    continue;
                }
                if cookie.secure && !secure_request {
                    continue;
                }
                if is_cross_site {
                    match cookie.same_site {
                        SameSitePolicy::Strict => continue,
                        SameSitePolicy::Lax => {
                            // WHY the navigation matters and not only the
                            // method: a `Lax` cookie is sent on a top-level
                            // navigation the person started, not on a request
                            // the page made for itself.
                            if !(is_top_level_navigation && is_safe_method) {
                                continue;
                            }
                        }
                        SameSitePolicy::None => {}
                    }
                }
                match best {
                    Some(current) if self.cookies[current].path_len >= cookie.path_len => {}
                    _ => best = Some(index),
                }
            }
            let Some(index) = best else {
                break;
            };
            emitted[index] = true;
            let cookie = &self.cookies[index];
            // The '=' is part of the pair; the separator belongs only to a
            // pair that follows another. Counting both wrong skipped a
            // cookie one byte too late and wrote past the buffer.
            let needed = cookie.name_len + cookie.value_len + 1 + if emitted_any { 2 } else { 0 };
            if written + needed > out.len() {
                continue;
            }
            if emitted_any {
                out[written] = b';';
                out[written + 1] = b' ';
                written += 2;
            }
            out[written..written + cookie.name_len].copy_from_slice(cookie.name());
            written += cookie.name_len;
            out[written] = b'=';
            written += 1;
            out[written..written + cookie.value_len].copy_from_slice(cookie.value());
            written += cookie.value_len;
            emitted_any = true;
        }
        written
    }

    /// Removes the cookies whose expiry has passed, reporting how many went.
    ///
    /// WHY the jar does this itself: a cookie that has run out is gone, and
    /// the file that holds the jar has to learn that it is gone, so the
    /// caller is told what the request changed.
    ///
    /// WHY a device with no clock removes nothing: `now` of zero means the
    /// device could not read the wall clock, and an expiry it cannot date
    /// cannot honestly be judged. The same rule the header builder follows
    /// is the rule the jar follows.
    pub fn remove_expired(&mut self, now: u64) -> usize {
        if now == 0 {
            return 0;
        }
        let mut removed = 0usize;
        let mut index = 0usize;
        while index < self.count {
            let expires = self.cookies[index].expires;
            if expires != u64::MAX && expires <= now {
                self.remove(index);
                removed += 1;
                continue;
            }
            index += 1;
        }
        removed
    }

    /// How many of the jar's cookies carry an expiry.
    ///
    /// WHY this is asked: a cookie with no expiry belongs to the browsing
    /// session that received it, and a file that carried it would bring it
    /// back after the process that was meant to end it.
    pub fn persistent_count(&self) -> usize {
        let mut count = 0usize;
        for index in 0..self.count {
            if self.cookies[index].expires != u64::MAX {
                count += 1;
            }
        }
        count
    }

    /// Writes the jar's persistent cookies into `out` in the versioned
    /// `ICKJ` format.
    ///
    /// WHY a session cookie is left out: the jar keeps `expires` at
    /// `u64::MAX` for a cookie the origin gave no expiry to. Such a cookie
    /// belongs to the browsing session that received it, and a file that
    /// carried it would hand it back after the process that was supposed to
    /// end it -- which is not what the person agreed to. The jar does
    /// distinguish the two: `u64::MAX` is the session cookie's own marker,
    /// and every other value is the Unix second the cookie runs out at.
    ///
    /// WHY the file is written whole or not at all: a record that does not
    /// fit ends the file at the last record that did. The header then names
    /// exactly the records that are there, and the caller is told how many
    /// were left out, so a jar that is too large is refused in words rather
    /// than written as a file that does not describe itself.
    ///
    /// WHY the header is written last: the payload length and the record
    /// count are only known once the records that fit have been written.
    pub fn serialize(&self, out: &mut [u8]) -> CookieSerializeOutcome {
        let frame_end = out.len().saturating_sub(COOKIE_JAR_CHECKSUM_BYTES);
        if frame_end < COOKIE_JAR_HEADER_BYTES {
            return CookieSerializeOutcome::Refused;
        }
        let mut cursor = COOKIE_JAR_HEADER_BYTES;
        let mut written = 0usize;
        let mut dropped = 0usize;
        for index in 0..self.count {
            let cookie = &self.cookies[index];
            if cookie.expires == u64::MAX {
                continue;
            }
            let needed = COOKIE_RECORD_HEADER_BYTES
                + cookie.name_len
                + cookie.value_len
                + cookie.domain_len
                + cookie.path_len;
            if cursor + needed > frame_end {
                // WHY the rest are counted here: the refusal has to say how
                // many cookies did not fit, not merely that some did.
                for rest in index..self.count {
                    if self.cookies[rest].expires != u64::MAX {
                        dropped += 1;
                    }
                }
                break;
            }
            out[cursor] = cookie.name_len as u8;
            out[cursor + 1] = cookie.value_len as u8;
            out[cursor + 2] = cookie.domain_len as u8;
            out[cursor + 3] = cookie.path_len as u8;
            let mut flags = 0u8;
            if cookie.host_only {
                flags |= COOKIE_FLAG_HOST_ONLY;
            }
            if cookie.secure {
                flags |= COOKIE_FLAG_SECURE;
            }
            if cookie.http_only {
                flags |= COOKIE_FLAG_HTTP_ONLY;
            }
            out[cursor + 4] = flags;
            out[cursor + 5] = same_site_code(cookie.same_site);
            out[cursor + 6] = 0;
            out[cursor + 7] = 0;
            out[cursor + 8..cursor + 16].copy_from_slice(&cookie.expires.to_le_bytes());
            out[cursor + 16..cursor + 24].copy_from_slice(&cookie.created.to_le_bytes());
            cursor += COOKIE_RECORD_HEADER_BYTES;
            out[cursor..cursor + cookie.name_len].copy_from_slice(&cookie.name[..cookie.name_len]);
            cursor += cookie.name_len;
            out[cursor..cursor + cookie.value_len]
                .copy_from_slice(&cookie.value[..cookie.value_len]);
            cursor += cookie.value_len;
            out[cursor..cursor + cookie.domain_len]
                .copy_from_slice(&cookie.domain[..cookie.domain_len]);
            cursor += cookie.domain_len;
            out[cursor..cursor + cookie.path_len].copy_from_slice(&cookie.path[..cookie.path_len]);
            cursor += cookie.path_len;
            written += 1;
        }

        let payload_len = cursor - COOKIE_JAR_HEADER_BYTES;
        out[0..4].copy_from_slice(&COOKIE_JAR_MAGIC);
        out[4..6].copy_from_slice(&COOKIE_JAR_VERSION.to_le_bytes());
        out[6..8].copy_from_slice(&0u16.to_le_bytes());
        out[8..12].copy_from_slice(&(payload_len as u32).to_le_bytes());
        out[12] = written as u8;
        out[13] = 0;
        let checksum = cookie_jar_fnv1a32(&out[..cursor]);
        out[cursor..cursor + COOKIE_JAR_CHECKSUM_BYTES].copy_from_slice(&checksum.to_le_bytes());
        let bytes = cursor + COOKIE_JAR_CHECKSUM_BYTES;
        if dropped == 0 {
            CookieSerializeOutcome::Complete { bytes }
        } else {
            CookieSerializeOutcome::Truncated {
                bytes,
                written,
                dropped,
            }
        }
    }

    /// Reads a persisted jar from `data`, replacing what the jar holds.
    ///
    /// `now` is Unix seconds. A cookie whose expiry has already passed is
    /// not restored; a device with no wall clock passes zero and cannot
    /// honestly judge an expiry, so it restores what is there and lets the
    /// jar's own expiry rule decide later.
    ///
    /// WHY a refused file leaves the jar empty: a jar that kept half of a
    /// file it could not read would send cookies the person never agreed to
    /// keep. An empty jar is the honest answer to a file the browser does
    /// not understand, and it is the only answer that cannot leak.
    pub fn deserialize_into(&mut self, data: &[u8], now: u64) -> bool {
        if self.load_cookie_frame(data, now) {
            return true;
        }
        self.clear();
        false
    }

    /// Whether a stored domain is one the jar would have accepted.
    ///
    /// WHY the jar asks again on the way in: the domain a cookie carries is
    /// the scope it travels in, and a file that named a public suffix or an
    /// address would hand the cookie a wider scope than any origin was
    /// allowed to give it.
    fn domain_may_hold_a_cookie(&self, domain: &[u8]) -> bool {
        if !is_valid_tls_server_name(domain) {
            return false;
        }
        let mut registrable = [0u8; MAX_HOST_NAME_BYTES];
        self.registrable_domain(domain, &mut registrable).is_some()
    }

    /// Whether the suffix of `domain` came from the default rule.
    ///
    /// WHY a restored cookie has to be asked about this: a cookie whose scope
    /// is wider than its host is only safe when the browser knows where the
    /// public suffix ends. Under the default rule it does not know, so a
    /// cookie that claims a wider scope is refused rather than restored.
    fn suffix_came_from_the_default_rule(&self, domain: &[u8]) -> bool {
        let mut suffix = [0u8; MAX_HOST_NAME_BYTES];
        matches!(
            self.suffix_source.public_suffix(domain, &mut suffix),
            PublicSuffixAnswer::DefaultRule { .. }
        )
    }

    /// Reads and validates a persisted jar, committing it only if the whole
    /// frame is accounted for.
    fn load_cookie_frame(&mut self, data: &[u8], now: u64) -> bool {
        if data.len() < COOKIE_JAR_HEADER_BYTES + COOKIE_JAR_CHECKSUM_BYTES {
            return false;
        }
        if data[0..4] != COOKIE_JAR_MAGIC {
            return false;
        }
        let version = u16::from_le_bytes([data[4], data[5]]);
        if version != COOKIE_JAR_VERSION {
            return false;
        }
        // WHY the reserved bytes have to be zero: a byte this build does not
        // know what it means is a byte this build cannot refuse correctly.
        if data[6] != 0 || data[7] != 0 || data[13] != 0 {
            return false;
        }
        let payload_len = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
        let Some(payload_end) = COOKIE_JAR_HEADER_BYTES.checked_add(payload_len) else {
            return false;
        };
        let Some(frame_end) = payload_end.checked_add(COOKIE_JAR_CHECKSUM_BYTES) else {
            return false;
        };
        if frame_end > data.len() {
            return false;
        }
        let expected = u32::from_le_bytes([
            data[payload_end],
            data[payload_end + 1],
            data[payload_end + 2],
            data[payload_end + 3],
        ]);
        if cookie_jar_fnv1a32(&data[..payload_end]) != expected {
            return false;
        }
        let count = data[12] as usize;
        if count > MAX_COOKIES {
            return false;
        }
        // The records are walked before any of them is committed, so a file
        // whose count does not match its bytes is refused whole.
        let mut cursor = COOKIE_JAR_HEADER_BYTES;
        for _ in 0..count {
            if cursor + COOKIE_RECORD_HEADER_BYTES > payload_end {
                return false;
            }
            let name_len = data[cursor] as usize;
            let value_len = data[cursor + 1] as usize;
            let domain_len = data[cursor + 2] as usize;
            let path_len = data[cursor + 3] as usize;
            let flags = data[cursor + 4];
            let same_site = data[cursor + 5];
            if data[cursor + 6] != 0 || data[cursor + 7] != 0 {
                return false;
            }
            if flags & !COOKIE_FLAG_KNOWN != 0 {
                return false;
            }
            if same_site_from_code(same_site).is_none() {
                return false;
            }
            if name_len == 0
                || name_len > COOKIE_NAME_MAX
                || value_len > COOKIE_VALUE_MAX
                || domain_len == 0
                || domain_len > COOKIE_DOMAIN_MAX
                || path_len == 0
                || path_len > COOKIE_PATH_MAX
            {
                return false;
            }
            let expires = u64::from_le_bytes([
                data[cursor + 8],
                data[cursor + 9],
                data[cursor + 10],
                data[cursor + 11],
                data[cursor + 12],
                data[cursor + 13],
                data[cursor + 14],
                data[cursor + 15],
            ]);
            let created = u64::from_le_bytes([
                data[cursor + 16],
                data[cursor + 17],
                data[cursor + 18],
                data[cursor + 19],
                data[cursor + 20],
                data[cursor + 21],
                data[cursor + 22],
                data[cursor + 23],
            ]);
            // WHY the expiry is checked here: a session cookie is
            // `u64::MAX` and must not outlive the process, and an expiry of
            // zero is a cookie the origin ended before it was ever stored.
            if expires == u64::MAX || expires == 0 || created == 0 {
                return false;
            }
            cursor += COOKIE_RECORD_HEADER_BYTES;
            let Some(next) = cursor.checked_add(name_len + value_len + domain_len + path_len)
            else {
                return false;
            };
            if next > payload_end {
                return false;
            }
            let name = &data[cursor..cursor + name_len];
            let value = &data[cursor + name_len..cursor + name_len + value_len];
            let domain =
                &data[cursor + name_len + value_len..cursor + name_len + value_len + domain_len];
            let path = &data[cursor + name_len + value_len + domain_len..next];
            if !is_token(name) || !is_cookie_value(value) || !path.starts_with(b"/") {
                return false;
            }
            if !self.domain_may_hold_a_cookie(domain) {
                return false;
            }
            // WHY a cookie that claims a wider scope is refused here: the
            // file is not the origin that set the cookie, so the only thing
            // that keeps its scope honest is the jar's own rule. Under the
            // default rule the browser does not know where the public suffix
            // ends, so a cookie wider than its host is refused.
            if flags & COOKIE_FLAG_HOST_ONLY == 0 && self.suffix_came_from_the_default_rule(domain)
            {
                return false;
            }
            cursor = next;
        }
        if cursor != payload_end {
            return false;
        }
        self.commit_cookie_frame(data, count, now)
    }

    /// Copies the records of a validated frame into the jar.
    fn commit_cookie_frame(&mut self, data: &[u8], count: usize, now: u64) -> bool {
        let mut cursor = COOKIE_JAR_HEADER_BYTES;
        let mut restored = 0usize;
        let mut next_created = 1u64;
        for _ in 0..count {
            let name_len = data[cursor] as usize;
            let value_len = data[cursor + 1] as usize;
            let domain_len = data[cursor + 2] as usize;
            let path_len = data[cursor + 3] as usize;
            let flags = data[cursor + 4];
            let same_site = same_site_from_code(data[cursor + 5]).unwrap_or(SameSitePolicy::Lax);
            let expires = u64::from_le_bytes([
                data[cursor + 8],
                data[cursor + 9],
                data[cursor + 10],
                data[cursor + 11],
                data[cursor + 12],
                data[cursor + 13],
                data[cursor + 14],
                data[cursor + 15],
            ]);
            let created = u64::from_le_bytes([
                data[cursor + 16],
                data[cursor + 17],
                data[cursor + 18],
                data[cursor + 19],
                data[cursor + 20],
                data[cursor + 21],
                data[cursor + 22],
                data[cursor + 23],
            ]);
            cursor += COOKIE_RECORD_HEADER_BYTES;
            let name = &data[cursor..cursor + name_len];
            let value = &data[cursor + name_len..cursor + name_len + value_len];
            let domain =
                &data[cursor + name_len + value_len..cursor + name_len + value_len + domain_len];
            let path = &data[cursor + name_len + value_len + domain_len
                ..cursor + name_len + value_len + domain_len + path_len];
            cursor += name_len + value_len + domain_len + path_len;
            // WHY an expired cookie is left out rather than restored and
            // removed later: the file says it has run out, and a jar that
            // restored it would hold a cookie the origin has already ended.
            if now > 0 && expires <= now {
                continue;
            }
            let mut cookie = Cookie::EMPTY;
            cookie.name[..name_len].copy_from_slice(name);
            cookie.name_len = name_len;
            cookie.value[..value_len].copy_from_slice(value);
            cookie.value_len = value_len;
            cookie.domain[..domain_len].copy_from_slice(domain);
            cookie.domain_len = domain_len;
            cookie.path[..path_len].copy_from_slice(path);
            cookie.path_len = path_len;
            cookie.host_only = flags & COOKIE_FLAG_HOST_ONLY != 0;
            cookie.secure = flags & COOKIE_FLAG_SECURE != 0;
            cookie.http_only = flags & COOKIE_FLAG_HTTP_ONLY != 0;
            cookie.same_site = same_site;
            cookie.expires = expires;
            cookie.created = created;
            self.cookies[restored] = cookie;
            restored += 1;
            // WHY the sequence continues past the restored cookies: the
            // jar evicts the oldest cookie when it is full, and a new
            // cookie that was given an older number than a restored one
            // would be the one thrown away.
            next_created = next_created.max(created.saturating_add(1));
        }
        let previous = self.count;
        for slot in restored..previous.max(restored) {
            self.cookies[slot] = Cookie::EMPTY;
        }
        self.count = restored;
        self.next_created = next_created;
        true
    }
}

fn is_token(name: &[u8]) -> bool {
    !name.is_empty()
        && name.iter().all(|&byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_cookie_octet(byte: u8) -> bool {
    byte == 0x21
        || (0x23..=0x2B).contains(&byte)
        || (0x2D..=0x3A).contains(&byte)
        || (0x3C..=0x5B).contains(&byte)
        || (0x5D..=0x7E).contains(&byte)
}

fn is_cookie_value(value: &[u8]) -> bool {
    // RFC 6265 §4.1.1: cookie-value = *cookie-octet / ( DQUOTE *cookie-octet DQUOTE )
    let inner = if value.len() >= 2 && value[0] == b'"' && value[value.len() - 1] == b'"' {
        &value[1..value.len() - 1]
    } else {
        value
    };
    inner.iter().all(|&byte| is_cookie_octet(byte))
}

fn lower_host(raw: &[u8]) -> &[u8] {
    // The caller compares and stores a lower-case host. Trimming happens in
    // place at the call sites; the jar only needs case-insensitive compares
    // for the wire host, so this returns the original slice.
    raw
}

/// RFC 6265 5.1.3 domain matching. The stored domain is compared
/// case-insensitively because host names are.
pub fn domain_matches(host: &[u8], domain: &[u8]) -> bool {
    if host.eq_ignore_ascii_case(domain) {
        return true;
    }
    host.len() > domain.len()
        && host[host.len() - domain.len() - 1] == b'.'
        && host[host.len() - domain.len()..].eq_ignore_ascii_case(domain)
}

/// RFC 6265 5.1.4 path matching.
pub fn path_matches(request_path: &[u8], cookie_path: &[u8]) -> bool {
    if request_path == cookie_path {
        return true;
    }
    if !request_path.starts_with(cookie_path) {
        return false;
    }
    cookie_path.ends_with(b"/") || request_path.get(cookie_path.len()) == Some(&b'/')
}

fn default_cookie_path(request_path: &[u8]) -> &[u8] {
    if !request_path.starts_with(b"/") {
        return b"/";
    }
    match request_path.iter().rposition(|&b| b == b'/') {
        Some(0) | None => b"/",
        Some(position) => &request_path[..position],
    }
}

fn parse_i64(raw: &[u8]) -> Option<i64> {
    let raw = trim_ascii(raw);
    if raw.is_empty() {
        return None;
    }
    let (negative, digits) = match raw[0] {
        b'-' => (true, &raw[1..]),
        b'+' => (false, &raw[1..]),
        _ => (false, raw),
    };
    if digits.is_empty() {
        return None;
    }
    let mut value = 0i64;
    for &byte in digits {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add((byte - b'0') as i64)?;
    }
    Some(if negative { -value } else { value })
}

fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    // WHY every step is checked: the year is attacker-controlled (a Set-Cookie
    // the page reached), and the era is multiplied by 146_097 below. A year
    // large enough to overflow that multiply must stop the conversion, not
    // panic the browser or wrap to a garbage expiry. `None` is the same answer
    // an unreadable date gives, and the caller keeps the cookie as a session
    // cookie.
    let year = year.checked_sub(if month <= 2 { 1 } else { 0 })?;
    let era = if year >= 0 {
        year
    } else {
        year.checked_sub(399)?
    } / 400;
    let year_of_era = year.checked_sub(era.checked_mul(400)?)?;
    let adjusted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = adjusted_month
        .checked_mul(153)?
        .checked_add(2)?
        .checked_div(5)?
        .checked_add(day)?
        .checked_sub(1)?;
    let day_of_era = year_of_era
        .checked_mul(365)?
        .checked_add(year_of_era.checked_div(4)?)?
        .checked_sub(year_of_era.checked_div(100)?)?
        .checked_add(day_of_year)?;
    era.checked_mul(146_097)?
        .checked_add(day_of_era)?
        .checked_sub(719_468)
}

/// Parses IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) and the hyphenated
/// cookie date variant (`Thu, 01-Jan-1970 00:00:00 GMT`, RFC 850 / Netscape).
///
/// A cookie whose expiry the browser cannot read is kept as a session cookie
/// rather than deleted or given an invented date.
pub fn parse_http_date(raw: &[u8]) -> Option<u64> {
    let mut fields = [&b""[..]; 5];
    let mut count = 0usize;
    for token in raw.split(|&b| b == b' ') {
        let token = trim_ascii(token);
        if token.is_empty() || token.eq_ignore_ascii_case(b"gmt") || token.eq_ignore_ascii_case(b"utc") {
            continue;
        }
        if count < fields.len() {
            fields[count] = token;
            count += 1;
        }
    }
    // Either "Wdy, DD Mon YYYY HH:MM:SS", "DD Mon YYYY HH:MM:SS", or "Wdy, DD-Mon-YYYY HH:MM:SS".
    let mut index = 0usize;
    if fields[0].ends_with(b",") || (fields[0].len() >= 3 && !fields[0][0].is_ascii_digit()) {
        index = 1;
    }
    if count <= index {
        return None;
    }
    let (day_bytes, month_bytes, year_bytes, time_bytes) = if fields[index].contains(&b'-') {
        if count < index + 2 {
            return None;
        }
        let mut date_parts = fields[index].split(|&b| b == b'-');
        let d = date_parts.next()?;
        let m = date_parts.next()?;
        let y = date_parts.next()?;
        if date_parts.next().is_some() {
            return None;
        }
        (d, m, y, fields[index + 1])
    } else {
        if count < index + 4 {
            return None;
        }
        (fields[index], fields[index + 1], fields[index + 2], fields[index + 3])
    };
    let day = parse_i64(day_bytes)?;
    let month = if month_bytes.eq_ignore_ascii_case(b"jan") {
        1
    } else if month_bytes.eq_ignore_ascii_case(b"feb") {
        2
    } else if month_bytes.eq_ignore_ascii_case(b"mar") {
        3
    } else if month_bytes.eq_ignore_ascii_case(b"apr") {
        4
    } else if month_bytes.eq_ignore_ascii_case(b"may") {
        5
    } else if month_bytes.eq_ignore_ascii_case(b"jun") {
        6
    } else if month_bytes.eq_ignore_ascii_case(b"jul") {
        7
    } else if month_bytes.eq_ignore_ascii_case(b"aug") {
        8
    } else if month_bytes.eq_ignore_ascii_case(b"sep") {
        9
    } else if month_bytes.eq_ignore_ascii_case(b"oct") {
        10
    } else if month_bytes.eq_ignore_ascii_case(b"nov") {
        11
    } else if month_bytes.eq_ignore_ascii_case(b"dec") {
        12
    } else {
        return None;
    };
    let raw_year = parse_i64(year_bytes)?;
    // RFC 6265 §5.1.1 two-digit year normalization.
    let year = if year_bytes.len() <= 2 && (0..=99).contains(&raw_year) {
        if raw_year <= 69 {
            2000 + raw_year
        } else {
            1900 + raw_year
        }
    } else {
        raw_year
    };
    let mut time = time_bytes.split(|&b| b == b':');
    let hour = parse_i64(time.next()?)?;
    let minute = parse_i64(time.next()?)?;
    let second = parse_i64(time.next()?)?;
    if !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    let seconds = days
        .checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)?;
    if seconds < 0 {
        None
    } else {
        Some(seconds as u64)
    }
}

// =============================================================================
// Forms
// =============================================================================

fn hex_digit(value: u8) -> u8 {
    if value < 10 {
        b'0' + value
    } else {
        b'A' + (value - 10)
    }
}

fn append(out: &mut [u8], at: &mut usize, bytes: &[u8]) -> bool {
    if *at + bytes.len() > out.len() {
        return false;
    }
    out[*at..*at + bytes.len()].copy_from_slice(bytes);
    *at += bytes.len();
    true
}

/// Percent-encodes one form component into `out`, appending at `at`.
pub fn urlencode_component(raw: &[u8], out: &mut [u8], at: &mut usize) -> bool {
    for &byte in raw {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                if !append(out, at, &[byte]) {
                    return false;
                }
            }
            b' ' => {
                if !append(out, at, b"+") {
                    return false;
                }
            }
            _ => {
                if !append(
                    out,
                    at,
                    &[b'%', hex_digit(byte >> 4), hex_digit(byte & 0x0F)],
                ) {
                    return false;
                }
            }
        }
    }
    true
}

/// Encodes `application/x-www-form-urlencoded` pairs.
pub fn form_urlencode(pairs: &[(&[u8], &[u8])], out: &mut [u8]) -> Option<usize> {
    let mut written = 0usize;
    for (index, (name, value)) in pairs.iter().enumerate() {
        if index > 0 && !append(out, &mut written, b"&") {
            return None;
        }
        if !urlencode_component(name, out, &mut written)
            || !append(out, &mut written, b"=")
            || !urlencode_component(value, out, &mut written)
        {
            return None;
        }
    }
    Some(written)
}

/// Builds a GET URL from an action and form fields.
pub fn form_urlencode_url(
    action: &[u8],
    pairs: &[(&[u8], &[u8])],
    out: &mut [u8],
) -> Option<usize> {
    let mut written = 0usize;
    if !append(out, &mut written, action) {
        return None;
    }
    let separator = if action.contains(&b'?') {
        b"&" as &[u8]
    } else {
        b"?" as &[u8]
    };
    if !append(out, &mut written, separator) {
        return None;
    }
    for (index, (name, value)) in pairs.iter().enumerate() {
        if index > 0 && !append(out, &mut written, b"&") {
            return None;
        }
        if !urlencode_component(name, out, &mut written)
            || !append(out, &mut written, b"=")
            || !urlencode_component(value, out, &mut written)
        {
            return None;
        }
    }
    Some(written)
}

/// The boundary every multipart body from this browser uses.
pub const MULTIPART_BOUNDARY: &[u8] = b"----InterOSFormBoundary8d2b";

/// One file part of a multipart form.
pub struct MultipartFile<'a> {
    pub field: &'a [u8],
    pub filename: &'a [u8],
    pub content_type: &'a [u8],
    pub data: &'a [u8],
}

fn safe_part_name(raw: &[u8], fallback: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut written = 0usize;
    for &byte in raw {
        let byte = if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_') {
            byte
        } else if byte == b' ' {
            b'_'
        } else {
            continue;
        };
        if written >= out.len() {
            return None;
        }
        out[written] = byte;
        written += 1;
    }
    if written == 0 {
        if fallback.len() > out.len() {
            return None;
        }
        out[..fallback.len()].copy_from_slice(fallback);
        written = fallback.len();
    }
    Some(written)
}

fn file_basename(raw: &[u8]) -> &[u8] {
    match raw.iter().rposition(|&b| b == b'/' || b == b'\\') {
        Some(position) => &raw[position + 1..],
        None => raw,
    }
}

/// Encodes a bounded `multipart/form-data` body.
///
/// Names and file names are reduced to a safe header alphabet and a file
/// name is reduced to its last path component, so a form field cannot
/// inject a new header into the part.
pub fn multipart_body(
    fields: &[(&[u8], &[u8])],
    files: &[MultipartFile<'_>],
    out: &mut [u8],
) -> Option<usize> {
    let mut written = 0usize;
    let mut name = [0u8; 96];
    let mut file_name = [0u8; 128];
    let mut mime = [0u8; 96];
    for (field, value) in fields {
        let name_len = safe_part_name(field, b"field", &mut name)?;
        if !append(out, &mut written, b"--")
            || !append(out, &mut written, MULTIPART_BOUNDARY)
            || !append(
                out,
                &mut written,
                b"\r\nContent-Disposition: form-data; name=\"",
            )
            || !append(out, &mut written, &name[..name_len])
            || !append(out, &mut written, b"\"\r\n\r\n")
            || !append(out, &mut written, value)
            || !append(out, &mut written, b"\r\n")
        {
            return None;
        }
    }
    for file in files {
        let name_len = safe_part_name(file.field, b"file", &mut name)?;
        let filename_len =
            safe_part_name(file_basename(file.filename), b"upload.bin", &mut file_name)?;
        let mime_len = safe_part_name(file.content_type, b"application/octet-stream", &mut mime)?;
        if !append(out, &mut written, b"--")
            || !append(out, &mut written, MULTIPART_BOUNDARY)
            || !append(
                out,
                &mut written,
                b"\r\nContent-Disposition: form-data; name=\"",
            )
            || !append(out, &mut written, &name[..name_len])
            || !append(out, &mut written, b"\"; filename=\"")
            || !append(out, &mut written, &file_name[..filename_len])
            || !append(out, &mut written, b"\"\r\nContent-Type: ")
            || !append(out, &mut written, &mime[..mime_len])
            || !append(out, &mut written, b"\r\n\r\n")
            || !append(out, &mut written, file.data)
            || !append(out, &mut written, b"\r\n")
        {
            return None;
        }
    }
    if !append(out, &mut written, b"--")
        || !append(out, &mut written, MULTIPART_BOUNDARY)
        || !append(out, &mut written, b"--\r\n")
    {
        return None;
    }
    Some(written)
}

// =============================================================================
// Gateway request formatting
// =============================================================================

fn append_component_encoded(target: &[u8], out: &mut [u8], at: &mut usize) {
    for &byte in target {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            if *at < out.len() {
                out[*at] = byte;
                *at += 1;
            }
        } else if *at + 3 <= out.len() {
            out[*at] = b'%';
            out[*at + 1] = hex_digit(byte >> 4);
            out[*at + 2] = hex_digit(byte & 0x0F);
            *at += 3;
        }
    }
}

/// Copies a header value, dropping control characters.
fn append_header_safe(out: &mut [u8], at: &mut usize, value: &[u8]) -> bool {
    for &byte in value {
        if byte == b'\r' || byte == b'\n' || byte == 0 {
            continue;
        }
        if *at >= out.len() {
            return false;
        }
        out[*at] = byte;
        *at += 1;
    }
    true
}

/// A request the browser sends to the Studio gateway.
pub struct ProxyRequest<'a> {
    pub method: HttpMethod,
    pub url: &'a [u8],
    pub body: &'a [u8],
    pub content_type: &'a [u8],
    pub cookie: &'a [u8],
    pub if_none_match: &'a [u8],
    pub if_modified_since: &'a [u8],
    pub accept_gzip: bool,
}

impl<'a> ProxyRequest<'a> {
    pub const fn get(url: &'a [u8]) -> Self {
        Self {
            method: HttpMethod::Get,
            url,
            body: b"",
            content_type: b"",
            cookie: b"",
            if_none_match: b"",
            if_modified_since: b"",
            accept_gzip: true,
        }
    }
}

/// A direct HTTP/1.1 request to an origin server (over TLS or plaintext TCP).
pub struct HttpRequest<'a> {
    pub method: HttpMethod,
    pub host: &'a [u8],
    pub path: &'a [u8],
    pub body: &'a [u8],
    pub content_type: &'a [u8],
    pub cookie: &'a [u8],
    pub if_none_match: &'a [u8],
    pub if_modified_since: &'a [u8],
    pub accept_gzip: bool,
}

impl<'a> HttpRequest<'a> {
    pub const fn get(host: &'a [u8], path: &'a [u8]) -> Self {
        Self {
            method: HttpMethod::Get,
            host,
            path,
            body: b"",
            content_type: b"",
            cookie: b"",
            if_none_match: b"",
            if_modified_since: b"",
            accept_gzip: true,
        }
    }
}

fn append_request_tail(
    out: &mut [u8],
    written: &mut usize,
    method: HttpMethod,
    accept_gzip: bool,
    cookie: &[u8],
    if_none_match: &[u8],
    if_modified_since: &[u8],
    content_type: &[u8],
    body: &[u8],
) -> bool {
    if !append(
        out,
        written,
        b"User-Agent: InterOS-Browser/1.0 (Mobile; Sovereign)\r\nAccept: text/html,text/gemini,text/plain,*/*\r\n",
    ) {
        return false;
    }
    if accept_gzip && !append(out, written, b"Accept-Encoding: gzip, deflate\r\n") {
        return false;
    }
    if !cookie.is_empty()
        && (!append(out, written, b"Cookie: ")
            || !append_header_safe(out, written, cookie)
            || !append(out, written, b"\r\n"))
    {
        return false;
    }
    if !if_none_match.is_empty()
        && (!append(out, written, b"If-None-Match: ")
            || !append_header_safe(out, written, if_none_match)
            || !append(out, written, b"\r\n"))
    {
        return false;
    }
    if !if_modified_since.is_empty()
        && (!append(out, written, b"If-Modified-Since: ")
            || !append_header_safe(out, written, if_modified_since)
            || !append(out, written, b"\r\n"))
    {
        return false;
    }
    if method == HttpMethod::Post {
        if !content_type.is_empty()
            && (!append(out, written, b"Content-Type: ")
                || !append_header_safe(out, written, content_type)
                || !append(out, written, b"\r\n"))
        {
            return false;
        }
        if !append(out, written, b"Content-Length: ") {
            return false;
        }
        let mut digits = [0u8; 20];
        let mut value = body.len();
        let mut count = 0usize;
        loop {
            digits[count] = b'0' + (value % 10) as u8;
            count += 1;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        while count > 0 {
            count -= 1;
            if *written >= out.len() {
                return false;
            }
            out[*written] = digits[count];
            *written += 1;
        }
        if !append(out, written, b"\r\n") {
            return false;
        }
    }
    if !append(out, written, b"Connection: close\r\n\r\n") {
        return false;
    }
    if method == HttpMethod::Post && !body.is_empty() {
        append(out, written, body);
    }
    true
}

/// Formats a direct HTTP/1.1 request carrying method, host, path, cookies,
/// validators, and optional POST body into `out` without heap allocation.
pub fn format_http_request(request: &HttpRequest<'_>, out: &mut [u8]) -> usize {
    let mut written = 0usize;
    let clean_path = if request.path.is_empty() {
        b"/" as &[u8]
    } else {
        request.path
    };
    if !append(out, &mut written, request.method.as_str())
        || !append(out, &mut written, b" ")
        || !append_header_safe(out, &mut written, clean_path)
        || !append(out, &mut written, b" HTTP/1.1\r\nHost: ")
        || !append_header_safe(out, &mut written, request.host)
        || !append(out, &mut written, b"\r\n")
    {
        return written;
    }
    let _ = append_request_tail(
        out,
        &mut written,
        request.method,
        request.accept_gzip,
        request.cookie,
        request.if_none_match,
        request.if_modified_since,
        request.content_type,
        request.body,
    );
    written
}

/// Formats a request to `/api/browser/proxy` carrying a method and body.
///
/// The target URL is percent-encoded in the query; cookies and validators
/// travel as ordinary request headers, which the gateway forwards.
pub fn format_proxy_request(request: &ProxyRequest<'_>, out: &mut [u8]) -> usize {
    let Some(parsed) = parse_network_uri(request.url) else { return 0; };
    if !matches!(parsed.scheme, UriScheme::Http | UriScheme::Https) { return 0; }
    let url = request.url.split(|&b| b == b'#').next().unwrap_or(&[]);
    let encoded_len = url.iter().map(|&b| if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') { 1usize } else { 3 }).sum::<usize>();
    let mut written = 0usize;
    if !append(out, &mut written, request.method.as_str())
        || !append(out, &mut written, b" /api/browser/proxy?url=")
        || encoded_len > out.len().saturating_sub(written)
    {
        return 0;
    }
    append_component_encoded(url, out, &mut written);
    if !append(out, &mut written, b" HTTP/1.1\r\nHost: 127.0.0.1:4300\r\n") {
        return 0;
    }
    if !append_request_tail(
        out,
        &mut written,
        request.method,
        request.accept_gzip,
        request.cookie,
        request.if_none_match,
        request.if_modified_since,
        request.content_type,
        request.body,
    ) { return 0; }
    written
}

/// Where a string field's value begins, and where it ends if the reply held
/// that far.
fn string_field_span(json: &[u8], key: &[u8]) -> Option<(usize, Option<usize>)> {
    if key.len() > 40 {
        return None;
    }
    let mut pattern = [0u8; 48];
    pattern[0] = b'"';
    pattern[1..1 + key.len()].copy_from_slice(key);
    pattern[1 + key.len()] = b'"';
    let pattern_len = key.len() + 2;
    let position = json
        .windows(pattern_len)
        .position(|w| w == &pattern[..pattern_len])?;
    let mut cursor = position + pattern_len;
    while cursor < json.len() && json[cursor].is_ascii_whitespace() {
        cursor += 1;
    }
    if cursor >= json.len() || json[cursor] != b':' {
        return None;
    }
    cursor += 1;
    while cursor < json.len() && json[cursor].is_ascii_whitespace() {
        cursor += 1;
    }
    if cursor >= json.len() || json[cursor] != b'"' {
        return None;
    }
    cursor += 1;
    let start = cursor;
    while cursor < json.len() {
        if json[cursor] == b'\\' {
            cursor += 2;
            continue;
        }
        if json[cursor] == b'"' {
            return Some((start, Some(cursor)));
        }
        cursor += 1;
    }
    Some((start, None))
}

/// Reads a string field from the gateway's JSON envelope.
///
/// The gateway only emits ASCII header values in these fields. The returned
/// slice is the raw text between the quotes; callers that need JSON unescape
/// (`html`) use the reader's existing extractor.
pub fn proxy_string_field<'a>(json: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let (start, end) = string_field_span(json, key)?;
    Some(&json[start..end?])
}

/// Reads a string field as far as the reply holds it.
///
/// WHY this sits beside the exact reader: a reply longer than the transport
/// buffer ends in the middle of its last field, and a caller that can use a
/// prefix of the text — a stylesheet, which is read as far as its own budget
/// anyway — loses the whole file to a missing quote. A caller that needs the
/// complete value asks [`proxy_string_field`] and is refused.
pub fn proxy_string_field_prefix<'a>(json: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let (start, _) = string_field_span(json, key)?;
    Some(&json[start..])
}

fn hex4(input: &[u8], at: usize) -> Option<u32> {
    if at + 4 > input.len() {
        return None;
    }
    let mut value = 0u32;
    for &byte in &input[at..at + 4] {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => return None,
        };
        value = value * 16 + digit as u32;
    }
    Some(value)
}

/// Decodes the JSON escapes in a string returned by [`proxy_string_field`].
///
/// Header values from the gateway are normally plain ASCII. This exists for
/// the one field that can legitimately contain a newline: the gateway joins
/// multiple `Set-Cookie` values with `\n`, which JSON escapes as `\n`.
pub fn unescape_json_string(input: &[u8], out: &mut [u8]) -> Option<usize> {
    let (written, stopped_early) = unescape_json_string_prefix(input, out);
    if stopped_early {
        None
    } else {
        Some(written)
    }
}

/// The body of [`unescape_json_string`], reporting a short write instead of
/// refusing it.
///
/// The flag says the text did not end here, either because `out` filled up or
/// because an escape it cannot read was reached. A caller that wants the whole
/// string uses the strict one; a caller with a fixed arena and a long file
/// takes the front of it and says so.
pub fn unescape_json_string_prefix(input: &[u8], out: &mut [u8]) -> (usize, bool) {
    let mut read = 0usize;
    let mut written = 0usize;
    while read < input.len() {
        let byte = input[read];
        if byte != b'\\' {
            if written >= out.len() {
                return (written, true);
            }
            out[written] = byte;
            written += 1;
            read += 1;
            continue;
        }
        if read + 1 >= input.len() {
            return (written, true);
        }
        let escaped = input[read + 1];
        read += 2;
        match escaped {
            b'"' | b'\\' | b'/' => {
                if written >= out.len() {
                    return (written, true);
                }
                out[written] = escaped;
                written += 1;
            }
            b'n' => {
                if written >= out.len() {
                    return (written, true);
                }
                out[written] = b'\n';
                written += 1;
            }
            b'r' => {
                if written >= out.len() {
                    return (written, true);
                }
                out[written] = b'\r';
                written += 1;
            }
            b't' => {
                if written >= out.len() {
                    return (written, true);
                }
                out[written] = b'\t';
                written += 1;
            }
            b'b' => {
                if written >= out.len() {
                    return (written, true);
                }
                out[written] = 0x08;
                written += 1;
            }
            b'f' => {
                if written >= out.len() {
                    return (written, true);
                }
                out[written] = 0x0C;
                written += 1;
            }
            b'u' => {
                let Some(high) = hex4(input, read) else {
                    return (written, true);
                };
                read += 4;
                let scalar = if (0xD800..=0xDBFF).contains(&high) {
                    if read + 6 > input.len() || input[read] != b'\\' || input[read + 1] != b'u' {
                        return (written, true);
                    }
                    let Some(low) = hex4(input, read + 2) else {
                        return (written, true);
                    };
                    read += 6;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return (written, true);
                    }
                    0x10000 + (((high - 0xD800) << 10) | (low - 0xDC00))
                } else if (0xDC00..=0xDFFF).contains(&high) {
                    return (written, true);
                } else {
                    high
                };
                let length = crate::utf8_len(scalar);
                if length == 0 || written + length > out.len() {
                    return (written, true);
                }
                written = crate::write_utf8(out, written, scalar);
            }
            _ => return (written, true),
        }
    }
    (written, false)
}

/// Reads the upstream status the gateway recorded in its envelope.
pub fn proxy_status(json: &[u8]) -> Option<u16> {
    crate::json_u64_field(json, b"status").map(|value| value.min(999) as u16)
}

/// Decodes standard base64 with padding, ignoring ASCII whitespace.
pub fn base64_decode(input: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut written = 0usize;
    let mut accumulator = 0u32;
    let mut bits = 0u8;
    let mut padding = 0u8;
    for &byte in input {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if byte == b'=' {
            padding = padding.saturating_add(1);
            if padding > 2 {
                return None;
            }
            continue;
        }
        if padding > 0 {
            return None;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        accumulator = (accumulator << 6) | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            let decoded = (accumulator >> bits) as u8;
            if written >= out.len() {
                return None;
            }
            out[written] = decoded;
            written += 1;
            accumulator &= (1 << bits) - 1;
        }
    }
    // Leftover bits must be zero padding, not a partial fourth symbol.
    if bits >= 6 || (accumulator != 0 && bits > 0) {
        return None;
    }
    Some(written)
}

// =============================================================================
// Charset conversion
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Charset {
    Utf8,
    Latin1,
    Windows1252,
}

/// Reads the `charset` parameter from a Content-Type value.
///
/// UTF-8 is the default for an absent or unknown label. US-ASCII is a
/// subset of UTF-8, so it needs no separate decoder.
pub fn charset_from_content_type(content_type: &[u8]) -> Charset {
    let mut position = 0usize;
    while position + 8 <= content_type.len() {
        if content_type[position..position + 8].eq_ignore_ascii_case(b"charset=") {
            let mut value = &content_type[position + 8..];
            if value.starts_with(b"\"") {
                value = &value[1..];
                if let Some(end) = value.iter().position(|&b| b == b'"') {
                    value = &value[..end];
                }
            } else if let Some(end) = value.iter().position(|&b| b == b';') {
                value = &value[..end];
            }
            let value = trim_ascii(value);
            if value.eq_ignore_ascii_case(b"iso-8859-1")
                || value.eq_ignore_ascii_case(b"latin1")
                || value.eq_ignore_ascii_case(b"latin-1")
            {
                return Charset::Latin1;
            }
            if value.eq_ignore_ascii_case(b"windows-1252") || value.eq_ignore_ascii_case(b"cp1252")
            {
                return Charset::Windows1252;
            }
            return Charset::Utf8;
        }
        position += 1;
    }
    Charset::Utf8
}

const WINDOWS_1252_HIGH: [u16; 32] = [
    0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039,
    0x0152, 0xFFFD, 0x017D, 0xFFFD, 0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0xFFFD, 0x017E, 0x0178,
];

/// The result of converting a body to UTF-8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedText {
    pub written: usize,
    /// Code points that were not valid in the declared charset. They were
    /// replaced with U+FFFD, never silently dropped.
    pub invalid: usize,
    /// The output buffer filled before the input was consumed.
    pub truncated: bool,
}

fn push_utf8(out: &mut [u8], written: &mut usize, code: u32) -> bool {
    let length = crate::utf8_len(code);
    if length == 0 || *written + length > out.len() {
        return false;
    }
    *written = crate::write_utf8(out, *written, code);
    true
}

/// Converts a body into UTF-8 for the reader pipeline.
///
/// UTF-8 input is validated; a bad sequence becomes U+FFFD and increments
/// `invalid`. Latin-1 and Windows-1252 bytes are mapped to their code
/// points, and the five undefined Windows-1252 bytes also become U+FFFD.
/// The platform font is ASCII-only, and the reader transliterates the
/// resulting UTF-8 into that drawable path.
pub fn decode_text(input: &[u8], charset: Charset, out: &mut [u8]) -> DecodedText {
    let mut result = DecodedText {
        written: 0,
        invalid: 0,
        truncated: false,
    };
    let mut index = 0usize;
    while index < input.len() {
        match charset {
            Charset::Utf8 => {
                let byte = input[index];
                if byte < 0x80 {
                    if result.written >= out.len() {
                        result.truncated = true;
                        break;
                    }
                    out[result.written] = byte;
                    result.written += 1;
                    index += 1;
                    continue;
                }
                let (code, length) = decode_utf8_sequence(&input[index..]);
                match code {
                    Some(code) => {
                        if !push_utf8(out, &mut result.written, code) {
                            result.truncated = true;
                            break;
                        }
                        index += length;
                    }
                    None => {
                        if !push_utf8(out, &mut result.written, 0xFFFD) {
                            result.truncated = true;
                            break;
                        }
                        result.invalid += 1;
                        index += 1;
                    }
                }
            }
            Charset::Latin1 => {
                let byte = input[index];
                if !push_utf8(out, &mut result.written, byte as u32) {
                    result.truncated = true;
                    break;
                }
                index += 1;
            }
            Charset::Windows1252 => {
                let byte = input[index];
                let code = if (0x80..=0x9F).contains(&byte) {
                    let mapped = WINDOWS_1252_HIGH[(byte - 0x80) as usize];
                    if mapped == 0xFFFD {
                        result.invalid += 1;
                    }
                    mapped as u32
                } else {
                    byte as u32
                };
                if !push_utf8(out, &mut result.written, code) {
                    result.truncated = true;
                    break;
                }
                index += 1;
            }
        }
    }
    result
}

fn decode_utf8_sequence(input: &[u8]) -> (Option<u32>, usize) {
    let first = input[0];
    let (length, mut code) = match first {
        0xC2..=0xDF => (2usize, (first & 0x1F) as u32),
        0xE0..=0xEF => (3usize, (first & 0x0F) as u32),
        0xF0..=0xF4 => (4usize, (first & 0x07) as u32),
        _ => return (None, 1),
    };
    if input.len() < length {
        return (None, 1);
    }
    for &byte in &input[1..length] {
        if byte & 0xC0 != 0x80 {
            return (None, 1);
        }
        code = (code << 6) | (byte & 0x3F) as u32;
    }
    let minimum = match length {
        2 => 0x80,
        3 => 0x800,
        _ => 0x10000,
    };
    if code < minimum || code > 0x10FFFF || (0xD800..=0xDFFF).contains(&code) {
        return (None, 1);
    }
    (Some(code), length)
}

// =============================================================================
// Conditional requests and a small cache
// =============================================================================

pub const MAX_CACHE_ENTRIES: usize = 2;
pub const CACHE_BODY_BYTES: usize = 12 * 1024;
const CACHE_URL_BYTES: usize = 192;
const CACHE_ETAG_BYTES: usize = 96;
const CACHE_DATE_BYTES: usize = 40;

#[derive(Clone, Copy)]
pub struct CacheEntry {
    url: [u8; CACHE_URL_BYTES],
    url_len: usize,
    etag: [u8; CACHE_ETAG_BYTES],
    etag_len: usize,
    last_modified: [u8; CACHE_DATE_BYTES],
    last_modified_len: usize,
    body: [u8; CACHE_BODY_BYTES],
    body_len: usize,
    valid: bool,
    used: u64,
}

impl CacheEntry {
    const EMPTY: Self = Self {
        url: [0; CACHE_URL_BYTES],
        url_len: 0,
        etag: [0; CACHE_ETAG_BYTES],
        etag_len: 0,
        last_modified: [0; CACHE_DATE_BYTES],
        last_modified_len: 0,
        body: [0; CACHE_BODY_BYTES],
        body_len: 0,
        valid: false,
        used: 0,
    };

    pub fn url(&self) -> &[u8] {
        &self.url[..self.url_len]
    }
    pub fn etag(&self) -> &[u8] {
        &self.etag[..self.etag_len]
    }
    pub fn last_modified(&self) -> &[u8] {
        &self.last_modified[..self.last_modified_len]
    }
    pub fn body(&self) -> &[u8] {
        &self.body[..self.body_len]
    }
}

/// A two-entry cache. Every hit is revalidated with a conditional request;
/// there is no heuristic freshness because the browser has no wall clock
/// and should not pretend a page is fresh.
pub struct HttpCache {
    entries: [CacheEntry; MAX_CACHE_ENTRIES],
    clock: u64,
}

impl HttpCache {
    pub const fn new() -> Self {
        Self {
            entries: [CacheEntry::EMPTY; MAX_CACHE_ENTRIES],
            clock: 0,
        }
    }

    pub fn lookup(&self, url: &[u8]) -> Option<&CacheEntry> {
        self.entries
            .iter()
            .find(|entry| entry.valid && entry.url() == url)
    }

    /// Returns the validator headers to send for `url`, or zero lengths.
    pub fn conditional_headers<'a>(
        &self,
        url: &[u8],
        etag: &'a mut [u8],
        last_modified: &'a mut [u8],
    ) -> (usize, usize) {
        let Some(entry) = self.lookup(url) else {
            return (0, 0);
        };
        let etag_len = entry.etag().len().min(etag.len());
        etag[..etag_len].copy_from_slice(&entry.etag()[..etag_len]);
        let modified_len = entry.last_modified().len().min(last_modified.len());
        last_modified[..modified_len].copy_from_slice(&entry.last_modified()[..modified_len]);
        (etag_len, modified_len)
    }

    /// Stores a body unless the response forbade it.
    ///
    /// `Cache-Control: no-store` removes any older entry. A body larger
    /// than the cache slot is not stored; the browser keeps the page in
    /// memory for the current navigation but does not claim a cache hit
    /// later.
    pub fn store(
        &mut self,
        url: &[u8],
        etag: &[u8],
        last_modified: &[u8],
        cache_control: &[u8],
        body: &[u8],
    ) -> bool {
        if contains_token(cache_control, b"no-store") {
            self.invalidate(url);
            return false;
        }
        if url.len() > CACHE_URL_BYTES || body.len() > CACHE_BODY_BYTES {
            return false;
        }
        self.clock = self.clock.saturating_add(1);
        let slot = self
            .entries
            .iter()
            .position(|entry| !entry.valid || entry.url() == url)
            .unwrap_or_else(|| {
                let mut oldest = 0usize;
                for index in 1..MAX_CACHE_ENTRIES {
                    if self.entries[index].used < self.entries[oldest].used {
                        oldest = index;
                    }
                }
                oldest
            });
        let entry = &mut self.entries[slot];
        *entry = CacheEntry::EMPTY;
        entry.url[..url.len()].copy_from_slice(url);
        entry.url_len = url.len();
        let etag_len = etag.len().min(CACHE_ETAG_BYTES);
        entry.etag[..etag_len].copy_from_slice(&etag[..etag_len]);
        entry.etag_len = etag_len;
        let modified_len = last_modified.len().min(CACHE_DATE_BYTES);
        entry.last_modified[..modified_len].copy_from_slice(&last_modified[..modified_len]);
        entry.last_modified_len = modified_len;
        entry.body[..body.len()].copy_from_slice(body);
        entry.body_len = body.len();
        entry.valid = true;
        entry.used = self.clock;
        true
    }

    pub fn invalidate(&mut self, url: &[u8]) {
        for entry in &mut self.entries {
            if entry.valid && entry.url() == url {
                *entry = CacheEntry::EMPTY;
            }
        }
    }

    pub fn clear(&mut self) {
        self.entries = [CacheEntry::EMPTY; MAX_CACHE_ENTRIES];
    }
}

fn contains_token(value: &[u8], token: &[u8]) -> bool {
    for part in value.split(|&b| b == b',' || b == b';') {
        let part = trim_ascii(part);
        let directive = match part.iter().position(|&b| b == b'=') {
            Some(position) => trim_ascii(&part[..position]),
            None => part,
        };
        if directive.eq_ignore_ascii_case(token) {
            return true;
        }
    }
    false
}

/// True when a response may be kept by the cache.
pub fn cache_control_allows_store(value: &[u8]) -> bool {
    !contains_token(value, b"no-store")
}

/// Decodes an HTTP/1.1 chunked transfer encoded body in-place without heap allocations.
///
/// Chunks in HTTP/1.1 format have `<hex-chunk-size>\r\n<chunk-data>\r\n...0\r\n\r\n`.
/// The hex chunk size is parsed, chunk data bytes are moved forward in-place to
/// compact the body, advancing across CRLF delimiters until the terminating chunk
/// `0\r\n\r\n` (and optional trailers) is reached.
///
/// Returns the decoded body length, or `Err(())` if the chunk stream is malformed or truncated.
pub fn decode_chunked_body_in_place(buf: &mut [u8]) -> Result<usize, ()> {
    let mut cursor = 0usize;
    let mut out_len = 0usize;

    loop {
        // 1. Parse hex chunk size
        let mut chunk_size: usize = 0;
        let mut digit_count: usize = 0;

        while cursor < buf.len() {
            let b = buf[cursor];
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as usize,
                b'a'..=b'f' => (b - b'a' + 10) as usize,
                b'A'..=b'F' => (b - b'A' + 10) as usize,
                _ => break,
            };
            chunk_size = chunk_size
                .checked_mul(16)
                .ok_or(())?
                .checked_add(digit)
                .ok_or(())?;
            cursor += 1;
            digit_count += 1;
        }

        if digit_count == 0 {
            return Err(());
        }

        // 2. Advance across optional chunk extensions and CRLF
        while cursor < buf.len() && buf[cursor] != b'\r' && buf[cursor] != b'\n' {
            cursor += 1;
        }
        if cursor < buf.len() && buf[cursor] == b'\r' {
            cursor += 1;
        }
        if cursor >= buf.len() || buf[cursor] != b'\n' {
            return Err(());
        }
        cursor += 1; // skip '\n'

        // 3. Terminating chunk (size 0)
        if chunk_size == 0 {
            // Consume trailing CRLF or trailer section until final CRLF
            if cursor < buf.len() && buf[cursor] == b'\r' {
                cursor += 1;
            }
            if cursor < buf.len() && buf[cursor] == b'\n' {
                return Ok(out_len);
            }
            // Consume trailers if present until empty line
            while cursor < buf.len() {
                if buf[cursor] == b'\r' {
                    cursor += 1;
                    if cursor < buf.len() && buf[cursor] == b'\n' {
                        return Ok(out_len);
                    }
                } else if buf[cursor] == b'\n' {
                    return Ok(out_len);
                } else {
                    while cursor < buf.len() && buf[cursor] != b'\n' {
                        cursor += 1;
                    }
                    if cursor < buf.len() && buf[cursor] == b'\n' {
                        cursor += 1;
                    }
                }
            }
            return Ok(out_len);
        }

        // 4. Verify bounds for chunk data
        if cursor.checked_add(chunk_size).ok_or(())? > buf.len() {
            return Err(());
        }

        // Copy chunk bytes in-place (cursor >= out_len is guaranteed)
        buf.copy_within(cursor..cursor + chunk_size, out_len);
        out_len += chunk_size;
        cursor += chunk_size;

        // 5. Advance across chunk data CRLF
        if cursor < buf.len() && buf[cursor] == b'\r' {
            cursor += 1;
        }
        if cursor >= buf.len() || buf[cursor] != b'\n' {
            return Err(());
        }
        cursor += 1; // skip '\n'
    }
}

// =============================================================================
// Content-Security-Policy (CSP) parser and evaluator
// =============================================================================

pub const CSP_MAX_HOSTS: usize = 8;
pub const CSP_MAX_HOST_LEN: usize = 64;

/// A single parsed CSP fetch directive source list (`default-src`, `script-src`,
/// `style-src`, `img-src`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CspDirective {
    pub present: bool,
    pub none: bool,
    pub allow_self: bool,
    pub unsafe_inline: bool,
    pub allow_https: bool,
    pub allow_http: bool,
    pub allow_wildcard: bool,
    pub hosts: [[u8; CSP_MAX_HOST_LEN]; CSP_MAX_HOSTS],
    pub host_lens: [u8; CSP_MAX_HOSTS],
    pub host_count: u8,
}

impl CspDirective {
    pub const UNSET: Self = Self {
        present: false,
        none: false,
        allow_self: false,
        unsafe_inline: false,
        allow_https: false,
        allow_http: false,
        allow_wildcard: false,
        hosts: [[0; CSP_MAX_HOST_LEN]; CSP_MAX_HOSTS],
        host_lens: [0; CSP_MAX_HOSTS],
        host_count: 0,
    };

    fn push_host(&mut self, token: &[u8]) {
        if token.is_empty() || token.len() > CSP_MAX_HOST_LEN {
            return;
        }
        let count = (self.host_count as usize).min(CSP_MAX_HOSTS);
        for index in 0..count {
            let len = (self.host_lens[index] as usize).min(CSP_MAX_HOST_LEN);
            if self.hosts[index][..len].eq_ignore_ascii_case(token) {
                return;
            }
        }
        if count >= CSP_MAX_HOSTS {
            return;
        }
        self.hosts[count][..token.len()].copy_from_slice(token);
        self.host_lens[count] = token.len() as u8;
        self.host_count = (count + 1) as u8;
    }

    fn host_at(&self, index: usize) -> &[u8] {
        let len = (self.host_lens[index] as usize).min(CSP_MAX_HOST_LEN);
        &self.hosts[index][..len]
    }
}

/// Zero-heap, bounded `Content-Security-Policy` evaluator covering
/// `default-src`, `script-src`, `style-src`, `img-src`, and `connect-src`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CspPolicy {
    pub default_src: CspDirective,
    pub script_src: CspDirective,
    pub style_src: CspDirective,
    pub img_src: CspDirective,
    pub connect_src: CspDirective,
}

impl CspPolicy {
    /// Policy used when neither an HTTP `Content-Security-Policy` header nor a
    /// `<meta http-equiv="Content-Security-Policy">` element is present.
    pub const UNRESTRICTED: Self = Self {
        default_src: CspDirective::UNSET,
        script_src: CspDirective::UNSET,
        style_src: CspDirective::UNSET,
        img_src: CspDirective::UNSET,
        connect_src: CspDirective::UNSET,
    };

    /// Parses a `Content-Security-Policy` header or meta `content` attribute.
    ///
    /// Duplicate directives in a single policy are ignored (first wins, per CSP §2.2.1).
    pub fn parse(header: &[u8]) -> Self {
        let mut policy = Self::UNRESTRICTED;
        for raw_directive in header.split(|&b| b == b';') {
            let directive = trim_csp_ascii(raw_directive);
            if directive.is_empty() {
                continue;
            }
            let (name, rest) = next_csp_token(directive);
            let target = if name.eq_ignore_ascii_case(b"default-src") {
                &mut policy.default_src
            } else if name.eq_ignore_ascii_case(b"script-src") {
                &mut policy.script_src
            } else if name.eq_ignore_ascii_case(b"style-src") {
                &mut policy.style_src
            } else if name.eq_ignore_ascii_case(b"img-src") {
                &mut policy.img_src
            } else if name.eq_ignore_ascii_case(b"connect-src") {
                &mut policy.connect_src
            } else {
                continue;
            };
            if target.present {
                continue;
            }
            target.present = true;

            let mut cursor = rest;
            while !cursor.is_empty() {
                let (token, tail) = next_csp_token(cursor);
                cursor = tail;
                if token.is_empty() {
                    break;
                }
                if token.eq_ignore_ascii_case(b"'none'") {
                    target.none = true;
                } else if token.eq_ignore_ascii_case(b"'self'") {
                    target.allow_self = true;
                } else if token.eq_ignore_ascii_case(b"'unsafe-inline'") {
                    target.unsafe_inline = true;
                } else if token.eq_ignore_ascii_case(b"https:") {
                    target.allow_https = true;
                } else if token.eq_ignore_ascii_case(b"http:") {
                    target.allow_http = true;
                } else if token == b"*" {
                    target.allow_wildcard = true;
                } else if token.starts_with(b"'") {
                    // Other quoted expressions ('unsafe-eval', 'strict-dynamic',
                    // 'nonce-...', 'sha256-...') are not hostnames and must not
                    // be stored as host tokens.
                    continue;
                } else if is_scheme_only_source(token) {
                    // Unhandled scheme-only sources like data:, blob:, ws:
                    continue;
                } else {
                    target.push_host(token);
                }
            }
        }
        policy
    }

    /// Parses and intersects all `Content-Security-Policy` headers in a raw
    /// HTTP response (per CSP, multiple policy headers tighten the effective
    /// policy rather than overwriting or ignoring subsequent headers).
    pub fn parse_from_http_response(raw_response: &[u8]) -> Self {
        let mut policy = Self::UNRESTRICTED;
        let mut seen = false;
        for_each_header_value(raw_response, b"Content-Security-Policy", |header| {
            let trimmed = trim_csp_ascii(header);
            if trimmed.is_empty() {
                return;
            }
            let parsed = Self::parse(trimmed);
            if !seen {
                policy = parsed;
                seen = true;
            } else {
                policy.merge(&parsed);
            }
        });
        policy
    }

    /// Tightens `self` with `other` by intersecting their effective directives
    /// (e.g. when both an HTTP header and a `<meta>` CSP policy are present).
    pub fn merge(&mut self, other: &Self) {
        let merged_default = match (
            self.default_src.present.then_some(self.default_src),
            other.default_src.present.then_some(other.default_src),
        ) {
            (Some(a), Some(b)) => intersect_csp_directives(&a, &b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => CspDirective::UNSET,
        };
        let merged_script =
            merge_effective_directive(self.effective_script(), other.effective_script());
        let merged_style =
            merge_effective_directive(self.effective_style(), other.effective_style());
        let merged_img = merge_effective_directive(self.effective_image(), other.effective_image());
        let merged_connect =
            merge_effective_directive(self.effective_connect(), other.effective_connect());
        self.default_src = merged_default;
        self.script_src = merged_script;
        self.style_src = merged_style;
        self.img_src = merged_img;
        self.connect_src = merged_connect;
    }

    fn effective_script(&self) -> Option<CspDirective> {
        if self.script_src.present {
            Some(self.script_src)
        } else if self.default_src.present {
            Some(self.default_src)
        } else {
            None
        }
    }

    fn effective_style(&self) -> Option<CspDirective> {
        if self.style_src.present {
            Some(self.style_src)
        } else if self.default_src.present {
            Some(self.default_src)
        } else {
            None
        }
    }

    fn effective_image(&self) -> Option<CspDirective> {
        if self.img_src.present {
            Some(self.img_src)
        } else if self.default_src.present {
            Some(self.default_src)
        } else {
            None
        }
    }

    fn effective_connect(&self) -> Option<CspDirective> {
        if self.connect_src.present {
            Some(self.connect_src)
        } else if self.default_src.present {
            Some(self.default_src)
        } else {
            None
        }
    }

    pub fn allows_inline_script(&self) -> bool {
        let Some(dir) = self.effective_script() else {
            return true;
        };
        if dir.none {
            return false;
        }
        dir.unsafe_inline
    }

    pub fn allows_script_url(&self, page_url: &[u8], target_url: &[u8]) -> bool {
        directive_allows_url(self.effective_script(), page_url, target_url)
    }

    pub fn allows_style_url(&self, page_url: &[u8], target_url: &[u8]) -> bool {
        directive_allows_url(self.effective_style(), page_url, target_url)
    }

    pub fn allows_image_url(&self, page_url: &[u8], target_url: &[u8]) -> bool {
        directive_allows_url(self.effective_image(), page_url, target_url)
    }

    pub fn allows_connect_url(&self, page_url: &[u8], target_url: &[u8]) -> bool {
        directive_allows_url(self.effective_connect(), page_url, target_url)
    }
}

fn trim_csp_ascii(raw: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = raw.len();
    while start < end && raw[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && raw[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    &raw[start..end]
}

fn next_csp_token(raw: &[u8]) -> (&[u8], &[u8]) {
    let trimmed = trim_csp_ascii(raw);
    let end = trimmed
        .iter()
        .position(|&b| b.is_ascii_whitespace())
        .unwrap_or(trimmed.len());
    (&trimmed[..end], trim_csp_ascii(&trimmed[end..]))
}

fn is_scheme_only_source(token: &[u8]) -> bool {
    if !token.ends_with(b":") || token.len() < 2 {
        return false;
    }
    let scheme = &token[..token.len() - 1];
    scheme[0].is_ascii_alphabetic()
        && scheme
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn merge_effective_directive(a: Option<CspDirective>, b: Option<CspDirective>) -> CspDirective {
    match (a, b) {
        (Some(da), Some(db)) => intersect_csp_directives(&da, &db),
        (Some(da), None) => da,
        (None, Some(db)) => db,
        (None, None) => CspDirective::UNSET,
    }
}

fn intersect_csp_directives(a: &CspDirective, b: &CspDirective) -> CspDirective {
    let mut out = CspDirective::UNSET;
    out.present = true;
    if a.none || b.none {
        out.none = true;
        return out;
    }
    out.unsafe_inline = a.unsafe_inline && b.unsafe_inline;
    out.allow_wildcard = a.allow_wildcard && b.allow_wildcard;
    out.allow_self =
        (a.allow_self && (b.allow_self || b.allow_wildcard)) || (b.allow_self && a.allow_wildcard);
    out.allow_https = (a.allow_https || a.allow_wildcard) && (b.allow_https || b.allow_wildcard);
    out.allow_http = (a.allow_http || a.allow_wildcard) && (b.allow_http || b.allow_wildcard);

    let a_count = (a.host_count as usize).min(CSP_MAX_HOSTS);
    let b_count = (b.host_count as usize).min(CSP_MAX_HOSTS);
    for i in 0..a_count {
        let ha = a.host_at(i);
        if directive_subsumes_host_token(b, ha) {
            out.push_host(ha);
        }
    }
    for j in 0..b_count {
        let hb = b.host_at(j);
        if directive_subsumes_host_token(a, hb) {
            out.push_host(hb);
        }
    }
    out
}

fn directive_subsumes_host_token(dir: &CspDirective, token: &[u8]) -> bool {
    if dir.none {
        return false;
    }
    if dir.allow_wildcard {
        return true;
    }
    let (tok_scheme, _, _, _) = parse_csp_host_token(token);
    if tok_scheme == Some(UriScheme::Https) && dir.allow_https {
        return true;
    }
    if tok_scheme == Some(UriScheme::Http) && dir.allow_http {
        return true;
    }
    let count = (dir.host_count as usize).min(CSP_MAX_HOSTS);
    for i in 0..count {
        let candidate = dir.host_at(i);
        if host_token_subsumes(candidate, token) {
            return true;
        }
    }
    false
}

fn host_token_subsumes(broader: &[u8], narrower: &[u8]) -> bool {
    let (b_scheme, b_host, b_port, b_path) = parse_csp_host_token(broader);
    let (n_scheme, n_host, n_port, n_path) = parse_csp_host_token(narrower);
    if b_host.is_empty() || n_host.is_empty() {
        return false;
    }
    if let Some(bs) = b_scheme {
        match n_scheme {
            Some(ns) if ns != bs => return false,
            None => return false,
            _ => {}
        }
    }
    match (b_port, n_port) {
        (None, Some(Some(_))) | (Some(Some(_)), None) => return false,
        (Some(Some(bp)), Some(Some(np))) if bp != np => return false,
        (Some(Some(_)), Some(None)) => return false,
        _ => {}
    }
    if let Some(bp) = b_path {
        match n_path {
            Some(np) if csp_path_matches(bp, np) => {}
            _ => return false,
        }
    }
    if b_host.starts_with(b"*.") {
        let suffix = &b_host[2..];
        if n_host.eq_ignore_ascii_case(b_host) {
            return true;
        }
        if n_host.starts_with(b"*.") {
            let n_suffix = &n_host[2..];
            return n_suffix.len() > suffix.len() + 1
                && n_suffix[n_suffix.len() - suffix.len() - 1] == b'.'
                && n_suffix[n_suffix.len() - suffix.len()..].eq_ignore_ascii_case(suffix);
        }
        return n_host.len() > suffix.len() + 1
            && n_host[n_host.len() - suffix.len() - 1] == b'.'
            && n_host[n_host.len() - suffix.len()..].eq_ignore_ascii_case(suffix);
    }
    b_host.eq_ignore_ascii_case(n_host)
}

fn has_non_http_scheme(url: &[u8]) -> bool {
    if (url.len() >= 7 && url[..7].eq_ignore_ascii_case(b"http://"))
        || (url.len() >= 8 && url[..8].eq_ignore_ascii_case(b"https://"))
    {
        return false;
    }
    let Some(colon) = url.iter().position(|&b| b == b':') else {
        return false;
    };
    let delim = url
        .iter()
        .position(|&b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(url.len());
    if colon == 0 || colon >= delim {
        return false;
    }
    let scheme = &url[..colon];
    scheme[0].is_ascii_alphabetic()
        && scheme
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn directive_allows_url(dir: Option<CspDirective>, page_url: &[u8], target_url: &[u8]) -> bool {
    let Some(dir) = dir else {
        return true;
    };
    if dir.none {
        return false;
    }
    let target_trimmed = trim_csp_ascii(target_url);
    if target_trimmed.is_empty() || has_non_http_scheme(target_trimmed) {
        return false;
    }

    let mut resolved = [0u8; MAX_URL_BYTES];
    let effective_target = if (target_trimmed.len() >= 7
        && target_trimmed[..7].eq_ignore_ascii_case(b"http://"))
        || (target_trimmed.len() >= 8 && target_trimmed[..8].eq_ignore_ascii_case(b"https://"))
    {
        target_trimmed
    } else {
        let Some(len) = resolve_url(page_url, target_trimmed, &mut resolved) else {
            return false;
        };
        &resolved[..len]
    };

    let page = parse_network_uri(page_url).unwrap_or_else(|| parse_uri(b""));
    let Some(target) = parse_network_uri(effective_target) else { return false; };
    if target.host.is_empty() || !matches!(target.scheme, UriScheme::Http | UriScheme::Https) {
        return false;
    }
    if dir.allow_wildcard {
        return true;
    }
    if dir.allow_self
        && !page.host.is_empty()
        && page.scheme == target.scheme
        && page.host.eq_ignore_ascii_case(target.host)
        && page.port == target.port
    {
        return true;
    }
    if dir.allow_https && target.scheme == UriScheme::Https {
        return true;
    }
    if dir.allow_http && target.scheme == UriScheme::Http {
        return true;
    }
    let count = (dir.host_count as usize).min(CSP_MAX_HOSTS);
    for i in 0..count {
        if host_token_matches_target(dir.host_at(i), &page, &target) {
            return true;
        }
    }
    false
}

fn parse_csp_host_token(
    token: &[u8],
) -> (Option<UriScheme>, &[u8], Option<Option<u16>>, Option<&[u8]>) {
    let (scheme, rest) = if token.len() >= 8 && token[..8].eq_ignore_ascii_case(b"https://") {
        (Some(UriScheme::Https), &token[8..])
    } else if token.len() >= 7 && token[..7].eq_ignore_ascii_case(b"http://") {
        (Some(UriScheme::Http), &token[7..])
    } else {
        (None, token)
    };
    let (authority, path) = match rest.iter().position(|&b| matches!(b, b'/' | b'?' | b'#')) {
        Some(pos) => {
            let p = &rest[pos..];
            (&rest[..pos], if p == b"/" { None } else { Some(p) })
        }
        None => (rest, None),
    };
    let (host, port) = if authority.starts_with(b"[") {
        match authority.iter().position(|&b| b == b']') {
            Some(close) => {
                let host = &authority[..=close];
                let after = &authority[close + 1..];
                if let Some(port_bytes) = after.strip_prefix(b":") {
                    (host, parse_csp_port(port_bytes))
                } else {
                    (host, None)
                }
            }
            None => (authority, None),
        }
    } else if let Some(colon) = authority.iter().rposition(|&b| b == b':') {
        (&authority[..colon], parse_csp_port(&authority[colon + 1..]))
    } else {
        (authority, None)
    };
    (scheme, host, port, path)
}

fn parse_csp_port(bytes: &[u8]) -> Option<Option<u16>> {
    if bytes == b"*" {
        return Some(None);
    }
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.saturating_mul(10).saturating_add((b - b'0') as u32);
        if val > 65535 {
            return None;
        }
    }
    Some(Some(val as u16))
}

fn csp_path_matches(rule_path: &[u8], target_path: &[u8]) -> bool {
    let target = if target_path.is_empty() {
        b"/" as &[u8]
    } else {
        target_path
    };
    if rule_path.ends_with(b"/") {
        target.starts_with(rule_path)
    } else {
        target == rule_path
            || (target.starts_with(rule_path) && target.get(rule_path.len()) == Some(&b'/'))
    }
}

fn host_token_matches_target(
    token: &[u8],
    page: &crate::ParsedUri<'_>,
    target: &crate::ParsedUri<'_>,
) -> bool {
    let (token_scheme, token_host, token_port, token_path) = parse_csp_host_token(token);
    if token_host.is_empty() {
        return false;
    }
    match token_scheme {
        Some(s) => {
            if target.scheme != s {
                return false;
            }
        }
        None => {
            if page.scheme == UriScheme::Https && target.scheme != UriScheme::Https {
                return false;
            }
            if page.scheme == UriScheme::Http
                && !matches!(target.scheme, UriScheme::Http | UriScheme::Https)
            {
                return false;
            }
        }
    }
    match token_port {
        None => {
            if target.port != target.scheme.default_port() {
                return false;
            }
        }
        Some(None) => {}
        Some(Some(p)) => {
            if target.port != p {
                return false;
            }
        }
    }
    if let Some(rule_path) = token_path {
        if !csp_path_matches(rule_path, target.path) {
            return false;
        }
    }
    if token_host.starts_with(b"*.") {
        let suffix = &token_host[2..];
        !suffix.is_empty()
            && target.host.len() > suffix.len() + 1
            && target.host[target.host.len() - suffix.len() - 1] == b'.'
            && target.host[target.host.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
    } else {
        target.host.eq_ignore_ascii_case(token_host)
    }
}

// =============================================================================
// Same-Origin Policy (SOP) and CORS Evaluator
// =============================================================================

/// A parsed network origin (`scheme`, `host`, and effective `port`).
///
/// Only network schemes (`http`, `https`, `gemini`) with a non-empty host and
/// non-zero port produce a tuple origin. Local (`file`, `interos`) and unknown
/// URLs are treated as opaque origins and never compare equal.
#[derive(Debug, Clone, Copy, Eq)]
pub struct Origin<'a> {
    pub scheme: UriScheme,
    pub host: &'a [u8],
    pub port: u16,
}

impl PartialEq for Origin<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.scheme == other.scheme
            && self.port == other.port
            && self.host.eq_ignore_ascii_case(other.host)
    }
}

impl<'a> Origin<'a> {
    /// Parses the tuple origin `(scheme, host, port)` of a URL.
    pub fn parse(url: &'a [u8]) -> Option<Self> {
        let trimmed = trim_ascii(url);
        if trimmed.is_empty() || trimmed.len() > MAX_URL_BYTES {
            return None;
        }
        let parsed = parse_network_uri(trimmed)?;
        if !matches!(
            parsed.scheme,
            UriScheme::Http | UriScheme::Https | UriScheme::Gemini
        ) {
            return None;
        }
        if parsed.host.is_empty() || parsed.port == 0 {
            return None;
        }
        if parsed
            .host
            .iter()
            .any(|&b| b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'@'))
        {
            return None;
        }
        Some(Self {
            scheme: parsed.scheme,
            host: parsed.host,
            port: parsed.port,
        })
    }

    /// Parses a serialized `Origin` or `Access-Control-Allow-Origin` header value.
    ///
    /// Rejects values containing paths, queries, fragments, or userinfo (`@`).
    pub fn parse_serialized(header_value: &'a [u8]) -> Option<Self> {
        let trimmed = trim_ascii(header_value);
        let scheme_sep = trimmed.windows(3).position(|w| w == b"://")?;
        let after_scheme = &trimmed[scheme_sep + 3..];
        if after_scheme
            .iter()
            .any(|&b| b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'@'))
        {
            return None;
        }
        Self::parse(trimmed)
    }

    /// Formats the canonical ASCII origin (`scheme://lowercased-host[:port]`).
    ///
    /// Omits the default port (`80` for `http`, `443` for `https`, `1965` for
    /// `gemini`). Returns `None` if `out` is too small.
    pub fn format(&self, out: &mut [u8]) -> Option<usize> {
        let scheme = self.scheme.as_str().as_bytes();
        let mut needed = scheme.len() + 3 + self.host.len();
        let include_port = self.port != self.scheme.default_port();
        let mut port_digits = [0u8; 5];
        let mut port_len = 0usize;
        if include_port {
            let mut val = self.port;
            while val > 0 && port_len < port_digits.len() {
                port_digits[port_len] = b'0' + (val % 10) as u8;
                val /= 10;
                port_len += 1;
            }
            needed += 1 + port_len;
        }
        if out.len() < needed {
            return None;
        }
        let mut n = 0usize;
        out[..scheme.len()].copy_from_slice(scheme);
        n += scheme.len();
        out[n..n + 3].copy_from_slice(b"://");
        n += 3;
        for &b in self.host {
            out[n] = b.to_ascii_lowercase();
            n += 1;
        }
        if include_port {
            out[n] = b':';
            n += 1;
            for idx in (0..port_len).rev() {
                out[n] = port_digits[idx];
                n += 1;
            }
        }
        Some(n)
    }
}

/// Returns `true` iff `url_a` and `url_b` share the exact same network origin
/// `(scheme, case-insensitive host, effective port)`.
///
/// Opaque, malformed, or local (`file://`, `interos://`) URLs always return `false`.
pub fn is_same_origin(url_a: &[u8], url_b: &[u8]) -> bool {
    match (Origin::parse(url_a), Origin::parse(url_b)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Result of evaluating Same-Origin Policy and CORS headers for a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CorsOutcome {
    /// Request origin and target URL share the same `(scheme, host, port)` tuple.
    SameOrigin,
    /// Cross-origin response passed all CORS header checks.
    Allowed,
    /// Request origin or target URL is opaque or malformed.
    InvalidOrigin,
    /// Cross-origin response omitted `Access-Control-Allow-Origin`.
    MissingAllowOrigin,
    /// Cross-origin response contained multiple `Access-Control-Allow-Origin` headers.
    MultipleAllowOrigin,
    /// `Access-Control-Allow-Origin: *` is forbidden with credentials or
    /// `Access-Control-Allow-Credentials: true`.
    WildcardWithCredentials,
    /// `Access-Control-Allow-Origin` did not match the request origin.
    OriginMismatch,
    /// Credentialed request lacked `Access-Control-Allow-Credentials: true`.
    CredentialsNotAllowed,
    /// `Access-Control-Allow-Methods` did not permit the requested method.
    MethodNotAllowed,
}

/// Detailed CORS evaluation result for a raw HTTP response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorsReport {
    pub outcome: CorsOutcome,
    pub is_wildcard: bool,
    pub allow_credentials: bool,
    pub vary_origin: bool,
}

impl CorsReport {
    const fn denied(outcome: CorsOutcome, allow_credentials: bool, vary_origin: bool) -> Self {
        Self {
            outcome,
            is_wildcard: false,
            allow_credentials,
            vary_origin,
        }
    }

    /// True when the request was same-origin or passed CORS validation.
    pub fn is_allowed(&self) -> bool {
        matches!(self.outcome, CorsOutcome::SameOrigin | CorsOutcome::Allowed)
    }

    /// True when a cross-origin response may be safely cached across origins
    /// (either `Access-Control-Allow-Origin: *` or `Vary` includes `Origin`/`*`).
    pub fn is_cacheable_for_origin(&self) -> bool {
        match self.outcome {
            CorsOutcome::SameOrigin => true,
            CorsOutcome::Allowed => self.is_wildcard || self.vary_origin,
            _ => false,
        }
    }
}

/// Returns `true` if any `Vary` header in `raw_response` includes `Origin`
/// (case-insensitive) or `*`.
pub fn response_varies_on_origin(raw_response: &[u8]) -> bool {
    let mut varies = false;
    for_each_header_value(raw_response, b"Vary", |value| {
        if varies {
            return;
        }
        for token in value.split(|&b| b == b',') {
            let token = trim_ascii(token);
            if token == b"*" || token.eq_ignore_ascii_case(b"origin") {
                varies = true;
                return;
            }
        }
    });
    varies
}

/// Returns `true` if `Access-Control-Allow-Methods` in `raw_response` permits
/// `method` (or `*` when `include_credentials` is `false`).
pub fn cors_allows_method(
    raw_response: &[u8],
    method: &[u8],
    include_credentials: bool,
) -> bool {
    let wanted = trim_ascii(method);
    if wanted.is_empty() {
        return false;
    }
    let mut allowed = false;
    for_each_header_value(raw_response, b"Access-Control-Allow-Methods", |value| {
        if allowed {
            return;
        }
        for token in value.split(|&b| b == b',') {
            let token = trim_ascii(token);
            if token.is_empty() {
                continue;
            }
            if token == b"*" && !include_credentials {
                allowed = true;
                return;
            }
            if token == wanted {
                allowed = true;
                return;
            }
        }
    });
    allowed
}

/// Evaluates Same-Origin Policy and CORS response headers for a fetch from
/// `request_origin_url` to `target_url`.
pub fn validate_cors_response(
    request_origin_url: &[u8],
    target_url: &[u8],
    raw_response: &[u8],
    include_credentials: bool,
) -> CorsReport {
    let vary_origin = response_varies_on_origin(raw_response);
    let allow_credentials = find_header(raw_response, b"Access-Control-Allow-Credentials")
        .map(|v| trim_ascii(v) == b"true")
        .unwrap_or(false);

    let Some(req_origin) = Origin::parse(request_origin_url) else {
        return CorsReport::denied(CorsOutcome::InvalidOrigin, allow_credentials, vary_origin);
    };
    let Some(target_origin) = Origin::parse(target_url) else {
        return CorsReport::denied(CorsOutcome::InvalidOrigin, allow_credentials, vary_origin);
    };
    if req_origin == target_origin {
        return CorsReport {
            outcome: CorsOutcome::SameOrigin,
            is_wildcard: false,
            allow_credentials,
            vary_origin,
        };
    }

    let mut acao_count = 0usize;
    let mut acao_value: &[u8] = b"";
    for_each_header_value(raw_response, b"Access-Control-Allow-Origin", |value| {
        acao_count += 1;
        if acao_count == 1 {
            acao_value = trim_ascii(value);
        }
    });

    if acao_count == 0 || acao_value.is_empty() {
        return CorsReport::denied(
            CorsOutcome::MissingAllowOrigin,
            allow_credentials,
            vary_origin,
        );
    }
    if acao_count > 1 {
        return CorsReport::denied(
            CorsOutcome::MultipleAllowOrigin,
            allow_credentials,
            vary_origin,
        );
    }

    if acao_value == b"*" {
        if include_credentials || allow_credentials {
            return CorsReport::denied(
                CorsOutcome::WildcardWithCredentials,
                allow_credentials,
                vary_origin,
            );
        }
        return CorsReport {
            outcome: CorsOutcome::Allowed,
            is_wildcard: true,
            allow_credentials: false,
            vary_origin,
        };
    }

    let Some(allowed_origin) = Origin::parse_serialized(acao_value) else {
        return CorsReport::denied(CorsOutcome::OriginMismatch, allow_credentials, vary_origin);
    };
    if allowed_origin != req_origin {
        return CorsReport::denied(CorsOutcome::OriginMismatch, allow_credentials, vary_origin);
    }
    if include_credentials && !allow_credentials {
        return CorsReport::denied(
            CorsOutcome::CredentialsNotAllowed,
            allow_credentials,
            vary_origin,
        );
    }

    CorsReport {
        outcome: CorsOutcome::Allowed,
        is_wildcard: false,
        allow_credentials,
        vary_origin,
    }
}

/// Evaluates Same-Origin Policy and CORS preflight response headers, including
/// `Access-Control-Allow-Methods` verification for `method`.
pub fn validate_cors_preflight(
    request_origin_url: &[u8],
    target_url: &[u8],
    method: &[u8],
    raw_response: &[u8],
    include_credentials: bool,
) -> CorsReport {
    let mut report = validate_cors_response(
        request_origin_url,
        target_url,
        raw_response,
        include_credentials,
    );
    if report.outcome == CorsOutcome::Allowed
        && !cors_allows_method(raw_response, method, include_credentials)
    {
        report.outcome = CorsOutcome::MethodNotAllowed;
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestPublicSuffixSource;

    impl PublicSuffixSource for TestPublicSuffixSource {
        fn public_suffix(&self, host: &[u8], out: &mut [u8]) -> PublicSuffixAnswer {
            let suffix: &[u8] = if host.eq_ignore_ascii_case(b"example.com") {
                b"example.com"
            } else if host.eq_ignore_ascii_case(b"allowed.test") {
                b"test"
            } else {
                return PublicSuffixAnswer::Unavailable;
            };
            out[..suffix.len()].copy_from_slice(suffix);
            PublicSuffixAnswer::Listed { len: suffix.len() }
        }
    }

    static TEST_PUBLIC_SUFFIX_SOURCE: TestPublicSuffixSource = TestPublicSuffixSource;

    #[test]
    fn redirect_statuses_are_recognised() {
        for status in [301u16, 302, 303, 307, 308] {
            assert!(status_is_redirect(status));
        }
        for status in [200u16, 204, 304, 400, 500] {
            assert!(!status_is_redirect(status));
        }
    }

    #[test]
    fn a_redirect_method_follows_the_status() {
        assert_eq!(method_for_redirect(303, HttpMethod::Post), HttpMethod::Get);
        assert_eq!(method_for_redirect(307, HttpMethod::Post), HttpMethod::Post);
        assert_eq!(method_for_redirect(308, HttpMethod::Post), HttpMethod::Post);
        assert_eq!(method_for_redirect(301, HttpMethod::Post), HttpMethod::Get);
        assert_eq!(method_for_redirect(302, HttpMethod::Post), HttpMethod::Get);
        assert_eq!(method_for_redirect(302, HttpMethod::Get), HttpMethod::Get);
    }

    #[test]
    fn a_relative_location_resolves_against_its_base() {
        let mut out = [0u8; 256];
        let n = resolve_url(b"https://example.com/a/b/page.html", b"../c?x=1", &mut out).unwrap();
        assert_eq!(&out[..n], b"https://example.com/a/c?x=1");

        let n = resolve_url(b"https://example.com/a/b/page.html", b"/root", &mut out).unwrap();
        assert_eq!(&out[..n], b"https://example.com/root");

        let n = resolve_url(b"https://example.com/a/b/page.html", b"?q=2", &mut out).unwrap();
        assert_eq!(&out[..n], b"https://example.com/a/b/page.html?q=2");

        let n = resolve_url(b"https://example.com/a/b/page.html", b"child", &mut out).unwrap();
        assert_eq!(&out[..n], b"https://example.com/a/b/child");

        let n = resolve_url(b"https://example.com", b"//other.test/x", &mut out).unwrap();
        assert_eq!(&out[..n], b"https://other.test/x");

        let n = resolve_url(
            b"https://example.com/a",
            b"https://absolute.test/z/../q",
            &mut out,
        )
        .unwrap();
        assert_eq!(&out[..n], b"https://absolute.test/q");
    }

    #[test]
    fn dot_segments_are_removed_and_trailing_slashes_kept() {
        let mut out = [0u8; 128];
        let n = resolve_url(b"http://h/a/b/c", b"./../../d/", &mut out).unwrap();
        assert_eq!(&out[..n], b"http://h/d/");
        let n = resolve_url(b"http://h/a/b/", b"..", &mut out).unwrap();
        assert_eq!(&out[..n], b"http://h/a/");
    }

    #[test]
    fn the_tracker_detects_a_loop_and_the_limit() {
        let mut tracker = RedirectTracker::new();
        tracker.start(b"http://a/1");
        assert_eq!(tracker.next(b"http://a/1"), Err(RedirectFault::Loop));
        for index in 0..MAX_REDIRECTS {
            let mut url = [0u8; 32];
            let text = b"http://a/hop";
            url[..text.len()].copy_from_slice(text);
            url[text.len()] = b'0' + index;
            assert_eq!(tracker.next(&url[..text.len() + 1]), Ok(()));
        }
        assert_eq!(tracker.next(b"http://a/limit"), Err(RedirectFault::Limit));
    }

    #[test]
    fn the_redirect_error_page_names_the_limit_and_the_address() {
        let mut out = [0u8; 512];
        let n = redirect_error_document(RedirectFault::Limit, b"https://a/b", &mut out);
        let text = core::str::from_utf8(&out[..n]).unwrap();
        assert!(text.contains("Too many redirects"));
        assert!(text.contains("at most 8 redirects"));
        assert!(text.contains("https://a/b"));
        let n = redirect_error_document(RedirectFault::Loop, b"https://a/b", &mut out);
        let text = core::str::from_utf8(&out[..n]).unwrap();
        assert!(text.contains("Redirect loop"));
    }

    #[test]
    fn a_set_cookie_is_stored_and_emitted_for_its_path() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(
                b"https://example.com/a/b",
                b"sid=abc123; Path=/a; Max-Age=3600; HttpOnly; Secure",
                1_700_000_000
            ),
            CookieOutcome::Stored
        );
        let mut out = [0u8; 128];
        let n = jar.header_for(b"https://example.com/a/c", 1_700_000_100, &mut out);
        assert_eq!(&out[..n], b"sid=abc123");
        let n = jar.header_for(b"https://example.com/other", 1_700_000_100, &mut out);
        assert_eq!(n, 0);
        let n = jar.header_for(b"http://example.com/a/c", 1_700_000_100, &mut out);
        assert_eq!(n, 0, "a Secure cookie must not travel over http");
    }

    #[test]
    fn a_host_only_cookie_is_not_sent_to_a_subdomain() {
        let mut jar = CookieJar::new();
        jar.store(b"https://example.com/", b"a=1; Path=/", 1_700_000_000);
        let mut out = [0u8; 64];
        assert_eq!(
            jar.header_for(b"https://sub.example.com/", 1_700_000_100, &mut out),
            0
        );
        assert!(jar.header_for(b"https://example.com/x", 1_700_000_100, &mut out) > 0);
    }

    #[test]
    fn a_domain_cookie_for_the_registrable_domain_is_accepted() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(
                b"https://api.example.com/",
                b"a=1; Domain=.example.com; Path=/",
                1_700_000_000
            ),
            CookieOutcome::Stored
        );
        let mut out = [0u8; 64];
        let n = jar.header_for(b"https://api.example.com/", 1_700_000_100, &mut out);
        assert_eq!(&out[..n], b"a=1");
        let n = jar.header_for(b"https://other.example.com/", 1_700_000_100, &mut out);
        assert_eq!(&out[..n], b"a=1");
    }

    #[test]
    fn a_domain_attribute_names_the_domain_it_scopes() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(
                b"https://example.com/",
                b"a=1; Domain=.example.com; Path=/",
                1_700_000_000
            ),
            CookieOutcome::Stored
        );
        let mut out = [0u8; 64];
        let n = jar.header_for(b"https://example.com/", 1_700_000_100, &mut out);
        assert_eq!(&out[..n], b"a=1");
        let n = jar.header_for(b"https://deep.sub.example.com/", 1_700_000_100, &mut out);
        assert_eq!(&out[..n], b"a=1");
    }

    #[test]
    fn a_cookie_for_an_unrelated_domain_is_rejected() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(
                b"https://example.com/",
                b"a=1; Domain=evil.test",
                1_700_000_000
            ),
            CookieOutcome::Rejected
        );
    }

    #[test]
    fn max_age_zero_and_expiry_delete_a_cookie() {
        let mut jar = CookieJar::new();
        jar.store(b"https://e.test/", b"a=1; Path=/", 1_700_000_000);
        assert_eq!(
            jar.store(b"https://e.test/", b"a=2; Path=/; Max-Age=0", 1_700_000_100),
            CookieOutcome::Deleted
        );
        assert_eq!(jar.len(), 0);
        jar.store(
            b"https://e.test/",
            b"b=1; Path=/; Expires=Wed, 21 Oct 2015 07:28:00 GMT",
            1_700_000_000,
        );
        assert_eq!(
            jar.store(
                b"https://e.test/",
                b"b=2; Path=/; Expires=Wed, 21 Oct 2015 07:28:00 GMT",
                1_700_000_100
            ),
            CookieOutcome::Deleted
        );
    }

    #[test]
    fn http_dates_parse_to_unix_seconds() {
        assert_eq!(parse_http_date(b"Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            parse_http_date(b"Wed, 21 Oct 2015 07:28:00 GMT"),
            Some(1_445_412_480)
        );
        assert_eq!(parse_http_date(b"not a date"), None);
    }

    #[test]
    fn an_expiry_year_too_large_to_represent_is_refused_not_overflowed() {
        // WHY this is a regression: the year in an `Expires` attribute comes
        // from a Set-Cookie the page reached (main.rs hands the jar the raw
        // field with now == 0), and the civil-date conversion multiplies the
        // era by 146_097. A year of ~1e18 overflowed that multiply -- a panic
        // in an overflow-checked build, a garbage expiry in a release one. A
        // date the browser cannot represent is not a date: it is refused, and
        // the cookie is kept as a session cookie, the same way an unreadable
        // date is.
        assert_eq!(
            parse_http_date(b"Sun, 06 Nov 999999999999999999 08:49:37 GMT"),
            None
        );
        // The far but representable end of the calendar still parses.
        assert!(parse_http_date(b"Sun, 06 Nov 9999 08:49:37 GMT").is_some());
    }

    #[test]
    fn the_jar_overwrites_the_same_identity_and_evicts_the_oldest() {
        let mut jar = CookieJar::new();
        jar.store(b"https://e.test/", b"a=1; Path=/", 1);
        jar.store(b"https://e.test/", b"a=2; Path=/", 1);
        assert_eq!(jar.len(), 1);
        let mut out = [0u8; 64];
        let n = jar.header_for(b"https://e.test/", 0, &mut out);
        assert_eq!(&out[..n], b"a=2");
        for index in 0..MAX_COOKIES {
            let mut name = [b'c'; 8];
            name[1] = b'0' + (index % 10) as u8;
            name[2] = b'0' + (index / 10) as u8;
            let mut field = [0u8; 32];
            field[..8].copy_from_slice(&name);
            field[8..10].copy_from_slice(b"=1");
            jar.store(b"https://e.test/", &field[..10], 1);
        }
        assert!(jar.len() <= MAX_COOKIES);
    }

    #[test]
    fn a_cookie_that_does_not_fit_is_skipped_not_truncated() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(b"https://e.test/", b"a=1", 0),
            CookieOutcome::Stored
        );
        assert_eq!(
            jar.store(b"https://e.test/", b"b=2", 0),
            CookieOutcome::Stored
        );

        let mut exact = [0u8; 8];
        let n = jar.header_for(b"https://e.test/", 0, &mut exact);
        assert_eq!(&exact[..n], b"a=1; b=2");

        // One byte short: the second pair is left out whole rather than
        // written past the end of the buffer.
        let mut short = [0u8; 7];
        let n = jar.header_for(b"https://e.test/", 0, &mut short);
        assert_eq!(&short[..n], b"a=1");
    }

    #[test]
    fn form_urlencoding_escapes_reserved_bytes() {
        let mut out = [0u8; 128];
        let n = form_urlencode(&[(b"q", b"a b&c"), (b"n", b"\xC3\xA9")], &mut out).unwrap();
        assert_eq!(&out[..n], b"q=a+b%26c&n=%C3%A9");
    }

    #[test]
    fn a_get_form_appends_to_an_existing_query() {
        let mut out = [0u8; 128];
        let n = form_urlencode_url(b"https://e.test/s?x=1", &[(b"q", b"a")], &mut out).unwrap();
        assert_eq!(&out[..n], b"https://e.test/s?x=1&q=a");
    }

    #[test]
    fn a_multipart_body_names_its_parts_and_ends_with_the_boundary() {
        let mut out = [0u8; 1024];
        let file = MultipartFile {
            field: b"upload",
            filename: b"../evil\r\nname.txt",
            content_type: b"text/plain",
            data: b"hello",
        };
        let n = multipart_body(&[(b"title", b"Report")], &[file], &mut out).unwrap();
        let text = core::str::from_utf8(&out[..n]).unwrap();
        assert!(text.contains("name=\"title\"\r\n\r\nReport\r\n"));
        assert!(text.contains("name=\"upload\"; filename=\"evilname.txt\""));
        assert!(!text.contains("\r\nname.txt"));
        assert!(text.ends_with("--\r\n"));
    }

    #[test]
    fn the_gateway_request_carries_method_body_cookie_and_validators() {
        let mut out = [0u8; 1024];
        let request = ProxyRequest {
            method: HttpMethod::Post,
            url: b"https://e.test/f?q=1",
            body: b"a=1",
            content_type: b"application/x-www-form-urlencoded",
            cookie: b"sid=abc",
            if_none_match: b"\"v1\"",
            if_modified_since: b"Wed, 21 Oct 2015 07:28:00 GMT",
            accept_gzip: true,
        };
        let n = format_proxy_request(&request, &mut out);
        let text = core::str::from_utf8(&out[..n]).unwrap();
        assert!(text.starts_with("POST /api/browser/proxy?url=https%3A%2F%2Fe.test%2Ff%3Fq%3D1"));
        assert!(text.contains("Content-Length: 3"));
        assert!(text.contains("Cookie: sid=abc"));
        assert!(text.contains("If-None-Match: \"v1\""));
        assert!(text.contains("Accept-Encoding: gzip, deflate"));
        assert!(text.ends_with("\r\n\r\na=1"));
    }

    #[test]
    fn a_header_value_cannot_end_the_header_block() {
        let mut out = [0u8; 512];
        let request = ProxyRequest {
            method: HttpMethod::Get,
            url: b"https://e.test/",
            body: b"",
            content_type: b"",
            cookie: b"a=1\r\nX-Injected: yes",
            if_none_match: b"",
            if_modified_since: b"",
            accept_gzip: false,
        };
        let n = format_proxy_request(&request, &mut out);
        let text = core::str::from_utf8(&out[..n]).unwrap();
        assert!(text.contains("Cookie: a=1X-Injected: yes\r\n"));
        assert!(!text.contains("\r\nX-Injected"));
    }

    #[test]
    fn the_envelope_fields_are_read_without_a_json_dependency() {
        let json = br#"{"success": true, "status": 302, "location": "https://e.test/next", "set_cookie": "a=1\nb=2", "content_encoding": "gzip", "body_b64": "aGVsbG8=", "html": "hi"}"#;
        assert_eq!(proxy_status(json), Some(302));
        assert_eq!(
            proxy_string_field(json, b"location"),
            Some(&b"https://e.test/next"[..])
        );
        assert_eq!(
            proxy_string_field(json, b"content_encoding"),
            Some(&b"gzip"[..])
        );
        assert_eq!(proxy_string_field(json, b"missing"), None);
        let raw = proxy_string_field(json, b"set_cookie").unwrap();
        let mut cookies = [0u8; 32];
        let len = unescape_json_string(raw, &mut cookies).unwrap();
        assert_eq!(&cookies[..len], b"a=1\nb=2");
    }

    #[test]
    fn a_field_longer_than_the_buffer_is_read_as_far_as_it_goes() {
        let raw = proxy_string_field(br#"{"html": "abcd"}"#, b"html").unwrap();
        let mut out = [0u8; 3];
        let (len, stopped_early) = unescape_json_string_prefix(raw, &mut out);
        assert_eq!(&out[..len], b"abc");
        assert!(stopped_early);
        assert_eq!(unescape_json_string(raw, &mut [0u8; 3]), None);
        assert_eq!(unescape_json_string(raw, &mut [0u8; 4]), Some(4));
    }

    #[test]
    fn a_field_cut_by_the_transport_buffer_still_gives_up_its_front() {
        // A reply longer than the bytes the browser holds ends in the middle of
        // its last field, so that field has no closing quote on the wire. The
        // exact reader refuses it; a caller that can use a prefix gets it.
        let json = br#"{"success": true, "html": "p{color:red}body{margin"#;
        assert_eq!(proxy_string_field(json, b"html"), None);
        let raw = proxy_string_field_prefix(json, b"html").unwrap();
        let mut out = [0u8; 64];
        let (len, stopped_early) = unescape_json_string_prefix(raw, &mut out);
        assert!(!stopped_early);
        assert_eq!(&out[..len], b"p{color:red}body{margin");
        assert_eq!(proxy_string_field_prefix(json, b"missing"), None);
    }

    #[test]
    fn an_escape_the_cut_landed_inside_is_not_written_as_half_a_character() {
        let raw = proxy_string_field(br#"{"html": "ab\u00e9cd"}"#, b"html").unwrap();
        let mut out = [0u8; 3];
        let (len, stopped_early) = unescape_json_string_prefix(raw, &mut out);
        assert!(stopped_early);
        assert_eq!(&out[..len], b"ab");
    }

    #[test]
    fn base64_decodes_padded_and_ignores_whitespace() {
        let mut out = [0u8; 16];
        assert_eq!(base64_decode(b"aGVsbG8=", &mut out), Some(5));
        assert_eq!(&out[..5], b"hello");
        assert_eq!(base64_decode(b"aGVs\r\nbG8=", &mut out), Some(5));
        assert_eq!(base64_decode(b"aGVsbG8", &mut out), Some(5));
        assert_eq!(base64_decode(b"!!!!", &mut out), None);
        let mut tiny = [0u8; 2];
        assert_eq!(base64_decode(b"aGVsbG8=", &mut tiny), None);
    }

    #[test]
    fn latin1_and_windows_1252_convert_to_utf8() {
        let mut out = [0u8; 32];
        let result = decode_text(b"caf\xE9", Charset::Latin1, &mut out);
        assert_eq!(&out[..result.written], b"caf\xC3\xA9");
        assert_eq!(result.invalid, 0);

        let result = decode_text(b"\x93quoted\x94 \x80", Charset::Windows1252, &mut out);
        assert_eq!(
            &out[..result.written],
            b"\xE2\x80\x9Cquoted\xE2\x80\x9D \xE2\x82\xAC"
        );
        let result = decode_text(b"\x81", Charset::Windows1252, &mut out);
        assert_eq!(&out[..result.written], b"\xEF\xBF\xBD");
        assert_eq!(result.invalid, 1);
    }

    #[test]
    fn invalid_utf8_becomes_an_explicit_replacement() {
        let mut out = [0u8; 32];
        let result = decode_text(b"ok\xFF\xC3\x28", Charset::Utf8, &mut out);
        assert_eq!(&out[..result.written], b"ok\xEF\xBF\xBD\xEF\xBF\xBD(");
        assert_eq!(result.invalid, 2);
    }

    #[test]
    fn a_charset_label_is_read_from_the_content_type() {
        assert_eq!(
            charset_from_content_type(b"text/html; charset=iso-8859-1"),
            Charset::Latin1
        );
        assert_eq!(
            charset_from_content_type(b"text/html; charset=\"windows-1252\""),
            Charset::Windows1252
        );
        assert_eq!(
            charset_from_content_type(b"text/html; charset=utf-8"),
            Charset::Utf8
        );
        assert_eq!(charset_from_content_type(b"text/html"), Charset::Utf8);
    }

    #[test]
    fn a_conditional_request_reuses_a_cached_body_and_honours_no_store() {
        let mut cache = HttpCache::new();
        assert!(cache.store(
            b"https://e.test/a",
            b"\"v1\"",
            b"Wed, 21 Oct 2015 07:28:00 GMT",
            b"max-age=60",
            b"body"
        ));
        let mut etag = [0u8; 64];
        let mut date = [0u8; 64];
        let (etag_len, date_len) =
            cache.conditional_headers(b"https://e.test/a", &mut etag, &mut date);
        assert_eq!(&etag[..etag_len], b"\"v1\"");
        assert!(date_len > 0);
        assert_eq!(cache.lookup(b"https://e.test/a").unwrap().body(), b"body");

        assert!(!cache.store(b"https://e.test/a", b"\"v2\"", b"", b"no-store", b"new"));
        assert!(cache.lookup(b"https://e.test/a").is_none());
    }

    #[test]
    fn the_cache_keeps_a_bounded_number_of_entries() {
        let mut cache = HttpCache::new();
        for index in 0..4u8 {
            let mut url = [0u8; 24];
            url[..15].copy_from_slice(b"https://e.test/");
            url[15] = b'0' + index;
            assert!(cache.store(&url[..16], b"\"x\"", b"", b"", b"body"));
        }
        let live = (0..4u8)
            .filter(|index| {
                let mut url = [0u8; 24];
                url[..15].copy_from_slice(b"https://e.test/");
                url[15] = b'0' + index;
                cache.lookup(&url[..16]).is_some()
            })
            .count();
        assert_eq!(live, MAX_CACHE_ENTRIES);
    }

    /// The exact shape the gateway returns for a compressed, non-UTF-8 page:
    /// a base64 body, a gzip coding and a Latin-1 charset. Decoding it is the
    /// browser's job, and every step is bounded.
    #[test]
    fn a_gateway_envelope_is_walked_to_drawable_text() {
        // gzip('<html><body><h1>Caf\xe9</h1></body></html>')
        const B64: &[u8] = b"H4sIAAAAAAAC/7PJKMnNsbNJyk+ptLPJMLRzTkx7aaMPZNjoQ8T0wQoAxEYgnicAAAA=";
        let mut envelope = [0u8; 512];
        let mut length = 0usize;
        for part in [
            b"{\"success\": true, \"url\": \"http://example.test/page\", \"status\": 200, "
                as &[u8],
            b"\"content_type\": \"text/html; charset=iso-8859-1\", ",
            b"\"content_encoding\": \"gzip\", \"body_b64\": \"",
            B64,
            b"\"}",
        ] {
            envelope[length..length + part.len()].copy_from_slice(part);
            length += part.len();
        }
        let envelope = &envelope[..length];

        assert_eq!(proxy_status(envelope), Some(200));
        let mut content_type = [0u8; 64];
        let content_type_len = unescape_json_string(
            proxy_string_field(envelope, b"content_type").unwrap(),
            &mut content_type,
        )
        .unwrap();
        let encoding = proxy_string_field(envelope, b"content_encoding").unwrap();

        let mut wire = [0u8; 128];
        let wire_len = base64_decode(
            proxy_string_field(envelope, b"body_b64").unwrap(),
            &mut wire,
        )
        .unwrap();
        let mut inflated = [0u8; 128];
        let inflated_len =
            crate::inflate::decode_content_encoding(encoding, &wire[..wire_len], &mut inflated)
                .unwrap();
        assert_eq!(
            &inflated[..inflated_len],
            b"<html><body><h1>Caf\xe9</h1></body></html>"
        );

        let mut text = [0u8; 256];
        let decoded = decode_text(
            &inflated[..inflated_len],
            charset_from_content_type(&content_type[..content_type_len]),
            &mut text,
        );
        assert_eq!(decoded.invalid, 0);
        assert_eq!(
            &text[..decoded.written],
            b"<html><body><h1>Caf\xc3\xa9</h1></body></html>"
        );
    }

    #[test]
    fn test_post_body_encoding_and_redirect_method_preservation() {
        let mut out = [0u8; 512];
        let post_body = b"user=alice&action=login";
        let req = ProxyRequest {
            method: HttpMethod::Post,
            url: b"https://api.interos.org/v1/auth",
            body: post_body,
            content_type: b"application/x-www-form-urlencoded",
            cookie: b"session=xyz",
            if_none_match: b"",
            if_modified_since: b"",
            accept_gzip: false,
        };
        let len = format_proxy_request(&req, &mut out);
        let s = core::str::from_utf8(&out[..len]).expect("valid request bytes");
        assert!(
            s.starts_with("POST /api/browser/proxy?url=https%3A%2F%2Fapi.interos.org%2Fv1%2Fauth")
        );
        assert!(s.contains("Content-Length: 23\r\n"));
        assert!(s.contains("Content-Type: application/x-www-form-urlencoded\r\n"));
        assert!(s.ends_with("\r\n\r\nuser=alice&action=login"));

        // 303 must switch to GET and drop POST body
        let m303 = method_for_redirect(303, HttpMethod::Post);
        assert_eq!(m303, HttpMethod::Get);

        // 307 must preserve POST method and body
        let m307 = method_for_redirect(307, HttpMethod::Post);
        assert_eq!(m307, HttpMethod::Post);

        // 308 must also preserve POST method and body
        let m308 = method_for_redirect(308, HttpMethod::Post);
        assert_eq!(m308, HttpMethod::Post);
    }

    #[test]
    fn test_cookie_jar_scoping_rules() {
        let mut jar = CookieJar::new();
        // A cookie whose domain attribute names the host itself is the
        // host-only cookie: it stays on that host.
        assert_eq!(
            jar.store(
                b"https://api.example.com/",
                b"global=1; Domain=api.example.com; Path=/",
                1000
            ),
            CookieOutcome::Stored
        );
        // Host-only cookie: scoped strictly to auth.example.com
        assert_eq!(
            jar.store(
                b"https://auth.example.com/login",
                b"auth_token=secret; Path=/login; Secure",
                1000
            ),
            CookieOutcome::Stored
        );
        // Path-scoped cookie
        assert_eq!(
            jar.store(
                b"https://example.com/app",
                b"app_state=active; Path=/app; SameSite=Strict",
                1000
            ),
            CookieOutcome::Stored
        );
        // Public suffix cookie must be rejected
        assert_eq!(
            jar.store(b"https://evil.co.uk/", b"bad=1; Domain=co.uk", 1000),
            CookieOutcome::Rejected
        );

        let mut out = [0u8; 256];

        // Root request to api.example.com receives the host-only cookie, but
        // NOT the path or the auth cookie.
        let n = jar.header_for(b"https://api.example.com/", 1001, &mut out);
        let header = core::str::from_utf8(&out[..n]).unwrap();
        assert!(header.contains("global=1"));
        assert!(!header.contains("auth_token"));
        assert!(!header.contains("app_state"));

        // Request to auth.example.com/login (HTTPS) receives the auth cookie
        let n = jar.header_for(b"https://auth.example.com/login", 1001, &mut out);
        let header = core::str::from_utf8(&out[..n]).unwrap();
        assert!(!header.contains("global=1"));
        assert!(header.contains("auth_token=secret"));

        // Insecure HTTP request to auth.example.com/login must NOT receive Secure auth_token
        let n = jar.header_for(b"http://auth.example.com/login", 1001, &mut out);
        let header = core::str::from_utf8(&out[..n]).unwrap();
        assert!(!header.contains("auth_token"));

        // Request to other.org must receive NO cookies
        let n = jar.header_for(b"https://other.org/", 1001, &mut out);
        assert_eq!(n, 0);
    }

    #[test]
    fn test_cookie_jar_samesite_policy() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(
                b"https://service.example.com/",
                b"c_strict=A; SameSite=Strict",
                1000
            ),
            CookieOutcome::Stored
        );
        assert_eq!(
            jar.store(
                b"https://service.example.com/",
                b"c_lax=B; SameSite=Lax",
                1000
            ),
            CookieOutcome::Stored
        );
        assert_eq!(
            jar.store(
                b"https://service.example.com/",
                b"c_none=C; SameSite=None; Secure",
                1000
            ),
            CookieOutcome::Stored
        );

        let mut out = [0u8; 256];

        // Same-site request: all three cookies sent
        let n = jar.header_for_request(
            b"https://service.example.com/api",
            false,
            true,
            true,
            1000,
            &mut out,
        );
        let header = core::str::from_utf8(&out[..n]).unwrap();
        assert!(header.contains("c_strict=A"));
        assert!(header.contains("c_lax=B"));
        assert!(header.contains("c_none=C"));

        // Cross-site top-level GET: Strict omitted, Lax and None included
        let n = jar.header_for_request(
            b"https://service.example.com/api",
            true,
            true,
            true,
            1000,
            &mut out,
        );
        let header = core::str::from_utf8(&out[..n]).unwrap();
        assert!(!header.contains("c_strict="));
        assert!(header.contains("c_lax=B"));
        assert!(header.contains("c_none=C"));

        // Cross-site top-level POST: Strict and Lax omitted, only None included
        let n = jar.header_for_request(
            b"https://service.example.com/api",
            true,
            true,
            false,
            1000,
            &mut out,
        );
        let header = core::str::from_utf8(&out[..n]).unwrap();
        assert!(!header.contains("c_strict="));
        assert!(!header.contains("c_lax="));
        assert!(header.contains("c_none=C"));

        // Cross-site request the page made for itself: Lax is omitted even
        // though the method is safe. A Lax cookie is for a navigation the
        // person started, not for a request the page made.
        let n = jar.header_for_request(
            b"https://service.example.com/api",
            true,
            false,
            true,
            1000,
            &mut out,
        );
        let header = core::str::from_utf8(&out[..n]).unwrap();
        assert!(!header.contains("c_strict="));
        assert!(!header.contains("c_lax="));
        assert!(header.contains("c_none=C"));
    }

    /// A `SameSite=None` cookie without `Secure` is refused.
    ///
    /// WHY this matters: a `None` cookie is sent on every cross-site request,
    /// so without `Secure` a site could set one that also travels over
    /// plaintext.
    #[test]
    fn a_samesite_none_cookie_without_secure_is_refused() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(
                b"https://service.example.com/",
                b"c_none=C; SameSite=None",
                1000
            ),
            CookieOutcome::Rejected
        );
        assert_eq!(
            jar.store(
                b"https://service.example.com/",
                b"c_none=C; SameSite=None; Secure",
                1000
            ),
            CookieOutcome::Stored
        );
    }

    /// Hosts under one registrable domain are the same site.
    ///
    /// WHY this matters: the suffix source turns `www.example.com` and
    /// `example.com` into the same site without treating `co.uk` as one.
    #[test]
    fn registrable_domains_decide_the_site() {
        let jar = CookieJar::new();
        assert!(!jar.is_cross_site(b"example.com", b"example.com"));
        assert!(!jar.is_cross_site(b"example.com", b"EXAMPLE.com"));
        assert!(!jar.is_cross_site(b"www.example.com", b"shop.example.com"));
        assert!(jar.is_cross_site(b"example.com", b"other.com"));
        assert!(jar.is_cross_site(b"example.com", b"example.co.uk"));
    }

    /// A host with no dot has no registrable domain, so the jar refuses it.
    ///
    /// WHY this matters: the device refuses to guess. A name with no suffix
    /// cannot be separated from a public suffix without the suffix data, so
    /// the cookie is refused rather than scoped on a guess.
    #[test]
    fn a_single_label_host_is_refused_rather_than_guessed() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(b"http://localhost:8080/", b"a=1", 1000),
            CookieOutcome::Rejected
        );
        assert!(jar.is_cross_site(b"localhost", b"example.com"));
    }

    #[test]
    fn strict_is_not_sent_on_a_cross_site_navigation_or_subresource() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(
                b"https://service.example.com/",
                b"strict=1; SameSite=Strict",
                1000
            ),
            CookieOutcome::Stored
        );
        let mut out = [0u8; 64];
        let navigation = jar.header_for_request(
            b"https://service.example.com/",
            true,
            true,
            true,
            1000,
            &mut out,
        );
        assert_eq!(navigation, 0);
        let subresource = jar.header_for_request(
            b"https://service.example.com/image.png",
            true,
            false,
            true,
            1000,
            &mut out,
        );
        assert_eq!(subresource, 0);
    }

    #[test]
    fn lax_is_sent_on_a_top_level_navigation_but_not_a_subresource() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(
                b"https://service.example.com/",
                b"lax=1; SameSite=Lax",
                1000
            ),
            CookieOutcome::Stored
        );
        let mut out = [0u8; 64];
        let navigation = jar.header_for_request(
            b"https://service.example.com/",
            true,
            true,
            true,
            1000,
            &mut out,
        );
        assert_eq!(&out[..navigation], b"lax=1");
        let subresource = jar.header_for_request(
            b"https://service.example.com/image.png",
            true,
            false,
            true,
            1000,
            &mut out,
        );
        assert_eq!(subresource, 0);
    }

    #[test]
    fn none_requires_secure_and_is_otherwise_rejected() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(
                b"https://service.example.com/",
                b"none=1; SameSite=None",
                1000
            ),
            CookieOutcome::Rejected
        );
        assert_eq!(
            jar.store(
                b"https://service.example.com/",
                b"none=1; SameSite=None; Secure",
                1000
            ),
            CookieOutcome::Stored
        );
    }

    #[test]
    fn an_absent_samesite_attribute_defaults_to_lax() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(b"https://service.example.com/", b"default=1", 1000),
            CookieOutcome::Stored
        );
        assert_eq!(jar.cookie(0).unwrap().same_site(), SameSitePolicy::Lax);
        let mut out = [0u8; 64];
        let subresource = jar.header_for_request(
            b"https://service.example.com/image.png",
            true,
            false,
            true,
            1000,
            &mut out,
        );
        assert_eq!(subresource, 0);
        let navigation = jar.header_for_request(
            b"https://service.example.com/",
            true,
            true,
            true,
            1000,
            &mut out,
        );
        assert_eq!(&out[..navigation], b"default=1");
    }

    #[test]
    fn public_suffix_hosts_are_refused_and_registrable_domains_are_accepted() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(b"https://com/", b"bad=1", 1000),
            CookieOutcome::Rejected
        );
        assert_eq!(
            jar.store(b"https://co.uk/", b"bad=1", 1000),
            CookieOutcome::Rejected
        );
        assert_eq!(
            jar.store(b"https://github.io/", b"bad=1", 1000),
            CookieOutcome::Rejected
        );
        assert_eq!(
            jar.store(b"https://example.com/", b"good=1", 1000),
            CookieOutcome::Stored
        );
    }

    #[test]
    fn the_suffix_source_seam_can_be_swapped_and_unknown_data_fails_closed() {
        let mut built_in = CookieJar::new();
        assert_eq!(
            built_in.store(b"https://example.com/", b"a=1", 1000),
            CookieOutcome::Stored
        );

        let mut custom = CookieJar::with_suffix_source(&TEST_PUBLIC_SUFFIX_SOURCE);
        assert_eq!(
            custom.store(b"https://example.com/", b"a=1", 1000),
            CookieOutcome::Rejected
        );
        assert_eq!(
            custom.store(b"https://allowed.test/", b"a=1", 1000),
            CookieOutcome::Stored
        );
        assert_eq!(
            custom.store(b"https://unknown.test/", b"a=1", 1000),
            CookieOutcome::Rejected
        );
    }

    /// The page that asked decides the site, not the address alone.
    ///
    /// WHY this matters: the request reaches `bank.com` either way, but the
    /// page that asked lives on another site, so the `Strict` cookie of
    /// `bank.com` must not travel with the request. The address alone
    /// cannot answer the question, which is why the caller has to.
    #[test]
    fn a_cross_site_page_does_not_receive_the_targets_strict_cookie() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(b"https://bank.com/", b"strict=1; SameSite=Strict", 1000),
            CookieOutcome::Stored
        );
        let mut out = [0u8; 64];

        // The page that asked is on another site.
        let cross_site = jar.is_cross_site(b"news.example.com", b"bank.com");
        assert!(cross_site);
        let n =
            jar.header_for_request(b"https://bank.com/", cross_site, true, true, 1000, &mut out);
        assert_eq!(n, 0);

        // The page that asked is on the target's own site.
        let same_site = jar.is_cross_site(b"www.bank.com", b"bank.com");
        assert!(!same_site);
        let n = jar.header_for_request(b"https://bank.com/", same_site, true, true, 1000, &mut out);
        assert_eq!(&out[..n], b"strict=1");
    }

    /// A request whose initiator names no site is judged cross-site.
    ///
    /// WHY this matters: the jar cannot widen a cookie's reach because the
    /// page that asked could not be placed, so the strictest policy applies.
    #[test]
    fn a_page_that_names_no_site_is_judged_cross_site() {
        let jar = CookieJar::new();
        assert!(jar.is_cross_site(b"", b"example.com"));
    }

    /// A multi-label suffix the seed does not carry leaves each host alone.
    ///
    /// WHY this matters: the bundled seed is a seed and not the Public
    /// Suffix List. `co.uk` is carried, so two hosts under it are two
    /// sites. `co.ke` is not carried, and the browser cannot know that the
    /// two-label prefix is a public suffix, so it fails closed and gives
    /// each host under it its own site. A deployment that needs the wider
    /// boundary installs a maintained list through the same seam.
    #[test]
    fn an_unlisted_multi_label_suffix_leaves_each_host_its_own_site() {
        let jar = CookieJar::new();
        assert!(jar.is_cross_site(b"bank.co.uk", b"shop.co.uk"));
        assert!(jar.is_cross_site(b"bank.co.ke", b"shop.co.ke"));
    }

    /// The registrable domain of a host under an unknown suffix is the host.
    ///
    /// WHY this matters: the default rule names only the last label, so the
    /// two labels in front of it may be a public suffix the browser has
    /// never heard of. The browser cannot tell, so it gives the host its
    /// own site rather than a site it shares with every sibling.
    #[test]
    fn an_unlisted_multi_label_suffix_leaves_the_host_its_own_site() {
        let jar = CookieJar::new();
        let mut out = [0u8; MAX_HOST_NAME_BYTES];
        let (len, _answer) = jar.registrable_domain(b"bank.co.ke", &mut out).unwrap();
        assert_eq!(&out[..len], b"bank.co.ke");
    }

    /// A `Domain=` attribute may not name a boundary the browser cannot see.
    ///
    /// WHY this matters: `co.ke` may be a public suffix, and a cookie
    /// scoped to it would travel to every host beneath it. The browser
    /// cannot know, so it refuses the widening.
    #[test]
    fn a_domain_attribute_naming_an_unknown_boundary_is_refused() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(b"https://bank.co.ke/", b"k=v; Domain=co.ke", 1000),
            CookieOutcome::Rejected
        );
        assert_eq!(
            jar.store(b"https://bank.co.ke/", b"k=v; Domain=.co.ke", 1000),
            CookieOutcome::Rejected
        );
    }

    /// A `Domain=` attribute may name the host itself.
    ///
    /// WHY this matters: refusing every `Domain=` attribute would break the
    /// sites that use one for their own name. The refusal is about the
    /// boundary, not about the attribute.
    #[test]
    fn a_domain_attribute_naming_the_host_itself_is_accepted() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(b"https://bank.co.ke/", b"k=v; Domain=bank.co.ke", 1000),
            CookieOutcome::Stored
        );
    }

    /// A `Domain=` attribute under an unknown suffix keeps the cookie with
    /// its host.
    ///
    /// WHY this matters: the browser has not been told where the public
    /// suffix ends, so the host it is looking at may itself be a public
    /// suffix. A cookie that travelled to the hosts beneath it would be
    /// shared with sites it never chose, so the cookie does not widen.
    #[test]
    fn a_domain_attribute_under_an_unknown_suffix_keeps_the_cookie_with_its_host() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(b"https://bank.co.ke/", b"k=v; Domain=bank.co.ke", 1000),
            CookieOutcome::Stored
        );
        assert_eq!(
            jar.cookie(0).map(|cookie| cookie.is_host_only()),
            Some(true),
            "a cookie under an unknown suffix may not widen past its host"
        );
        let mut out = [0u8; 128];
        assert_eq!(
            jar.header_for_request(
                b"https://sub.bank.co.ke/",
                false,
                true,
                true,
                1000,
                &mut out
            ),
            0,
            "the cookie reached a host beneath the one that set it"
        );
    }

    /// A cookie scoped to an unknown apex does not travel beneath it.
    ///
    /// WHY this matters: `co.ke` may be a public suffix, and a cookie scoped
    /// to it would travel to every host beneath it. The browser cannot know,
    /// so the cookie stays with the host that set it.
    #[test]
    fn a_cookie_scoped_to_an_unknown_apex_does_not_travel_beneath_it() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(b"https://co.ke/", b"k=v; Domain=co.ke", 1000),
            CookieOutcome::Stored
        );
        assert_eq!(
            jar.cookie(0).map(|cookie| cookie.is_host_only()),
            Some(true),
            "a cookie scoped to an unknown apex may not widen"
        );
        let mut out = [0u8; 128];
        assert_eq!(
            jar.header_for_request(b"https://bank.co.ke/", false, true, true, 1000, &mut out),
            0,
            "the cookie reached a host beneath the unknown apex"
        );
        assert_eq!(
            jar.header_for_request(b"https://co.ke/", false, true, true, 1000, &mut out),
            3,
            "the host that set the cookie lost it"
        );
    }

    /// A restored cookie that claims a wider scope under an unknown suffix
    /// is refused.
    ///
    /// WHY this matters: the file is not the origin that set the cookie, so
    /// the jar's own rule is the only thing that keeps the scope honest.
    /// Under the default rule the browser does not know where the public
    /// suffix ends, so a cookie wider than its host is refused.
    #[test]
    fn a_restored_cookie_that_claims_a_wider_scope_under_an_unknown_suffix_is_refused() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(
                b"https://bank.co.ke/",
                b"k=v; Path=/; Max-Age=3600",
                1_700_000_000
            ),
            CookieOutcome::Stored
        );
        let mut blob = [0u8; MAX_COOKIE_JAR_BYTES];
        let bytes = match jar.serialize(&mut blob) {
            CookieSerializeOutcome::Complete { bytes } => bytes,
            other => panic!("the jar did not fit its own bound: {:?}", other),
        };
        // The file now claims the cookie is scoped wider than its host.
        let flags = COOKIE_JAR_HEADER_BYTES + 4;
        blob[flags] &= !COOKIE_FLAG_HOST_ONLY;
        let payload_end = bytes - COOKIE_JAR_CHECKSUM_BYTES;
        let checksum = cookie_jar_fnv1a32(&blob[..payload_end]);
        blob[payload_end..payload_end + COOKIE_JAR_CHECKSUM_BYTES]
            .copy_from_slice(&checksum.to_le_bytes());

        let mut restored = CookieJar::new();
        assert!(
            !restored.deserialize_into(&blob[..bytes], 1_700_000_100),
            "a cookie that claims a wider scope under an unknown suffix was restored"
        );
        assert!(
            restored.is_empty(),
            "a refused file must leave the jar empty"
        );
    }

    /// A restored cookie under a listed suffix keeps the scope it was given.
    ///
    /// WHY this matters: the refusal above is about suffixes the browser does
    /// not know. A listed suffix keeps its old meaning, so a cookie that
    /// named the domain itself still travels to the hosts beneath it.
    #[test]
    fn a_restored_cookie_under_a_listed_suffix_keeps_its_scope() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(
                b"https://api.example.com/",
                b"shared=1; Domain=example.com; Path=/; Max-Age=3600",
                1_700_000_000
            ),
            CookieOutcome::Stored
        );
        let mut blob = [0u8; MAX_COOKIE_JAR_BYTES];
        let bytes = match jar.serialize(&mut blob) {
            CookieSerializeOutcome::Complete { bytes } => bytes,
            other => panic!("the jar did not fit its own bound: {:?}", other),
        };

        let mut restored = CookieJar::new();
        assert!(restored.deserialize_into(&blob[..bytes], 1_700_000_100));
        assert_eq!(
            restored.cookie(0).map(|cookie| cookie.is_host_only()),
            Some(false),
            "a listed suffix no longer keeps the scope the origin asked for"
        );
        let mut out = [0u8; 128];
        let n = restored.header_for(b"https://sub.example.com/", 1_700_000_100, &mut out);
        let text = core::str::from_utf8(&out[..n]).unwrap();
        assert_eq!(text, "shared=1", "the restored cookie lost its scope");
    }

    /// A suffix the seed carries still is a boundary.
    ///
    /// WHY this matters: the fail-closed rule is about the suffixes the
    /// browser does not know. A listed suffix keeps its old meaning, so
    /// `co.uk` still separates the hosts under it and a cookie may not be
    /// widened to it.
    #[test]
    fn a_listed_multi_label_suffix_is_still_a_boundary() {
        let jar = CookieJar::new();
        assert!(jar.is_cross_site(b"bank.co.uk", b"shop.co.uk"));
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(b"https://bank.co.uk/", b"k=v; Domain=co.uk", 1000),
            CookieOutcome::Rejected
        );
    }

    /// A listed suffix keeps the hosts under it in one site.
    ///
    /// WHY this matters: the fail-closed rule must not cost the browser the
    /// boundaries it does know. `www.example.com` is still `example.com`.
    #[test]
    fn a_listed_tld_keeps_the_hosts_under_it_in_one_site() {
        let jar = CookieJar::new();
        assert!(!jar.is_cross_site(b"example.com", b"www.example.com"));
        assert!(!jar.is_cross_site(b"example.com", b"shop.example.com"));
    }

    /// A host of two labels under an unlisted suffix is its own site.
    ///
    /// WHY this matters: a host of two labels has no two-label prefix in
    /// front of its last label, so there is nothing the fail-closed rule
    /// could hide. `example.ke` is still `example.ke`.
    #[test]
    fn a_two_label_host_under_an_unlisted_tld_is_its_own_site() {
        let jar = CookieJar::new();
        let mut out = [0u8; MAX_HOST_NAME_BYTES];
        let (len, _answer) = jar.registrable_domain(b"example.ke", &mut out).unwrap();
        assert_eq!(&out[..len], b"example.ke");
        assert!(jar.is_cross_site(b"example.ke", b"other.ke"));
    }

    /// An address is not a site, so it is refused.
    ///
    /// WHY this matters: an address literal has no public suffix, and a
    /// cookie scoped to one would be shared by every host that answers to
    /// it. The browser cannot place it, so it refuses the cookie.
    #[test]
    fn an_address_literal_is_refused() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(b"http://192.168.0.1/", b"a=1", 1000),
            CookieOutcome::Rejected
        );
        assert!(jar.is_cross_site(b"192.168.0.1", b"example.com"));
    }

    #[test]
    fn test_cookie_jar_public_suffix_matching() {
        let mut jar = CookieJar::new();

        // Reject public suffixes as domain attribute
        assert_eq!(
            jar.store(b"https://sub.co.uk/", b"k=v; Domain=co.uk", 1000),
            CookieOutcome::Rejected
        );
        assert_eq!(
            jar.store(b"https://shop.com.au/", b"k=v; Domain=com.au", 1000),
            CookieOutcome::Rejected
        );
        assert_eq!(
            jar.store(b"https://charity.org.uk/", b"k=v; Domain=org.uk", 1000),
            CookieOutcome::Rejected
        );

        // A registrable parent domain is accepted; the public suffix above it
        // is not.
        assert_eq!(
            jar.store(
                b"https://sub.example.co.uk/",
                b"uk_domain=v; Domain=example.co.uk",
                1000
            ),
            CookieOutcome::Stored
        );
        assert_eq!(
            jar.store(
                b"https://api.example.com/",
                b"global=v; Domain=example.com",
                1000
            ),
            CookieOutcome::Stored
        );

        // Reject setting cookie for completely unrelated domain
        assert_eq!(
            jar.store(b"https://site.example.com/", b"k=v; Domain=other.com", 1000),
            CookieOutcome::Rejected
        );

        // A domain attribute that names the host scopes that domain.
        assert_eq!(
            jar.store(
                b"https://site.example.com/",
                b"k=v; Domain=site.example.com",
                1000
            ),
            CookieOutcome::Stored
        );
        let mut out = [0u8; 256];
        let n = jar.header_for(b"https://site.example.com/", 1000, &mut out);
        let header = core::str::from_utf8(&out[..n]).unwrap();
        assert!(header.contains("k=v"));
        let n = jar.header_for(b"https://other.example.com/", 1000, &mut out);
        let header = core::str::from_utf8(&out[..n]).unwrap();
        assert!(header.contains("global=v"));
        assert!(!header.contains("k=v"));
    }

    #[test]
    fn test_cookie_jar_secure_flag_enforcement() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(b"https://secure.bank.com/", b"session_id=xyz; Secure", 1000),
            CookieOutcome::Stored
        );
        assert_eq!(
            jar.store(b"https://secure.bank.com/", b"public_pref=dark", 1000),
            CookieOutcome::Stored
        );

        let mut out = [0u8; 256];

        // HTTPS request receives both cookies
        let n = jar.header_for(b"https://secure.bank.com/dashboard", 1000, &mut out);
        let header = core::str::from_utf8(&out[..n]).unwrap();
        assert!(header.contains("session_id=xyz"));
        assert!(header.contains("public_pref=dark"));

        // Plain HTTP request NEVER receives the Secure session_id cookie
        let n = jar.header_for(b"http://secure.bank.com/dashboard", 1000, &mut out);
        let header = core::str::from_utf8(&out[..n]).unwrap();
        assert!(!header.contains("session_id="));
        assert!(header.contains("public_pref=dark"));
    }

    #[test]
    fn test_cookie_jar_path_scoping_and_ordering() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(b"https://example.com/", b"c_root=0; Path=/", 1000),
            CookieOutcome::Stored
        );
        assert_eq!(
            jar.store(b"https://example.com/app", b"c_app=1; Path=/app", 1000),
            CookieOutcome::Stored
        );
        assert_eq!(
            jar.store(
                b"https://example.com/app/deep",
                b"c_deep=2; Path=/app/deep",
                1000
            ),
            CookieOutcome::Stored
        );

        let mut out = [0u8; 256];

        // Deepest path receives all 3, ordered by path length descending
        let n = jar.header_for(b"https://example.com/app/deep/item", 1000, &mut out);
        let header = core::str::from_utf8(&out[..n]).unwrap();
        assert!(header.contains("c_deep=2"));
        assert!(header.contains("c_app=1"));
        assert!(header.contains("c_root=0"));
        // Check order: c_deep must precede c_app, which must precede c_root
        let deep_idx = header.find("c_deep=2").unwrap();
        let app_idx = header.find("c_app=1").unwrap();
        let root_idx = header.find("c_root=0").unwrap();
        assert!(deep_idx < app_idx);
        assert!(app_idx < root_idx);

        // Middle path receives c_app and c_root, but not c_deep
        let n = jar.header_for(b"https://example.com/app/other", 1000, &mut out);
        let header = core::str::from_utf8(&out[..n]).unwrap();
        assert!(!header.contains("c_deep="));
        assert!(header.contains("c_app=1"));
        assert!(header.contains("c_root=0"));

        // Unrelated path receives only root
        let n = jar.header_for(b"https://example.com/settings", 1000, &mut out);
        let header = core::str::from_utf8(&out[..n]).unwrap();
        assert_eq!(header, "c_root=0");
    }

    #[test]
    fn test_tls_stream_client_hello_record_begins_with_handshake_header() {
        use interos_std::tls::{DefaultCertVerifier, MemoryStream, TlsClient, TlsConfig};
        let verifier = DefaultCertVerifier::for_host("interos.org");
        let config = TlsConfig::new("interos.org", [0x33; 32], [0x55; 32], &verifier).unwrap();

        let read_buf = [0u8; 64];
        let mut write_buf = [0u8; 2048];
        let stream = MemoryStream::new(&read_buf, &mut write_buf);
        let mut client = TlsClient::new(stream, config);

        let mut out = [0u8; 2048];
        let len = client.session.start_handshake(&mut out).unwrap();
        assert!(len >= 5);
        // TLS record header: content type 0x16 (Handshake), legacy version 0x0301 or 0x0303
        assert_eq!(out[0], 0x16);
        assert_eq!(out[1], 0x03);
        // Handshake type 0x01 = ClientHello
        assert_eq!(out[5], 0x01);
    }

    #[test]
    fn test_tls_handshake_fails_closed_on_corrupt_data() {
        use interos_std::tls::{DefaultCertVerifier, MemoryStream, TlsClient, TlsConfig};
        let verifier = DefaultCertVerifier::for_host("interos.org");
        let config = TlsConfig::new("interos.org", [0x33; 32], [0x55; 32], &verifier).unwrap();

        // Server sends corrupt/truncated record
        let server_reply = [0x16, 0x03, 0x03, 0x00, 0x02, 0xff, 0xff];
        let mut write_buf = [0u8; 2048];
        let stream = MemoryStream::new(&server_reply, &mut write_buf);
        let mut client = TlsClient::new(stream, config);

        let res = perform_tls_handshake(&mut client);
        assert_eq!(res, Err(FetchErrorKind::TlsHandshakeFailed));
    }

    #[test]
    fn test_parse_ipv4_matrix() {
        assert_eq!(parse_ipv4(b"127.0.0.1"), Some([127, 0, 0, 1]));
        assert_eq!(parse_ipv4(b"10.0.2.2"), Some([10, 0, 2, 2]));
        assert_eq!(parse_ipv4(b"255.255.255.255"), Some([255, 255, 255, 255]));
        assert_eq!(parse_ipv4(b"0.0.0.0"), Some([0, 0, 0, 0]));
        assert_eq!(parse_ipv4(b"256.0.0.1"), None);
        assert_eq!(parse_ipv4(b"1.2.3"), None);
        assert_eq!(parse_ipv4(b"1.2.3.4.5"), None);
        assert_eq!(parse_ipv4(b"example.com"), None);
        assert_eq!(parse_ipv4(b""), None);
    }

    #[test]
    fn test_decode_chunked_body_single_chunk() {
        let mut data = *b"5\r\nHello\r\n0\r\n\r\n";
        let len = decode_chunked_body_in_place(&mut data).expect("chunked decode");
        assert_eq!(&data[..len], b"Hello");
    }

    #[test]
    fn test_decode_chunked_body_multi_chunk() {
        let mut data = *b"4\r\nWiki\r\n6\r\npedia \r\n2\r\nis\r\n0\r\n\r\n";
        let len = decode_chunked_body_in_place(&mut data).expect("multi chunk decode");
        assert_eq!(&data[..len], b"Wikipedia is");
    }

    #[test]
    fn test_decode_chunked_body_with_chunk_extension() {
        let mut data = *b"4;ext=test\r\nWiki\r\n0\r\n\r\n";
        let len = decode_chunked_body_in_place(&mut data).expect("chunk ext decode");
        assert_eq!(&data[..len], b"Wiki");
    }

    #[test]
    fn test_decode_chunked_body_hex_cases() {
        let mut data = *b"a\r\n0123456789\r\n0\r\n\r\n";
        let len = decode_chunked_body_in_place(&mut data).expect("hex lowercase");
        assert_eq!(&data[..len], b"0123456789");

        let mut data_upper = *b"F\r\n0123456789abcde\r\n0\r\n\r\n";
        let len_upper = decode_chunked_body_in_place(&mut data_upper).expect("hex uppercase");
        assert_eq!(&data_upper[..len_upper], b"0123456789abcde");
    }

    #[test]
    fn test_decode_chunked_body_empty() {
        let mut data = *b"0\r\n\r\n";
        let len = decode_chunked_body_in_place(&mut data).expect("empty chunked");
        assert_eq!(len, 0);
    }

    #[test]
    fn test_decode_chunked_body_with_trailers() {
        let mut data = *b"5\r\nHello\r\n0\r\nExpires: never\r\n\r\n";
        let len = decode_chunked_body_in_place(&mut data).expect("trailers decode");
        assert_eq!(&data[..len], b"Hello");
    }

    #[test]
    fn test_decode_chunked_body_malformed_errors() {
        let mut bad_hex = *b"ZZ\r\n";
        assert_eq!(decode_chunked_body_in_place(&mut bad_hex), Err(()));

        let mut truncated_data = *b"5\r\nHel";
        assert_eq!(decode_chunked_body_in_place(&mut truncated_data), Err(()));

        let mut missing_crlf = *b"5\r\nHello";
        assert_eq!(decode_chunked_body_in_place(&mut missing_crlf), Err(()));

        let mut unterminated = *b"5\r\nHello\r\n";
        assert_eq!(decode_chunked_body_in_place(&mut unterminated), Err(()));
    }

    #[test]
    fn unrecognized_samesite_keeps_lax_default_instead_of_none() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(
                b"http://service.example.com/",
                b"c_bad=1; SameSite=bogus",
                1000
            ),
            CookieOutcome::Stored,
            "unrecognized SameSite must stay Lax (not downgrade to None which requires Secure)"
        );
        assert_eq!(jar.cookie(0).unwrap().same_site(), SameSitePolicy::Lax);

        let mut jar2 = CookieJar::new();
        assert_eq!(
            jar2.store(
                b"https://service.example.com/",
                b"c_empty=1; SameSite=",
                1000
            ),
            CookieOutcome::Stored
        );
        assert_eq!(jar2.cookie(0).unwrap().same_site(), SameSitePolicy::Lax);

        // Cross-site subresource request must NOT send the Lax-defaulted cookie.
        let mut out = [0u8; 128];
        let n = jar2.header_for_request(
            b"https://service.example.com/api",
            true,
            false,
            true,
            1000,
            &mut out,
        );
        assert_eq!(n, 0);

        // Cross-site top-level safe GET navigation MAY send the Lax cookie.
        let n = jar2.header_for_request(
            b"https://service.example.com/home",
            true,
            true,
            true,
            1000,
            &mut out,
        );
        assert_eq!(&out[..n], b"c_empty=1");
    }

    #[test]
    fn csp_policy_unrestricted_and_directive_fallback() {
        let page = b"https://app.example.com/index.html";
        let open = CspPolicy::UNRESTRICTED;
        assert!(open.allows_inline_script());
        assert!(open.allows_script_url(page, b"https://cdn.other.test/a.js"));
        assert!(open.allows_style_url(page, b"https://cdn.other.test/a.css"));
        assert!(open.allows_image_url(page, b"https://cdn.other.test/a.png"));

        let policy = CspPolicy::parse(
            b"default-src 'none'; script-src 'self' https://cdn.example.com; img-src https: *.img.test",
        );
        assert!(!policy.allows_inline_script());
        assert!(policy.allows_script_url(page, b"/app.js"));
        assert!(policy.allows_script_url(page, b"https://cdn.example.com/lib.js"));
        assert!(!policy.allows_script_url(page, b"http://cdn.example.com/lib.js"));
        assert!(!policy.allows_script_url(page, b"https://evil.test/x.js"));
        assert!(!policy.allows_script_url(page, b"javascript:alert(1)"));

        // style-src falls back to default-src ('none')
        assert!(!policy.allows_style_url(page, b"https://app.example.com/site.css"));

        // img-src allows https: and subdomains of img.test
        assert!(policy.allows_image_url(page, b"https://anywhere.test/pic.png"));
        assert!(policy.allows_image_url(page, b"https://a.img.test/pic.png"));
        assert!(!policy.allows_image_url(page, b"http://anywhere.test/pic.png"));
        assert!(!policy.allows_image_url(page, b"data:image/png;base64,AAAA"));
    }

    #[test]
    fn csp_policy_unsafe_inline_and_merge_tightening() {
        let page = b"https://app.example.com/";
        let mut header_policy =
            CspPolicy::parse(b"default-src 'self' 'unsafe-inline' https://a.test https://b.test");
        assert!(header_policy.allows_inline_script());

        let meta_policy = CspPolicy::parse(b"script-src 'self' https://b.test");
        header_policy.merge(&meta_policy);

        // Merged script-src drops 'unsafe-inline' and https://a.test, keeping 'self' and https://b.test.
        assert!(!header_policy.allows_inline_script());
        assert!(header_policy.allows_script_url(page, b"https://app.example.com/x.js"));
        assert!(header_policy.allows_script_url(page, b"https://b.test/x.js"));
        assert!(!header_policy.allows_script_url(page, b"https://a.test/x.js"));

        // Image and style still keep header_policy's default-src restrictions.
        assert!(header_policy.allows_image_url(page, b"https://a.test/i.png"));
        assert!(!header_policy.allows_image_url(page, b"https://evil.test/i.png"));

        // Merging with 'none' locks down even if the other policy had hosts.
        let none_policy = CspPolicy::parse(b"default-src 'none'");
        header_policy.merge(&none_policy);
        assert!(!header_policy.allows_script_url(page, b"https://b.test/x.js"));
        assert!(!header_policy.allows_image_url(page, b"https://a.test/i.png"));
    }

    #[test]
    fn format_http_request_supports_cookies_validators_and_post_bodies() {
        let mut out = [0u8; 1024];
        let req = HttpRequest {
            method: HttpMethod::Post,
            host: b"api.example.com",
            path: b"/submit?step=2",
            body: b"name=ada&ok=1",
            content_type: b"application/x-www-form-urlencoded",
            cookie: b"sid=xyz; theme=dark\r\nEvil: injected",
            if_none_match: b"\"etag-1\"",
            if_modified_since: b"Wed, 21 Oct 2015 07:28:00 GMT",
            accept_gzip: true,
        };
        let n = format_http_request(&req, &mut out);
        let text = core::str::from_utf8(&out[..n]).unwrap();
        assert!(text.starts_with("POST /submit?step=2 HTTP/1.1\r\nHost: api.example.com\r\n"));
        assert!(text.contains("Accept-Encoding: gzip, deflate\r\n"));
        assert!(text.contains("Cookie: sid=xyz; theme=darkEvil: injected\r\n"));
        assert!(!text.contains("\r\nEvil:"));
        assert!(text.contains("If-None-Match: \"etag-1\"\r\n"));
        assert!(text.contains("If-Modified-Since: Wed, 21 Oct 2015 07:28:00 GMT\r\n"));
        assert!(text.contains("Content-Type: application/x-www-form-urlencoded\r\n"));
        assert!(text.contains("Content-Length: 13\r\n"));
        assert!(text.ends_with("\r\n\r\nname=ada&ok=1"));

        let get_req = HttpRequest::get(b"example.com", b"");
        let n2 = format_http_request(&get_req, &mut out);
        let text2 = core::str::from_utf8(&out[..n2]).unwrap();
        assert!(text2.starts_with("GET / HTTP/1.1\r\nHost: example.com\r\n"));
        assert!(!text2.contains("Content-Length:"));
        assert!(text2.ends_with("\r\n\r\n"));
    }

    #[test]
    fn prepare_redirect_hop_enforces_same_origin_downgrade_and_scheme_safety() {
        let mut tracker = RedirectTracker::new();
        let mut next = [0u8; MAX_URL_BYTES];

        // Same-origin 307 keeps POST body and does not strip credentials.
        let same = prepare_redirect_hop(
            b"https://app.example.com/start",
            b"/next",
            307,
            HttpMethod::Post,
            &mut tracker,
            &mut next,
        )
        .expect("same-origin redirect allowed");
        assert!(!same.cross_origin);
        assert!(!same.strip_cross_origin_credentials);
        assert!(same.keep_post_body);

        // Cross-origin 307 strips credentials and drops POST body.
        let cross = prepare_redirect_hop(
            b"https://app.example.com/next",
            b"https://other.example.com/collect",
            307,
            HttpMethod::Post,
            &mut tracker,
            &mut next,
        )
        .expect("cross-origin https redirect allowed");
        assert!(cross.cross_origin);
        assert!(cross.strip_cross_origin_credentials);
        assert!(!cross.keep_post_body);

        // HTTPS -> HTTP downgrade refused.
        assert_eq!(
            prepare_redirect_hop(
                b"https://app.example.com/start",
                b"http://app.example.com/plain",
                302,
                HttpMethod::Get,
                &mut tracker,
                &mut next,
            ),
            Err(RedirectRejection::InsecureDowngrade)
        );

        // Local/script redirect refused.
        assert_eq!(
            prepare_redirect_hop(
                b"https://app.example.com/start",
                b"file:///etc/passwd",
                302,
                HttpMethod::Get,
                &mut tracker,
                &mut next,
            ),
            Err(RedirectRejection::UnsafeTargetScheme)
        );
    }

    /// Re-seals a persisted jar after a fault was injected into it.
    ///
    /// WHY the checksum is repaired: the fault under test is the one that
    /// was injected, not the checksum, and a file that fails only on its
    /// checksum would prove nothing about the check that was meant to fire.
    fn reseal(blob: &mut [u8], bytes: usize) {
        let payload_end = bytes - COOKIE_JAR_CHECKSUM_BYTES;
        let checksum = cookie_jar_fnv1a32(&blob[..payload_end]);
        blob[payload_end..bytes].copy_from_slice(&checksum.to_le_bytes());
    }

    /// A jar with one persistent cookie in it, and the bytes it writes.
    fn one_cookie_jar() -> (CookieJar, [u8; MAX_COOKIE_JAR_BYTES], usize) {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(
                b"https://example.com/a/b",
                b"sid=abc123; Path=/a; Max-Age=3600; HttpOnly; Secure",
                1_700_000_000
            ),
            CookieOutcome::Stored
        );
        let mut blob = [0u8; MAX_COOKIE_JAR_BYTES];
        let bytes = match jar.serialize(&mut blob) {
            CookieSerializeOutcome::Complete { bytes } => bytes,
            other => panic!("the jar did not fit its own bound: {:?}", other),
        };
        (jar, blob, bytes)
    }

    #[test]
    fn a_persisted_cookie_jar_round_trips_to_an_equal_jar() {
        let mut jar = CookieJar::new();
        assert_eq!(
            jar.store(
                b"https://example.com/a/b",
                b"sid=abc123; Path=/a; Max-Age=3600; HttpOnly; Secure",
                1_700_000_000
            ),
            CookieOutcome::Stored
        );
        assert_eq!(
            jar.store(
                b"https://other.test/",
                b"plain=value; Path=/; Max-Age=3600",
                1_700_000_000
            ),
            CookieOutcome::Stored
        );
        // A cookie with no expiry is a session cookie: it belongs to the
        // session that received it and must not outlive the process.
        assert_eq!(
            jar.store(b"https://example.com/", b"session=1; Path=/", 1_700_000_000),
            CookieOutcome::Stored
        );
        assert_eq!(jar.persistent_count(), 2);
        assert_eq!(jar.len(), 3);

        let mut blob = [0u8; MAX_COOKIE_JAR_BYTES];
        let bytes = match jar.serialize(&mut blob) {
            CookieSerializeOutcome::Complete { bytes } => bytes,
            other => panic!("the jar did not fit its own bound: {:?}", other),
        };
        assert_eq!(&blob[..4], b"ICKJ");
        assert_eq!(u16::from_le_bytes([blob[4], blob[5]]), COOKIE_JAR_VERSION);
        assert_eq!(blob[12], 2, "a session cookie must not be written");

        let mut restored = CookieJar::new();
        assert!(restored.deserialize_into(&blob[..bytes], 1_700_000_100));
        assert_eq!(restored.len(), 2, "a session cookie must not be restored");
        assert_eq!(restored.cookie(0), jar.cookie(0));
        assert_eq!(restored.cookie(1), jar.cookie(1));
        assert_eq!(
            restored.cookie(0).map(|cookie| cookie.is_host_only()),
            Some(true)
        );
        assert_eq!(
            restored.cookie(0).map(|cookie| cookie.is_secure()),
            Some(true)
        );
        assert_eq!(
            restored.cookie(0).map(|cookie| cookie.is_http_only()),
            Some(true)
        );
        assert_eq!(
            restored.cookie(0).map(|cookie| cookie.same_site()),
            Some(SameSitePolicy::Lax)
        );
        assert_eq!(
            restored.cookie(0).map(|cookie| cookie.expires_at()),
            Some(1_700_003_600)
        );
    }

    #[test]
    fn a_jar_that_does_not_fit_is_refused_at_a_record_boundary() {
        let mut jar = CookieJar::new();
        jar.store(
            b"https://example.com/",
            b"a=1; Path=/; Max-Age=3600",
            1_700_000_000,
        );
        jar.store(
            b"https://other.test/",
            b"b=2; Path=/; Max-Age=3600",
            1_700_000_000,
        );

        // A buffer too small for the header refuses the file outright.
        let mut tiny = [0u8; 8];
        assert_eq!(jar.serialize(&mut tiny), CookieSerializeOutcome::Refused);

        // A buffer that holds the first record but not the second keeps the
        // first one whole and says how many were left out.
        let mut small = [0u8; 64];
        match jar.serialize(&mut small) {
            CookieSerializeOutcome::Truncated {
                bytes,
                written,
                dropped,
            } => {
                assert_eq!(written, 1);
                assert_eq!(dropped, 1);
                assert!(bytes <= small.len());
                // The file that was written still describes itself.
                let mut restored = CookieJar::new();
                assert!(restored.deserialize_into(&small[..bytes], 1_700_000_100));
                assert_eq!(restored.len(), 1);
                assert_eq!(
                    restored.cookie(0).map(|cookie| cookie.name()),
                    Some(&b"a"[..])
                );
            }
            other => panic!("the jar was not refused at a record boundary: {:?}", other),
        }
    }

    #[test]
    fn a_refused_cookie_file_leaves_the_jar_empty() {
        let (_jar, blob, bytes) = one_cookie_jar();
        let mut target = CookieJar::new();

        // 1. The wrong magic.
        let mut bad_magic = blob;
        bad_magic[0] = b'X';
        reseal(&mut bad_magic, bytes);
        assert!(!target.deserialize_into(&bad_magic[..bytes], 1_700_000_100));
        assert_eq!(target.len(), 0, "a refused file must leave an empty jar");

        // 2. The wrong version.
        let mut bad_version = blob;
        bad_version[4] = 9;
        reseal(&mut bad_version, bytes);
        assert!(!target.deserialize_into(&bad_version[..bytes], 1_700_000_100));
        assert_eq!(target.len(), 0, "a refused file must leave an empty jar");

        // 3. A truncated file.
        assert!(!target.deserialize_into(&blob[..bytes - 1], 1_700_000_100));
        assert_eq!(target.len(), 0, "a refused file must leave an empty jar");

        // 4. A record count that does not match the bytes.
        let mut bad_count = blob;
        bad_count[12] = 5;
        reseal(&mut bad_count, bytes);
        assert!(!target.deserialize_into(&bad_count[..bytes], 1_700_000_100));
        assert_eq!(target.len(), 0, "a refused file must leave an empty jar");

        // 5. A record whose field is out of range.
        let mut bad_field = blob;
        bad_field[COOKIE_JAR_HEADER_BYTES] = 200;
        reseal(&mut bad_field, bytes);
        assert!(!target.deserialize_into(&bad_field[..bytes], 1_700_000_100));
        assert_eq!(target.len(), 0, "a refused file must leave an empty jar");

        // 6. A record that carries a session cookie's expiry.
        let mut session = blob;
        session[COOKIE_JAR_HEADER_BYTES + 8..COOKIE_JAR_HEADER_BYTES + 16]
            .copy_from_slice(&u64::MAX.to_le_bytes());
        reseal(&mut session, bytes);
        assert!(!target.deserialize_into(&session[..bytes], 1_700_000_100));
        assert_eq!(target.len(), 0, "a refused file must leave an empty jar");

        // 7. A file whose checksum does not match its bytes.
        let mut bad_checksum = blob;
        bad_checksum[bytes - 1] ^= 0xFF;
        assert!(!target.deserialize_into(&bad_checksum[..bytes], 1_700_000_100));
        assert_eq!(target.len(), 0, "a refused file must leave an empty jar");

        // 8. A file that is not a cookie jar at all.
        assert!(!target.deserialize_into(b"not a cookie jar", 1_700_000_100));
        assert_eq!(target.len(), 0, "a refused file must leave an empty jar");
    }

    #[test]
    fn a_restored_cookie_travels_only_with_the_domain_it_was_stored_for() {
        let mut jar = CookieJar::new();
        jar.store(
            b"https://example.com/",
            b"host=1; Path=/; Max-Age=3600",
            1_700_000_000,
        );
        jar.store(
            b"https://api.example.com/",
            b"shared=1; Domain=example.com; Path=/; Max-Age=3600",
            1_700_000_000,
        );
        let mut blob = [0u8; MAX_COOKIE_JAR_BYTES];
        let bytes = match jar.serialize(&mut blob) {
            CookieSerializeOutcome::Complete { bytes } => bytes,
            other => panic!("the jar did not fit its own bound: {:?}", other),
        };

        let mut restored = CookieJar::new();
        assert!(restored.deserialize_into(&blob[..bytes], 1_700_000_100));
        assert_eq!(restored.len(), 2);

        let mut out = [0u8; 128];
        // A host-only cookie does not travel to another host.
        assert_eq!(
            restored.header_for(b"https://other.test/", 1_700_000_100, &mut out),
            0,
            "a restored cookie must not travel to another domain"
        );
        // It does not travel to a subdomain either: only the domain cookie
        // reaches there, and only because it named the domain itself.
        let n = restored.header_for(b"https://sub.example.com/", 1_700_000_100, &mut out);
        let text = core::str::from_utf8(&out[..n]).unwrap();
        assert_eq!(
            text, "shared=1",
            "a restored host-only cookie reached a subdomain"
        );
        // The host it was stored for still gets it.
        let n = restored.header_for(b"https://example.com/x", 1_700_000_100, &mut out);
        let text = core::str::from_utf8(&out[..n]).unwrap();
        assert!(text.contains("host=1"), "the stored host lost its cookie");
    }

    #[test]
    fn an_expired_cookie_is_not_restored_and_a_live_one_is() {
        let (_jar, blob, bytes) = one_cookie_jar();
        let mut restored = CookieJar::new();
        assert!(
            restored.deserialize_into(&blob[..bytes], 1_700_003_600),
            "the file itself is sound; the cookie in it has simply run out"
        );
        assert_eq!(
            restored.len(),
            0,
            "a cookie that has run out is not restored"
        );

        let mut restored = CookieJar::new();
        assert!(restored.deserialize_into(&blob[..bytes], 1_700_003_599));
        assert_eq!(restored.len(), 1);
    }

    #[test]
    fn the_jar_keeps_its_order_across_a_restart() {
        let mut jar = CookieJar::new();
        jar.store(
            b"https://example.com/",
            b"old=1; Path=/; Max-Age=3600",
            1_700_000_000,
        );
        jar.store(
            b"https://example.com/",
            b"new=1; Path=/; Max-Age=3600",
            1_700_000_000,
        );
        let mut blob = [0u8; MAX_COOKIE_JAR_BYTES];
        let bytes = match jar.serialize(&mut blob) {
            CookieSerializeOutcome::Complete { bytes } => bytes,
            other => panic!("the jar did not fit its own bound: {:?}", other),
        };

        let mut restored = CookieJar::new();
        assert!(restored.deserialize_into(&blob[..bytes], 1_700_000_100));
        assert_eq!(
            restored.cookie(0).map(|cookie| cookie.name()),
            Some(&b"old"[..])
        );
        assert_eq!(
            restored.cookie(1).map(|cookie| cookie.name()),
            Some(&b"new"[..])
        );
        assert!(
            restored.cookie(0).map(|cookie| cookie.created_at())
                < restored.cookie(1).map(|cookie| cookie.created_at()),
            "a restored jar keeps the order the cookies were stored in"
        );
        // A cookie stored after the restore is newer than both of them, so
        // the jar evicts the oldest one when it fills.
        restored.store(
            b"https://example.com/",
            b"newest=1; Path=/; Max-Age=3600",
            1_700_000_200,
        );
        assert!(
            restored.cookie(2).map(|cookie| cookie.created_at())
                > restored.cookie(1).map(|cookie| cookie.created_at())
        );
    }

    #[test]
    fn same_origin_checks_scheme_host_and_default_or_explicit_port() {
        assert!(is_same_origin(
            b"http://Example.COM/a",
            b"HTTP://example.com:80/b?x=1"
        ));
        assert!(is_same_origin(
            b"https://app.test/index.html",
            b"https://APP.TEST:443/api/v1"
        ));
        assert!(is_same_origin(
            b"https://[::1]:8443/a",
            b"https://[::1]:8443/b"
        ));

        // Scheme mismatch
        assert!(!is_same_origin(
            b"http://example.com/a",
            b"https://example.com/a"
        ));
        // Host / subdomain mismatch
        assert!(!is_same_origin(
            b"https://example.com/a",
            b"https://sub.example.com/a"
        ));
        // Port mismatch
        assert!(!is_same_origin(
            b"https://example.com/a",
            b"https://example.com:8443/a"
        ));
        assert!(!is_same_origin(
            b"http://example.com:8080/a",
            b"http://example.com/a"
        ));
        // Opaque / local schemes are never same-origin
        assert!(!is_same_origin(
            b"file:///tmp/a.html",
            b"file:///tmp/a.html"
        ));
        assert!(!is_same_origin(
            b"interos://settings",
            b"interos://settings"
        ));
        assert!(!is_same_origin(b"javascript:alert(1)", b"https://example.com"));

        let mut buf = [0u8; 64];
        let origin = Origin::parse(b"HTTPS://Api.Example.COM:443/v1").unwrap();
        let n = origin.format(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"https://api.example.com");
        assert!(Origin::parse_serialized(b"https://api.example.com/path").is_none());
        assert!(Origin::parse_serialized(b"https://user@api.example.com").is_none());
    }

    #[test]
    fn cors_wildcard_allows_non_credentialed_and_rejects_credentialed() {
        let req = b"https://app.example.com/page";
        let target = b"https://api.other.test/data";

        let ok_resp = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\n\r\n{}";
        let ok = validate_cors_response(req, target, ok_resp, false);
        assert_eq!(ok.outcome, CorsOutcome::Allowed);
        assert!(ok.is_allowed());
        assert!(ok.is_wildcard);
        assert!(ok.is_cacheable_for_origin());

        // Wildcard must be rejected when request includes credentials.
        let cred_req = validate_cors_response(req, target, ok_resp, true);
        assert_eq!(cred_req.outcome, CorsOutcome::WildcardWithCredentials);
        assert!(!cred_req.is_allowed());

        // Wildcard combined with Access-Control-Allow-Credentials: true is always rejected.
        let bad_server = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Credentials: true\r\n\r\n{}";
        assert_eq!(
            validate_cors_response(req, target, bad_server, false).outcome,
            CorsOutcome::WildcardWithCredentials
        );
        assert_eq!(
            validate_cors_response(req, target, bad_server, true).outcome,
            CorsOutcome::WildcardWithCredentials
        );
    }

    #[test]
    fn cors_exact_origin_allow_deny_and_vary_and_methods() {
        let req = b"https://app.example.com:443/home";
        let target = b"https://api.example.com/items";

        let exact_with_vary = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://app.example.com\r\nAccess-Control-Allow-Credentials: true\r\nVary: Accept-Encoding, Origin\r\nAccess-Control-Allow-Methods: GET, POST, DELETE\r\n\r\n[]";
        let report = validate_cors_response(req, target, exact_with_vary, true);
        assert_eq!(report.outcome, CorsOutcome::Allowed);
        assert!(report.is_allowed());
        assert!(report.allow_credentials);
        assert!(report.vary_origin);
        assert!(report.is_cacheable_for_origin());

        // Missing Vary: Origin makes a specific-origin response non-cacheable across origins.
        let no_vary = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://app.example.com\r\n\r\n[]";
        let no_vary_report = validate_cors_response(req, target, no_vary, false);
        assert_eq!(no_vary_report.outcome, CorsOutcome::Allowed);
        assert!(!no_vary_report.vary_origin);
        assert!(!no_vary_report.is_cacheable_for_origin());

        // Credentialed request without ACAC: true (or wrong case) is denied.
        assert_eq!(
            validate_cors_response(req, target, no_vary, true).outcome,
            CorsOutcome::CredentialsNotAllowed
        );
        let wrong_case_acac = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://app.example.com\r\nAccess-Control-Allow-Credentials: True\r\n\r\n";
        assert_eq!(
            validate_cors_response(req, target, wrong_case_acac, true).outcome,
            CorsOutcome::CredentialsNotAllowed
        );

        // Origin mismatch, missing header, and multiple ACAO headers are denied.
        let mismatch = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://other.example.com\r\n\r\n";
        assert_eq!(
            validate_cors_response(req, target, mismatch, false).outcome,
            CorsOutcome::OriginMismatch
        );
        let missing = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
        assert_eq!(
            validate_cors_response(req, target, missing, false).outcome,
            CorsOutcome::MissingAllowOrigin
        );
        let multi = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://app.example.com\r\nAccess-Control-Allow-Origin: https://other.test\r\n\r\n";
        assert_eq!(
            validate_cors_response(req, target, multi, false).outcome,
            CorsOutcome::MultipleAllowOrigin
        );

        // Same-origin bypasses CORS header requirement.
        assert_eq!(
            validate_cors_response(req, b"https://app.example.com/api", missing, true).outcome,
            CorsOutcome::SameOrigin
        );

        // Preflight method checks.
        assert_eq!(
            validate_cors_preflight(req, target, b"DELETE", exact_with_vary, true).outcome,
            CorsOutcome::Allowed
        );
        assert_eq!(
            validate_cors_preflight(req, target, b"PATCH", exact_with_vary, true).outcome,
            CorsOutcome::MethodNotAllowed
        );
        let wildcard_methods = b"HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: https://app.example.com\r\nAccess-Control-Allow-Credentials: true\r\nAccess-Control-Allow-Methods: *\r\n\r\n";
        assert_eq!(
            validate_cors_preflight(req, target, b"PUT", wildcard_methods, true).outcome,
            CorsOutcome::MethodNotAllowed
        );
        assert_eq!(
            validate_cors_preflight(req, target, b"PUT", wildcard_methods, false).outcome,
            CorsOutcome::Allowed
        );
    }

    #[test]
    fn prepare_redirect_hop_blocks_case_insensitive_downgrade_and_unsafe_schemes() {
        let mut tracker = RedirectTracker::new();
        tracker.start(b"https://app.example.com/start");
        let mut next = [0u8; MAX_URL_BYTES];

        assert_eq!(
            prepare_redirect_hop(
                b"https://app.example.com/start",
                b"JAVASCRIPT:alert(1)",
                302,
                HttpMethod::Get,
                &mut tracker,
                &mut next,
            ),
            Err(RedirectRejection::UnsafeTargetScheme)
        );
        assert_eq!(
            prepare_redirect_hop(
                b"https://app.example.com/start",
                b"HTTP://app.example.com/plain",
                302,
                HttpMethod::Get,
                &mut tracker,
                &mut next,
            ),
            Err(RedirectRejection::InsecureDowngrade)
        );
    }

    #[test]
    fn subresource_redirect_hop_enforces_csp_and_mixed_content() {
        let page = b"https://app.example.com/home";
        let csp = CspPolicy::parse(
            b"default-src 'self'; style-src 'self' https://cdn.example.com; img-src https://img.example.com",
        );
        let mut next = [0u8; MAX_URL_BYTES];

        // Allowed style redirect from 'self' to permitted CDN.
        let mut tracker = RedirectTracker::new();
        tracker.start(b"https://app.example.com/site.css");
        let plan = prepare_subresource_redirect_hop(
            page,
            b"https://app.example.com/site.css",
            b"https://cdn.example.com/v2/site.css",
            302,
            SubresourceKind::Style,
            &csp,
            true,
            &mut tracker,
            &mut next,
        )
        .expect("CSP-permitted HTTPS redirect succeeds");
        assert_eq!(
            &next[..plan.next_len],
            b"https://cdn.example.com/v2/site.css"
        );

        // Denied style redirect to host outside style-src.
        assert_eq!(
            prepare_subresource_redirect_hop(
                page,
                b"https://cdn.example.com/v2/site.css",
                b"https://evil.example.com/trap.css",
                302,
                SubresourceKind::Style,
                &csp,
                true,
                &mut tracker,
                &mut next,
            ),
            Err(SubresourceRedirectRejection::CspBlocked)
        );

        // Denied image redirect from HTTP page to HTTP target when TLS-verified flag is set (mixed content).
        let mut img_tracker = RedirectTracker::new();
        img_tracker.start(b"https://img.example.com/pic.png");
        assert_eq!(
            prepare_subresource_redirect_hop(
                page,
                b"http://img.example.com/pic.png",
                b"http://img.example.com/other.png",
                302,
                SubresourceKind::Image,
                &csp,
                true,
                &mut img_tracker,
                &mut next,
            ),
            Err(SubresourceRedirectRejection::MixedContent)
        );
    }

    #[test]
    fn parse_from_http_response_merges_multiple_csp_headers() {
        let raw = b"HTTP/1.1 200 OK\r\n\
Content-Security-Policy: default-src 'self' https://cdn.example.com https://img.example.com; script-src 'self' 'unsafe-inline'\r\n\
Content-Security-Policy: script-src 'self'; img-src https://img.example.com\r\n\
\r\n";
        let policy = CspPolicy::parse_from_http_response(raw);
        let page = b"https://app.example.com/";
        assert!(!policy.allows_inline_script(), "second header must tighten away 'unsafe-inline'");
        assert!(policy.allows_script_url(page, b"https://app.example.com/app.js"));
        assert!(!policy.allows_script_url(page, b"https://cdn.example.com/app.js"));
        assert!(policy.allows_image_url(page, b"https://img.example.com/a.png"));
        assert!(!policy.allows_image_url(page, b"https://app.example.com/a.png"));
        assert!(!policy.allows_image_url(page, b"https://cdn.example.com/a.png"));
    }

    #[test]
    fn quoted_cookie_values_hyphen_expires_max_age_precedence_and_prefixes() {
        let mut jar = CookieJar::new();
        let now = 1_750_000_000u64;

        // Quoted cookie value per RFC 6265 §4.1.1.
        assert_eq!(
            jar.store(b"https://app.example.com/", b"token=\"abc-123\"; Path=/", now),
            CookieOutcome::Stored
        );
        let mut out = [0u8; 256];
        let len = jar.header_for(b"https://app.example.com/", now, &mut out);
        assert_eq!(&out[..len], b"token=\"abc-123\"");

        // Max-Age takes precedence over an already-past Expires, regardless of order.
        assert_eq!(
            jar.store(
                b"https://app.example.com/",
                b"token=\"fresh\"; Max-Age=3600; Expires=Thu, 01-Jan-1970 00:00:00 GMT",
                now
            ),
            CookieOutcome::Stored
        );
        let len = jar.header_for(b"https://app.example.com/", now + 100, &mut out);
        assert_eq!(&out[..len], b"token=\"fresh\"");

        // Hyphenated RFC 850 / Netscape Expires date in the past deletes the cookie.
        assert_eq!(
            jar.store(
                b"https://app.example.com/",
                b"token=; Expires=Thu, 01-Jan-1970 00:00:00 GMT; Path=/",
                now
            ),
            CookieOutcome::Deleted
        );
        assert_eq!(jar.header_for(b"https://app.example.com/", now, &mut out), 0);

        // Case-insensitive host deduplication (no duplicate cookies on Example.COM vs example.com).
        assert_eq!(
            jar.store(b"https://Example.COM/a", b"pref=1; Path=/", now),
            CookieOutcome::Stored
        );
        assert_eq!(
            jar.store(b"https://example.com/b", b"pref=2; Path=/", now),
            CookieOutcome::Stored
        );
        assert_eq!(jar.len(), 1);
        let len = jar.header_for(b"https://example.com/c", now, &mut out);
        assert_eq!(&out[..len], b"pref=2");

        // __Secure- and __Host- prefix enforcement.
        assert_eq!(
            jar.store(b"https://app.example.com/", b"__Secure-id=1; Path=/", now),
            CookieOutcome::Rejected
        );
        assert_eq!(
            jar.store(b"https://app.example.com/", b"__Secure-id=1; Secure; Path=/", now),
            CookieOutcome::Stored
        );
        assert_eq!(
            jar.store(
                b"https://app.example.com/",
                b"__Host-sid=1; Secure; Domain=example.com; Path=/",
                now
            ),
            CookieOutcome::Rejected
        );
        assert_eq!(
            jar.store(
                b"https://app.example.com/sub",
                b"__Host-sid=1; Secure; Path=/sub",
                now
            ),
            CookieOutcome::Rejected
        );
        assert_eq!(
            jar.store(
                b"https://app.example.com/sub",
                b"__Host-sid=1; Secure; Path=/",
                now
            ),
            CookieOutcome::Stored
        );
    }
}
