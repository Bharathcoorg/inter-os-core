// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Dedicated Keystore Architecture & Opaque Key Custody Service
//!
//! Provides hardware-isolated and software-backed development key custody with
//! zero ambient authority:
//! - Raw master key material and derived cryptographic keys never cross into Ring-3 applications.
//! - Applications interact exclusively via opaque `KeyHandle` descriptors.
//! - Domain separation (Companion, Search, History, Storage) is enforced by construction via HKDF.
//! - Per-user UID and task ownership checks prevent cross-application or cross-user key theft.
//! - Full memory zeroization on key revocation and slot destruction.

use crate::crypto::chacha20_poly1305::ChaCha20Poly1305;
use crate::crypto::hkdf::hkdf_expand;
use crate::crypto::hmac::HmacSha256;

/// Keystore service IPC message type identifier: b"KEYS".
pub const SERVICE_KEYSTORE_MSG: u32 = 0x4B45_5953;

/// Framing for cryptographic requests exceeding the scalar mailbox.
pub const SERVICE_KEYSTORE_FRAME_MSG: u32 = 0x4B46_524D;
pub const KEYSTORE_FRAME_LIMIT: usize = 2048;
const FRAME_HEADER: usize = 8;
const FRAME_DATA: usize = crate::IPC_MAX_PAYLOAD - FRAME_HEADER;
const FRAME_RETRIES: usize = 256;
const FRAME_TIMEOUT: u64 = 30_000;
const MAX_AAD_BYTES: usize = 256;

#[derive(Clone, Copy)]
pub struct KeystoreFrame<'a> {
    pub transaction: u32,
    total: usize,
    offset: usize,
    data: &'a [u8],
}

impl<'a> KeystoreFrame<'a> {
    pub fn parse(raw: &'a [u8]) -> Option<Self> {
        if raw.len() <= FRAME_HEADER || raw.len() > crate::IPC_MAX_PAYLOAD {
            return None;
        }
        let transaction = u32::from_le_bytes(raw[..4].try_into().ok()?);
        let total = u16::from_le_bytes(raw[4..6].try_into().ok()?) as usize;
        let offset = u16::from_le_bytes(raw[6..8].try_into().ok()?) as usize;
        let data = &raw[FRAME_HEADER..];
        if transaction == 0 || total == 0 || total > KEYSTORE_FRAME_LIMIT
            || offset >= total || offset % FRAME_DATA != 0
            || data.len() != (total - offset).min(FRAME_DATA)
        {
            return None;
        }
        Some(Self { transaction, total, offset, data })
    }
}

/// Bounded assembly belonging to one kernel-authenticated sender.
pub struct KeystoreAssembly {
    sender: u64,
    transaction: u32,
    total: usize,
    received: usize,
    deadline: u64,
    bytes: [u8; KEYSTORE_FRAME_LIMIT],
}

impl KeystoreAssembly {
    pub const fn new() -> Self {
        Self { sender: 0, transaction: 0, total: 0, received: 0,
            deadline: 0, bytes: [0; KEYSTORE_FRAME_LIMIT] }
    }

    pub fn is_empty(&self) -> bool { self.sender == 0 }

    pub fn owns(&self, sender: u64) -> bool {
        sender != 0 && self.sender == sender
    }

    pub fn clear(&mut self) {
        crate::companion::secure_zero(&mut self.bytes);
        self.sender = 0;
        self.transaction = 0;
        self.total = 0;
        self.received = 0;
        self.deadline = 0;
    }

    pub fn expire(&mut self, now: u64) {
        if !self.is_empty() && now >= self.deadline { self.clear(); }
    }

    pub fn push(&mut self, sender: u64, frame: KeystoreFrame<'_>, now: u64)
        -> Result<bool, KeystoreError>
    {
        self.expire(now);
        if sender == 0 { return Err(KeystoreError::PermissionDenied); }
        if self.is_empty() {
            if frame.offset != 0 { return Err(KeystoreError::InvalidArguments); }
            self.deadline = now.checked_add(FRAME_TIMEOUT)
                .ok_or(KeystoreError::Unavailable)?;
            self.sender = sender;
            self.transaction = frame.transaction;
            self.total = frame.total;
        }
        if !self.owns(sender) || self.transaction != frame.transaction
            || self.total != frame.total || self.received != frame.offset
        {
            return Err(KeystoreError::InvalidArguments);
        }
        let end = self.received.checked_add(frame.data.len())
            .filter(|end| *end <= self.total && *end <= self.bytes.len())
            .ok_or(KeystoreError::InvalidArguments)?;
        self.bytes[self.received..end].copy_from_slice(frame.data);
        self.received = end;
        Ok(self.received == self.total)
    }

    pub fn completed(&self) -> Option<(u32, &[u8])> {
        if self.is_empty() || self.received != self.total { return None; }
        Some((self.transaction, &self.bytes[..self.total]))
    }
}

impl Drop for KeystoreAssembly {
    fn drop(&mut self) { self.clear(); }
}

pub fn send_keystore_frames(target: u64, transaction: u32, bytes: &[u8])
    -> Result<(), KeystoreError>
{
    if target == 0 || transaction == 0 || bytes.is_empty() || bytes.len() > KEYSTORE_FRAME_LIMIT {
        return Err(KeystoreError::InvalidArguments);
    }
    for (index, data) in bytes.chunks(FRAME_DATA).enumerate() {
        let mut raw = [0u8; crate::IPC_MAX_PAYLOAD];
        raw[..4].copy_from_slice(&transaction.to_le_bytes());
        raw[4..6].copy_from_slice(&(bytes.len() as u16).to_le_bytes());
        raw[6..8].copy_from_slice(&((index * FRAME_DATA) as u16).to_le_bytes());
        raw[8..8 + data.len()].copy_from_slice(data);
        let mut sent = false;
        for _ in 0..FRAME_RETRIES {
            match crate::ipc_send(target, SERVICE_KEYSTORE_FRAME_MSG, &raw[..8 + data.len()]) {
                Ok(()) => { sent = true; break; }
                Err(-5) => crate::yield_now(),
                Err(_) => break,
            }
        }
        crate::companion::secure_zero(&mut raw);
        if !sent { return Err(KeystoreError::CryptoFailure); }
    }
    Ok(())
}


/// Keystore service IPC command opcodes.
pub const KEYSTORE_OP_DERIVE: u8 = 1;
pub const KEYSTORE_OP_ENCRYPT: u8 = 2;
pub const KEYSTORE_OP_DECRYPT: u8 = 3;
pub const KEYSTORE_OP_SIGN: u8 = 4;
pub const KEYSTORE_OP_VERIFY: u8 = 5;
pub const KEYSTORE_OP_DESTROY: u8 = 6;
pub const KEYSTORE_OP_DERIVE_SERVICE_KEY: u8 = 7;

/// Keystore permission rights bitmask.
pub const RIGHT_ENCRYPT: u32 = 1 << 0;
pub const RIGHT_DECRYPT: u32 = 1 << 1;
pub const RIGHT_SIGN: u32 = 1 << 2;
pub const RIGHT_VERIFY: u32 = 1 << 3;
pub const RIGHT_WRAP: u32 = 1 << 4;
pub const RIGHT_UNWRAP: u32 = 1 << 5;
pub const RIGHT_DERIVE: u32 = 1 << 6;
pub const RIGHT_ALL: u32 = RIGHT_ENCRYPT | RIGHT_DECRYPT | RIGHT_SIGN | RIGHT_VERIFY | RIGHT_WRAP | RIGHT_UNWRAP | RIGHT_DERIVE;

/// Cryptographic domain separation labels.
pub const DOMAIN_COMPANION: u32 = 1;
pub const DOMAIN_SEMANTIC_SEARCH: u32 = 2;
pub const DOMAIN_CONVERSATION_HISTORY: u32 = 3;
pub const DOMAIN_APP_STORAGE: u32 = 4;
pub const DOMAIN_DEVICE_ROOT: u32 = 5;

/// Errors returned by the Keystore service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeystoreError {
    SlotNotFound,
    GenerationMismatch,
    PermissionDenied,
    UnauthorizedDomain,
    InvalidRights,
    AuthenticationFailed,
    CryptoFailure,
    TableFull,
    InvalidArguments,
    /// The service is running but cannot serve the request yet: the device
    /// secret root it derives from is not available.
    ///
    /// WHY this is its own state: a caller that cannot tell "the keystore
    /// refused me" from "the keystore has no device secret yet" reports the
    /// first as a permission problem and the second as a broken platform, and
    /// both are wrong.
    Unavailable,
}

/// Opaque Key Handle held by user applications.
///
/// Contains no raw secret bytes. The key material remains securely inside `keystored`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyHandle {
    pub slot: u16,
    pub generation: u16,
    pub domain: u32,
    pub rights: u32,
}

impl KeyHandle {
    pub const SIZE: usize = 12;

    pub const fn new(slot: u16, generation: u16, domain: u32, rights: u32) -> Self {
        Self {
            slot,
            generation,
            domain,
            rights,
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut buf = [0u8; Self::SIZE];
        buf[0..2].copy_from_slice(&self.slot.to_le_bytes());
        buf[2..4].copy_from_slice(&self.generation.to_le_bytes());
        buf[4..8].copy_from_slice(&self.domain.to_le_bytes());
        buf[8..12].copy_from_slice(&self.rights.to_le_bytes());
        buf
    }

    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let slot = u16::from_le_bytes([raw[0], raw[1]]);
        let generation = u16::from_le_bytes([raw[2], raw[3]]);
        let domain = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let rights = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        Some(Self {
            slot,
            generation,
            domain,
            rights,
        })
    }
}

/// In-memory internal key slot.
///
/// This type is deliberately neither `Copy` nor `Clone`: a copied slot would
/// leave a second copy of the key outside the table's destruction path.
pub struct KeySlot {
    pub active: bool,
    pub generation: u16,
    pub owner_uid: u32,
    pub owner_task: u64,
    pub domain: u32,
    pub rights: u32,
    pub key: [u8; 32],
}

impl KeySlot {
    pub const fn empty() -> Self {
        Self {
            active: false,
            generation: 1,
            owner_uid: 0,
            owner_task: 0,
            domain: 0,
            rights: 0,
            key: [0u8; 32],
        }
    }

    pub fn zeroize(&mut self) {
        crate::crypto::zeroize_slice(&mut self.key);
        self.active = false;
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.generation = 1;
        }
    }
}

impl Drop for KeySlot {
    fn drop(&mut self) {
        crate::crypto::zeroize_slice(&mut self.key);
    }
}

/// Keystore state table managing opaque keys for up to `SLOTS` entries.
pub struct KeystoreTable<const SLOTS: usize> {
    slots: [KeySlot; SLOTS],
}

impl<const SLOTS: usize> KeystoreTable<SLOTS> {
    /// Creates an empty key table.
    ///
    /// WHY this is not a `const fn`: a slot owns secret bytes and cannot be
    /// copied to fill an array, so every slot must be constructed separately.
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| KeySlot::empty()),
        }
    }

    /// Derives a new cryptographic key for the specified caller UID, task, and domain.
    pub fn derive_key(
        &mut self,
        caller_uid: u32,
        caller_task: u64,
        domain: u32,
        label: &[u8],
        rights: u32,
        secret_root: &[u8; 32],
    ) -> Result<KeyHandle, KeystoreError> {
        self.derive_key_with_package(caller_uid, caller_task, domain, b"", label, rights, secret_root)
    }

    /// Derives a new cryptographic key bound to the authenticated package identity.
    ///
    /// For DOMAIN_APP_STORAGE, binding `package_id` guarantees that App A and App B
    /// under the same user UID (e.g. 100) requesting the identical label produce
    /// cryptographically independent keys. Relaunching or updating App A recovers its key
    /// because the kernel authenticates its immutable `package_id`.
    pub fn derive_key_with_package(
        &mut self,
        caller_uid: u32,
        caller_task: u64,
        domain: u32,
        package_id: &[u8],
        label: &[u8],
        rights: u32,
        secret_root: &[u8; 32],
    ) -> Result<KeyHandle, KeystoreError> {
        self.derive_key_with_principal(caller_uid, caller_task, domain, 0, package_id, label, rights, secret_root)
    }

    /// Derives a new cryptographic key bound to the authenticated package identity and stable principal.
    ///
    /// For DOMAIN_APP_STORAGE, binding `principal_id` and `package_id` guarantees that App A and App B
    /// under the same user UID requesting the identical label produce cryptographically independent keys.
    /// Monotonically updated versions of App A retain their durable `principal_id`, preserving access
    /// to persistent app storage.
    pub fn derive_key_with_principal(
        &mut self,
        caller_uid: u32,
        caller_task: u64,
        domain: u32,
        principal_id: u64,
        package_id: &[u8],
        label: &[u8],
        rights: u32,
        secret_root: &[u8; 32],
    ) -> Result<KeyHandle, KeystoreError> {
        // Find an inactive slot
        let mut target_idx = None;
        for i in 0..SLOTS {
            if !self.slots[i].active {
                target_idx = Some(i);
                break;
            }
        }
        let idx = target_idx.ok_or(KeystoreError::TableFull)?;

        // Build HKDF info prefix binding domain, human UID, principal_id, package_id, and label
        let mut info = [0u8; 128];
        info[0..4].copy_from_slice(&domain.to_le_bytes());
        info[4..8].copy_from_slice(&caller_uid.to_le_bytes());
        info[8..16].copy_from_slice(&principal_id.to_le_bytes());
        let pkg_len = package_id.len().min(32);
        info[16..18].copy_from_slice(&(pkg_len as u16).to_le_bytes());
        info[18..18 + pkg_len].copy_from_slice(&package_id[..pkg_len]);
        let offset = 18 + pkg_len;
        let label_len = label.len().min(128 - offset);
        info[offset..offset + label_len].copy_from_slice(&label[..label_len]);

        let mut derived = [0u8; 32];
        if hkdf_expand(secret_root, &info[..offset + label_len], &mut derived).is_err() {
            return Err(KeystoreError::CryptoFailure);
        }

        let slot = &mut self.slots[idx];
        slot.active = true;
        slot.generation = slot.generation.wrapping_add(1);
        if slot.generation == 0 {
            slot.generation = 1;
        }
        slot.owner_uid = caller_uid;
        slot.owner_task = caller_task;
        slot.domain = domain;
        slot.rights = rights;
        slot.key.copy_from_slice(&derived);

        crate::crypto::zeroize_slice(&mut derived);

        Ok(KeyHandle::new(idx as u16, slot.generation, domain, rights))
    }

    /// Validates handle validity and caller authority before granting access to slot.
    fn get_authorized_slot(
        &self,
        handle: KeyHandle,
        caller_uid: u32,
        caller_task: u64,
        required_right: u32,
    ) -> Result<&KeySlot, KeystoreError> {
        let idx = handle.slot as usize;
        if idx >= SLOTS {
            return Err(KeystoreError::SlotNotFound);
        }
        let slot = &self.slots[idx];
        if !slot.active {
            return Err(KeystoreError::SlotNotFound);
        }
        if slot.generation != handle.generation {
            return Err(KeystoreError::GenerationMismatch);
        }
        if slot.domain != handle.domain {
            return Err(KeystoreError::UnauthorizedDomain);
        }
        if slot.owner_uid != caller_uid || slot.owner_task != caller_task {
            return Err(KeystoreError::PermissionDenied);
        }
        if (slot.rights & required_right) == 0 {
            return Err(KeystoreError::InvalidRights);
        }
        Ok(slot)
    }

    /// Encrypts plaintext using ChaCha20-Poly1305 with the key corresponding to `handle`.
    pub fn encrypt(
        &self,
        handle: KeyHandle,
        caller_uid: u32,
        caller_task: u64,
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
        out_ciphertext: &mut [u8],
    ) -> Result<[u8; 16], KeystoreError> {
        let slot = self.get_authorized_slot(handle, caller_uid, caller_task, RIGHT_ENCRYPT)?;
        if out_ciphertext.len() < plaintext.len() {
            return Err(KeystoreError::InvalidArguments);
        }
        let mut tag = [0u8; 16];
        ChaCha20Poly1305::encrypt(
            &slot.key,
            nonce,
            aad,
            plaintext,
            &mut out_ciphertext[..plaintext.len()],
            &mut tag,
        );
        Ok(tag)
    }

    /// Decrypts ciphertext using ChaCha20-Poly1305 with the key corresponding to `handle`.
    pub fn decrypt(
        &self,
        handle: KeyHandle,
        caller_uid: u32,
        caller_task: u64,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; 16],
        out_plaintext: &mut [u8],
    ) -> Result<(), KeystoreError> {
        let slot = self.get_authorized_slot(handle, caller_uid, caller_task, RIGHT_DECRYPT)?;
        if out_plaintext.len() < ciphertext.len() {
            return Err(KeystoreError::InvalidArguments);
        }
        ChaCha20Poly1305::decrypt(
            &slot.key,
            nonce,
            aad,
            ciphertext,
            tag,
            &mut out_plaintext[..ciphertext.len()],
        )
        .map_err(|_| KeystoreError::AuthenticationFailed)
    }

    /// Signs message using HMAC-SHA256 with the key corresponding to `handle`.
    pub fn sign(
        &self,
        handle: KeyHandle,
        caller_uid: u32,
        caller_task: u64,
        message: &[u8],
    ) -> Result<[u8; 32], KeystoreError> {
        let slot = self.get_authorized_slot(handle, caller_uid, caller_task, RIGHT_SIGN)?;
        Ok(HmacSha256::compute(&slot.key, message))
    }

    /// Verifies message HMAC-SHA256 signature using constant-time comparison.
    pub fn verify(
        &self,
        handle: KeyHandle,
        caller_uid: u32,
        caller_task: u64,
        message: &[u8],
        tag: &[u8; 32],
    ) -> Result<bool, KeystoreError> {
        let slot = self.get_authorized_slot(handle, caller_uid, caller_task, RIGHT_VERIFY)?;
        let expected = HmacSha256::compute(&slot.key, message);
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= expected[i] ^ tag[i];
        }
        Ok(diff == 0)
    }

    /// Destroys a key, zeroizing its slot and incrementing the generation counter.
    pub fn destroy_key(
        &mut self,
        handle: KeyHandle,
        caller_uid: u32,
        caller_task: u64,
    ) -> Result<(), KeystoreError> {
        let idx = handle.slot as usize;
        if idx >= SLOTS {
            return Err(KeystoreError::SlotNotFound);
        }
        let slot = &mut self.slots[idx];
        if !slot.active {
            return Err(KeystoreError::SlotNotFound);
        }
        if slot.generation != handle.generation {
            return Err(KeystoreError::GenerationMismatch);
        }
        if slot.owner_uid != caller_uid || slot.owner_task != caller_task {
            return Err(KeystoreError::PermissionDenied);
        }

        slot.zeroize();
        Ok(())
    }
}

impl<const SLOTS: usize> Drop for KeystoreTable<SLOTS> {
    fn drop(&mut self) {
        for slot in &mut self.slots {
            slot.zeroize();
        }
    }
}

/// Whether an IPC reply came from the keystore service.
///
/// WHY the alias alone is not enough: the platform resolves a service alias
/// to the task the supervisor registered for that service before the message
/// is delivered, so an honest answer carries the keystore's real task id and
/// not the alias the caller wrote. A check that demanded the alias refused
/// every real answer from a keystore that was actually running, and the
/// caller could not tell that refusal apart from a keystore that was not.
///
/// WHY the peer check is not enough alone: it asks the kernel about the
/// sender's service identity, which is the authority that matters, but it
/// answers only for a task the kernel currently has registered -- so the
/// alias comparison stays as the path that works before any registration
/// has happened.
fn reply_is_from_keystore(sender: u64, keystored_task: u64) -> bool {
    sender == keystored_task || crate::service_peer_matches(crate::ai::SERVICE_KEYSTORE, sender)
}

// IDs are never reused within a client process.
static NEXT_KEYSTORE_TRANSACTION: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(1);

fn exchange_keystore(target: u64, request: &[u8], output: &mut [u8])
    -> Result<usize, KeystoreError>
{
    use core::sync::atomic::Ordering;
    let transaction = NEXT_KEYSTORE_TRANSACTION.fetch_update(
        Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1),
    ).map_err(|_| KeystoreError::Unavailable)?;
    send_keystore_frames(target, transaction, request)?;
    let mut assembly = KeystoreAssembly::new();
    let mut raw = [0u8; crate::IPC_MAX_PAYLOAD];
    for _ in 0..(FRAME_RETRIES + KEYSTORE_FRAME_LIMIT / FRAME_DATA + 1) {
        let result = match crate::ipc::receive_any(&mut raw) {
            Ok((sender, kind, len)) if kind == SERVICE_KEYSTORE_FRAME_MSG
                && reply_is_from_keystore(sender, target) => {
                match KeystoreFrame::parse(&raw[..len]) {
                    Some(part) if part.transaction == transaction => assembly.push(sender, part, 0),
                    _ => Ok(false),
                }
            }
            Ok(_) | Err(-4) => Ok(false),
            Err(_) => Err(KeystoreError::CryptoFailure),
        };
        crate::companion::secure_zero(&mut raw);
        if result? {
            let (_, bytes) = assembly.completed().ok_or(KeystoreError::CryptoFailure)?;
            if bytes.len() > output.len() { return Err(KeystoreError::CryptoFailure); }
            output[..bytes.len()].copy_from_slice(bytes);
            return Ok(bytes.len());
        }
        crate::yield_now();
    }
    Err(KeystoreError::CryptoFailure)
}

/// Derives an opaque key handle from `keystored` via IPC.
pub fn keystore_derive_key(
    keystored_task: u64,
    domain: u32,
    rights: u32,
    label: &[u8],
) -> Result<KeyHandle, KeystoreError> {
    let mut req = [0u8; 64];
    req[0] = KEYSTORE_OP_DERIVE;
    req[1..5].copy_from_slice(&domain.to_le_bytes());
    req[5..9].copy_from_slice(&rights.to_le_bytes());
    if label.len() > 54 { return Err(KeystoreError::InvalidArguments); }
    let label_len = label.len();
    req[9] = label_len as u8;
    req[10..10 + label_len].copy_from_slice(&label[..label_len]);

    let mut resp = [0u8; 32];
    let len = exchange_keystore(keystored_task, &req[..10 + label_len], &mut resp)?;
    if len == 0 { return Err(KeystoreError::CryptoFailure); }
    if resp[0] != 0 {
        return Err(derive_error_from_code(if len >= 2 { resp[1] } else { 0x22 }));
    }
    if len != 13 {
        return Err(KeystoreError::CryptoFailure);
    }
    KeyHandle::from_bytes(&resp[1..13]).ok_or(KeystoreError::CryptoFailure)
}

/// The failure a derive refusal names.
///
/// WHY the code is read instead of collapsed into "denied": a caller that
/// cannot tell an unauthorized domain from an unavailable device secret
/// root cannot report what is actually wrong, and the two need different
/// fixes from the person who owns the device.
fn derive_error_from_code(code: u8) -> KeystoreError {
    match code {
        0x10 => KeystoreError::CryptoFailure,
        0x20 => KeystoreError::UnauthorizedDomain,
        0x21 => KeystoreError::InvalidRights,
        0x03 => KeystoreError::Unavailable,
        _ => KeystoreError::PermissionDenied,
    }
}

/// Encrypts plaintext in-place using `keystored` via IPC.
pub fn keystore_encrypt(
    keystored_task: u64,
    handle: KeyHandle,
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
    out_ciphertext: &mut [u8],
) -> Result<[u8; 16], KeystoreError> {
    if plaintext.len() > 1024 || aad.len() > MAX_AAD_BYTES || out_ciphertext.len() < plaintext.len() {
        return Err(KeystoreError::InvalidArguments);
    }
    let mut req = [0u8; 2048];
    req[0] = KEYSTORE_OP_ENCRYPT;
    req[1..13].copy_from_slice(&handle.to_bytes());
    req[13..25].copy_from_slice(nonce);
    let aad_len = aad.len();
    req[25..27].copy_from_slice(&(aad_len as u16).to_le_bytes());
    req[27..29].copy_from_slice(&(plaintext.len() as u16).to_le_bytes());
    req[29..29 + aad_len].copy_from_slice(&aad[..aad_len]);
    let pt_offset = 29 + aad_len;
    req[pt_offset..pt_offset + plaintext.len()].copy_from_slice(plaintext);

    let mut resp = [0u8; KEYSTORE_FRAME_LIMIT];
    let exchange = exchange_keystore(keystored_task, &req[..pt_offset + plaintext.len()], &mut resp);
    crate::companion::secure_zero(&mut req);
    let len = exchange?;
    if len != 17 + plaintext.len() || resp[0] != 0 {
        crate::companion::secure_zero(&mut resp);
        return Err(KeystoreError::CryptoFailure);
    }
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&resp[1..17]);
    out_ciphertext[..plaintext.len()].copy_from_slice(&resp[17..len]);
    crate::companion::secure_zero(&mut resp);
    Ok(tag)
}

/// Decrypts ciphertext in-place using `keystored` via IPC.
pub fn keystore_decrypt(
    keystored_task: u64,
    handle: KeyHandle,
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
    out_plaintext: &mut [u8],
) -> Result<usize, KeystoreError> {
    if ciphertext.len() > 1024 || aad.len() > MAX_AAD_BYTES || out_plaintext.len() < ciphertext.len() {
        return Err(KeystoreError::InvalidArguments);
    }
    let mut req = [0u8; 2048];
    req[0] = KEYSTORE_OP_DECRYPT;
    req[1..13].copy_from_slice(&handle.to_bytes());
    req[13..25].copy_from_slice(nonce);
    req[25..41].copy_from_slice(tag);
    let aad_len = aad.len();
    req[41..43].copy_from_slice(&(aad_len as u16).to_le_bytes());
    req[43..45].copy_from_slice(&(ciphertext.len() as u16).to_le_bytes());
    req[45..45 + aad_len].copy_from_slice(&aad[..aad_len]);
    let ct_offset = 45 + aad_len;
    req[ct_offset..ct_offset + ciphertext.len()].copy_from_slice(ciphertext);

    let mut resp = [0u8; KEYSTORE_FRAME_LIMIT];
    let exchange = exchange_keystore(keystored_task, &req[..ct_offset + ciphertext.len()], &mut resp);
    crate::companion::secure_zero(&mut req);
    let len = exchange?;
    if len != 1 + ciphertext.len() || resp[0] != 0 {
        crate::companion::secure_zero(&mut resp);
        return Err(KeystoreError::CryptoFailure);
    }
    out_plaintext[..ciphertext.len()].copy_from_slice(&resp[1..len]);
    crate::companion::secure_zero(&mut resp);
    Ok(ciphertext.len())
}

/// Derives a raw 32-byte domain service key from `keystored` via IPC.
///
/// STRICT ACCESS CONTROL: `keystored` refuses this request with `PermissionDenied`
/// unless the caller is authenticated by the kernel as an authorized system service (`is_system != 0`).
/// Ordinary Ring-3 applications receive `PermissionDenied` and must interact exclusively
/// via opaque `KeyHandle`s.
pub fn keystore_derive_service_key(
    keystored_task: u64,
    domain: u32,
    uid: u32,
) -> Result<[u8; 32], KeystoreError> {
    let mut req = [0u8; 9];
    req[0] = KEYSTORE_OP_DERIVE_SERVICE_KEY;
    req[1..5].copy_from_slice(&domain.to_le_bytes());
    req[5..9].copy_from_slice(&uid.to_le_bytes());

    let mut resp = [0u8; 64];
    let len = exchange_keystore(keystored_task, &req, &mut resp)?;
    if len != 33 {
        return Err(KeystoreError::CryptoFailure);
    }
    if resp[0] != 0 {
        return Err(KeystoreError::PermissionDenied);
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&resp[1..33]);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framed_keystore_transport_reassembles_exact_messages() {
        let message = [0x5au8; 1024];
        let mut assembly = KeystoreAssembly::new();
        for (index, data) in message.chunks(FRAME_DATA).enumerate() {
            let mut raw = [0u8; crate::IPC_MAX_PAYLOAD];
            raw[..4].copy_from_slice(&7u32.to_le_bytes());
            raw[4..6].copy_from_slice(&(message.len() as u16).to_le_bytes());
            raw[6..8].copy_from_slice(&((index * FRAME_DATA) as u16).to_le_bytes());
            raw[8..8 + data.len()].copy_from_slice(data);
            let part = KeystoreFrame::parse(&raw[..8 + data.len()]).unwrap();
            if index == 1 {
                assert!(assembly.push(99, part, 1).is_err());
                let mut altered = raw;
                altered[..4].copy_from_slice(&8u32.to_le_bytes());
                assert!(assembly.push(42, KeystoreFrame::parse(&altered).unwrap(), 1).is_err());
            }
            assert_eq!(assembly.push(42, part, 1).unwrap(),
                (index + 1) * FRAME_DATA >= message.len());
            assert!(assembly.push(42, part, 1).is_err());
        }
        assert_eq!(assembly.completed(), Some((7, &message[..])));
        assembly.expire(FRAME_TIMEOUT + 1);
        assert!(assembly.is_empty());
        assert!(assembly.bytes.iter().all(|b| *b == 0));
    }

    #[test]
    fn framed_keystore_transport_refuses_noncanonical_fragments() {
        let mut raw = [0u8; crate::IPC_MAX_PAYLOAD];
        raw[..4].copy_from_slice(&1u32.to_le_bytes());
        raw[4..6].copy_from_slice(&100u16.to_le_bytes());
        assert!(KeystoreFrame::parse(&raw).is_some());
        assert!(KeystoreFrame::parse(&raw[..63]).is_none());
        raw[6..8].copy_from_slice(&1u16.to_le_bytes());
        assert!(KeystoreFrame::parse(&raw).is_none());
        raw[6..8].copy_from_slice(&0u16.to_le_bytes());
        raw[4..6].copy_from_slice(&2049u16.to_le_bytes());
        assert!(KeystoreFrame::parse(&raw).is_none());
    }

    #[test]
    fn test_key_handle_serialization() {
        let handle = KeyHandle::new(7, 42, DOMAIN_COMPANION, RIGHT_ENCRYPT | RIGHT_DECRYPT);
        let bytes = handle.to_bytes();
        let restored = KeyHandle::from_bytes(&bytes).expect("handle deserialization");
        assert_eq!(restored.slot, 7);
        assert_eq!(restored.generation, 42);
        assert_eq!(restored.domain, DOMAIN_COMPANION);
        assert_eq!(restored.rights, RIGHT_ENCRYPT | RIGHT_DECRYPT);
    }

    #[test]
    fn test_keystore_derive_and_aead_roundtrip() {
        let secret_root = [0x4Au8; 32];
        let mut table = KeystoreTable::<16>::new();

        let handle = table
            .derive_key(
                1000,
                12,
                DOMAIN_COMPANION,
                b"user-profile",
                RIGHT_ENCRYPT | RIGHT_DECRYPT,
                &secret_root,
            )
            .expect("derive should succeed");

        let nonce = [0x01u8; 12];
        let aad = b"header-aad";
        let plaintext = b"sovereign private companion context";
        let mut ciphertext = [0u8; 35];
        let tag = table
            .encrypt(handle, 1000, 12, &nonce, aad, plaintext, &mut ciphertext)
            .expect("encrypt succeeds");

        let mut decrypted = [0u8; 35];
        table
            .decrypt(handle, 1000, 12, &nonce, aad, &ciphertext, &tag, &mut decrypted)
            .expect("decrypt succeeds");
        assert_eq!(&decrypted[..], plaintext);

        // Foreign UID is rejected
        assert_eq!(
            table.decrypt(handle, 1001, 12, &nonce, aad, &ciphertext, &tag, &mut decrypted),
            Err(KeystoreError::PermissionDenied)
        );

        // Tampered ciphertext fails authentication
        let mut tampered_ct = ciphertext;
        tampered_ct[0] ^= 0x01;
        assert_eq!(
            table.decrypt(handle, 1000, 12, &nonce, aad, &tampered_ct, &tag, &mut decrypted),
            Err(KeystoreError::AuthenticationFailed)
        );
    }

    #[test]
    fn test_keystore_sign_and_verify() {
        let secret_root = [0x5Bu8; 32];
        let mut table = KeystoreTable::<16>::new();

        let handle = table
            .derive_key(
                1000,
                15,
                DOMAIN_CONVERSATION_HISTORY,
                b"history-sign",
                RIGHT_SIGN | RIGHT_VERIFY,
                &secret_root,
            )
            .expect("derive sign/verify key");

        let msg = b"signed journal entry at timestamp 17000000";
        let tag = table.sign(handle, 1000, 15, msg).expect("sign succeeds");
        let valid = table.verify(handle, 1000, 15, msg, &tag).expect("verify succeeds");
        assert!(valid);

        let tampered_msg = b"signed journal entry at timestamp 17000001";
        let invalid = table.verify(handle, 1000, 15, tampered_msg, &tag).expect("verify succeeds");
        assert!(!invalid);
    }

    #[test]
    fn test_keystore_destroy_invalidates_future_use() {
        let secret_root = [0x33u8; 32];
        let mut table = KeystoreTable::<16>::new();

        let handle = table
            .derive_key(1000, 10, DOMAIN_APP_STORAGE, b"app-key", RIGHT_ENCRYPT, &secret_root)
            .unwrap();

        table.destroy_key(handle, 1000, 10).expect("destroy succeeds");

        let nonce = [0u8; 12];
        let mut ct = [0u8; 10];
        assert_eq!(
            table.encrypt(handle, 1000, 10, &nonce, b"", b"test", &mut ct),
            Err(KeystoreError::SlotNotFound)
        );
    }

    #[test]
    fn test_keystore_table_drop_wipes_every_slot() {
        let secret_root = [0x6Du8; 32];
        let mut table = core::mem::ManuallyDrop::new(KeystoreTable::<2>::new());
        let handle = table
            .derive_key(1000, 10, DOMAIN_APP_STORAGE, b"app-key", RIGHT_ENCRYPT, &secret_root)
            .expect("derive should succeed");
        let slot_idx = handle.slot as usize;

        assert!(table.slots[slot_idx].key.iter().any(|&byte| byte != 0));

        // WHY this is safe here: `ManuallyDrop` prevents a second automatic drop,
        // while the explicit call runs the table's destructor exactly once.
        unsafe {
            core::mem::ManuallyDrop::drop(&mut table);
        }

        assert!(table.slots[slot_idx].key.iter().all(|&byte| byte == 0));
    }

    #[test]
    fn test_package_scoped_key_isolation() {
        let secret_root = [0x55u8; 32];
        let mut table = KeystoreTable::<16>::new();

        let uid = 100;
        let label = b"default";

        // App A (task 20) and App B (task 21) under same user 100 derive keys with same label
        let handle_a = table
            .derive_key_with_package(uid, 20, DOMAIN_APP_STORAGE, b"org.example.app_a", label, RIGHT_ALL, &secret_root)
            .expect("derive A");
        let handle_b = table
            .derive_key_with_package(uid, 21, DOMAIN_APP_STORAGE, b"org.example.app_b", label, RIGHT_ALL, &secret_root)
            .expect("derive B");

        // Verify keys in slots are cryptographically distinct
        let key_a = table.slots[handle_a.slot as usize].key;
        let key_b = table.slots[handle_b.slot as usize].key;
        assert_ne!(key_a, key_b, "App A and App B must produce distinct keys");

        // Encrypt with App A
        let nonce = [0x11u8; 12];
        let plaintext = b"secret database record of App A";
        let mut ciphertext_a = [0u8; 31];
        let tag_a = table.encrypt(handle_a, uid, 20, &nonce, b"", plaintext, &mut ciphertext_a).expect("encrypt A");

        // App B cannot decrypt with handle_a (task mismatch / permission denied)
        let mut decrypt_buf = [0u8; 31];
        assert_eq!(
            table.decrypt(handle_a, uid, 21, &nonce, b"", &ciphertext_a, &tag_a, &mut decrypt_buf),
            Err(KeystoreError::PermissionDenied)
        );

        // App B cannot decrypt ciphertext_a with handle_b (authentication failure / AEAD tag mismatch)
        assert_eq!(
            table.decrypt(handle_b, uid, 21, &nonce, b"", &ciphertext_a, &tag_a, &mut decrypt_buf),
            Err(KeystoreError::AuthenticationFailed)
        );

        // App A relaunch (new task 25) recovers identical key material
        let mut table_new = KeystoreTable::<16>::new();
        let handle_a_relaunch = table_new
            .derive_key_with_package(uid, 25, DOMAIN_APP_STORAGE, b"org.example.app_a", label, RIGHT_ALL, &secret_root)
            .expect("derive A relaunch");
        let key_a_relaunch = table_new.slots[handle_a_relaunch.slot as usize].key;
        assert_eq!(key_a, key_a_relaunch, "App A relaunch must recover identical key");

        // App A relaunch can decrypt ciphertext_a
        table_new.decrypt(handle_a_relaunch, uid, 25, &nonce, b"", &ciphertext_a, &tag_a, &mut decrypt_buf).expect("decrypt relaunch");
        assert_eq!(&decrypt_buf, plaintext);
    }
}
