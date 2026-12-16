// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Native InterOS Companion State, Memory, and Interactive Plan Management.
//!
//! Provides structured personal context, transparent user control, encrypted
//! persistence at rest, lock-state data sanitization, privacy modes, and
//! interactive execution plan state machines.

use crate::appmcp::{ToolRiskClass, ToolConsentClass};
use crate::crypto::chacha20_poly1305::ChaCha20Poly1305;
use crate::crypto::hkdf;
use crate::crypto::hmac::HmacSha256;

pub const COMPANION_MAGIC: u32 = 0x434F_4D50; // "COMP"
pub const COMPANION_VERSION: u32 = 1;
pub const COMPANION_FORMAT_MAGIC: [u8; 4] = *b"IOCM"; // "InterOS Companion Memory"
pub const COMPANION_FORMAT_VERSION: u16 = 1;
pub const COMPANION_HEADER_SIZE: usize = 64;
pub const CIPHER_CHACHA20_POLY1305: u32 = 0x0001;

pub const PATH_COMPANION_MEMORY: &str = "/data/companion/memory.bin";
pub const PATH_MODEL_DEFAULTS: &str = "/data/ai/model_defaults.bin";

/// Bounded storage budgets (in bytes)
pub const COMPANION_STORAGE_BUDGET_MAX: u32 = 64 * 1024; // 64 KiB
pub const SEMANTIC_INDEX_BUDGET_MAX: u32 = 512 * 1024;   // 512 KiB

/// Cryptographic domain separation labels for service keys derived from the secret root.
pub const DOMAIN_COMPANION_STATE: &[u8] = b"companion-state";
pub const DOMAIN_SEMANTIC_SEARCH: &[u8] = b"semantic-search";
pub const DOMAIN_CONVERSATION_HISTORY: &[u8] = b"conversation-history";

/// Protected filesystem path for software-backed secret custody in development / QEMU.
pub const PATH_DEVICE_SECRET: &str = "/data/.device_secret";
pub const PATH_DEVICE_SECRET_TMP: &str = "/data/.device_secret.tmp";
pub const PATH_DEVICE_ROT_KEY: &str = "/data/.device_rot_key";
pub const PATH_DEVICE_ROT_KEY_TMP: &str = "/data/.device_rot_key.tmp";
pub const DEVICE_SECRET_MAGIC: [u8; 4] = *b"ISDK";
pub const DEVICE_SECRET_VERSION: u16 = 1;
pub const DEVICE_SECRET_FLAG_SOFTWARE: u16 = 0;
pub const DEVICE_SECRET_LABEL: &[u8; 24] = b"software-backed dev key\0";

/// Record format for device secret root custody.
///
/// PLATFORM TRUTH & ARCHITECTURE:
/// In QEMU or environments lacking a hardware secure enclave/keystore,
/// this stores a cryptographically random 32-byte root labeled honestly as
/// "software-backed development key". It is NEVER claimed to be physical silicon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceSecretRecord {
    pub version: u16,
    pub flags: u16,
    pub label: [u8; 24],
    pub secret: [u8; 32],
}

impl DeviceSecretRecord {
    pub fn new(secret: [u8; 32]) -> Self {
        Self {
            version: DEVICE_SECRET_VERSION,
            flags: DEVICE_SECRET_FLAG_SOFTWARE,
            label: *DEVICE_SECRET_LABEL,
            secret,
        }
    }

    pub fn serialize(&self, out: &mut [u8; 64]) {
        out[0..4].copy_from_slice(&DEVICE_SECRET_MAGIC);
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..32].copy_from_slice(&self.label);
        out[32..64].copy_from_slice(&self.secret);
    }

    pub fn deserialize(buf: &[u8; 64]) -> Result<Self, ()> {
        if &buf[0..4] != &DEVICE_SECRET_MAGIC {
            return Err(());
        }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        if version != DEVICE_SECRET_VERSION {
            return Err(());
        }
        let flags = u16::from_le_bytes([buf[6], buf[7]]);
        let mut label = [0u8; 24];
        label.copy_from_slice(&buf[8..32]);
        if &label != DEVICE_SECRET_LABEL {
            return Err(());
        }
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&buf[32..64]);
        if secret == [0u8; 32] {
            return Err(());
        }
        Ok(Self {
            version,
            flags,
            label,
            secret,
        })
    }
}

pub const SEALED_SECRET_MAGIC: [u8; 4] = *b"ISDS";
pub const SEALED_SECRET_VERSION: u16 = 2;
pub const SEALED_SECRET_SIZE: usize = 88;
pub const DEVICE_SECRET_CONTEXT: &[u8] = b"InterOS-DeviceSecretRoot-v2";

/// Provenance of the root of trust used to seal persistent master secrets.
///
/// PLATFORM TRUTH: Software and QEMU trust roots are explicitly labelled as
/// emulated or credential-bound; physical secure elements are never claimed
/// without verified hardware backing.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootOfTrustKind {
    Unavailable = 0,
    EmulatedSoftware = 1,
    CredentialBound = 2,
    /// Off-disk QEMU `fw_cfg` root (`opt/interos.device_rot`) mixed with on-disk key.
    VirtualDeviceFwCfg = 3,
}

impl RootOfTrustKind {
    pub fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            0 => Some(Self::Unavailable),
            1 => Some(Self::EmulatedSoftware),
            2 => Some(Self::CredentialBound),
            3 => Some(Self::VirtualDeviceFwCfg),
            _ => None,
        }
    }

    pub const fn hardware_backed(self) -> bool {
        false
    }

    pub const fn protects_against_disk_theft(self) -> bool {
        matches!(self, Self::CredentialBound | Self::VirtualDeviceFwCfg)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootOfTrustError {
    Unavailable,
    InvalidCredential,
    AuthenticationFailed,
    CryptoFailure,
    MalformedRecord,
    UnsupportedVersion,
    ZeroSecret,
}

/// Encrypted and authenticated persistent master-seed envelope (88 bytes).
///
/// Format:
/// - `[0..4]`   magic (`"ISDS"`)
/// - `[4..6]`   version (`2`)
/// - `[6..8]`   trust_kind (`1 = EmulatedSoftware`, `2 = CredentialBound`)
/// - `[8..12]`  generation (monotonic key-rotation counter)
/// - `[12..28]` salt (16 bytes)
/// - `[28..40]` nonce (12 bytes)
/// - `[40..72]` ciphertext (32 bytes, ChaCha20-Poly1305 encrypted master seed)
/// - `[72..88]` Poly1305 authentication tag (16 bytes)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedMasterSeed {
    pub version: u16,
    pub trust_kind: RootOfTrustKind,
    pub generation: u32,
    pub salt: [u8; 16],
    pub nonce: [u8; 12],
    pub ciphertext: [u8; 32],
    pub tag: [u8; 16],
}

impl SealedMasterSeed {
    pub fn to_bytes(&self, out: &mut [u8; SEALED_SECRET_SIZE]) {
        out[0..4].copy_from_slice(&SEALED_SECRET_MAGIC);
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&(self.trust_kind as u16).to_le_bytes());
        out[8..12].copy_from_slice(&self.generation.to_le_bytes());
        out[12..28].copy_from_slice(&self.salt);
        out[28..40].copy_from_slice(&self.nonce);
        out[40..72].copy_from_slice(&self.ciphertext);
        out[72..88].copy_from_slice(&self.tag);
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self, RootOfTrustError> {
        if buf.len() != SEALED_SECRET_SIZE {
            return Err(RootOfTrustError::MalformedRecord);
        }
        if &buf[0..4] != &SEALED_SECRET_MAGIC {
            return Err(RootOfTrustError::MalformedRecord);
        }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        if version != SEALED_SECRET_VERSION {
            return Err(RootOfTrustError::UnsupportedVersion);
        }
        let trust_kind = RootOfTrustKind::from_u16(u16::from_le_bytes([buf[6], buf[7]]))
            .ok_or(RootOfTrustError::MalformedRecord)?;
        if trust_kind == RootOfTrustKind::Unavailable {
            return Err(RootOfTrustError::Unavailable);
        }
        let generation = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&buf[12..28]);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&buf[28..40]);
        if nonce == [0u8; 12] {
            return Err(RootOfTrustError::MalformedRecord);
        }
        let mut ciphertext = [0u8; 32];
        ciphertext.copy_from_slice(&buf[40..72]);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&buf[72..88]);
        Ok(Self {
            version,
            trust_kind,
            generation,
            salt,
            nonce,
            ciphertext,
            tag,
        })
    }

    fn build_aad(&self, context: &[u8], out: &mut [u8; 96]) -> usize {
        out[0..4].copy_from_slice(&SEALED_SECRET_MAGIC);
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&(self.trust_kind as u16).to_le_bytes());
        out[8..12].copy_from_slice(&self.generation.to_le_bytes());
        out[12..28].copy_from_slice(&self.salt);
        let ctx_len = context.len().min(out.len() - 28);
        out[28..28 + ctx_len].copy_from_slice(&context[..ctx_len]);
        28 + ctx_len
    }
}

/// Portable root-of-trust interface for sealing and unsealing persistent master seeds.
pub trait RootOfTrust {
    fn kind(&self) -> RootOfTrustKind;

    fn seal(
        &self,
        context: &[u8],
        generation: u32,
        secret: &[u8; 32],
        salt: &[u8; 16],
        nonce: &[u8; 12],
    ) -> Result<SealedMasterSeed, RootOfTrustError>;

    fn unseal(
        &self,
        context: &[u8],
        record: &SealedMasterSeed,
    ) -> Result<[u8; 32], RootOfTrustError>;
}

fn seal_with_key(
    trust_kind: RootOfTrustKind,
    wrapping_key: &[u8; 32],
    context: &[u8],
    generation: u32,
    secret: &[u8; 32],
    salt: &[u8; 16],
    nonce: &[u8; 12],
) -> Result<SealedMasterSeed, RootOfTrustError> {
    if secret == &[0u8; 32] {
        return Err(RootOfTrustError::ZeroSecret);
    }
    if nonce == &[0u8; 12] {
        return Err(RootOfTrustError::MalformedRecord);
    }
    let mut record = SealedMasterSeed {
        version: SEALED_SECRET_VERSION,
        trust_kind,
        generation,
        salt: *salt,
        nonce: *nonce,
        ciphertext: [0u8; 32],
        tag: [0u8; 16],
    };
    let mut aad = [0u8; 96];
    let aad_len = record.build_aad(context, &mut aad);
    ChaCha20Poly1305::encrypt(
        wrapping_key,
        nonce,
        &aad[..aad_len],
        secret,
        &mut record.ciphertext,
        &mut record.tag,
    );
    Ok(record)
}

fn unseal_with_key(
    expected_kind: RootOfTrustKind,
    wrapping_key: &[u8; 32],
    context: &[u8],
    record: &SealedMasterSeed,
) -> Result<[u8; 32], RootOfTrustError> {
    if record.version != SEALED_SECRET_VERSION {
        return Err(RootOfTrustError::UnsupportedVersion);
    }
    if record.trust_kind != expected_kind {
        return Err(RootOfTrustError::AuthenticationFailed);
    }
    let mut aad = [0u8; 96];
    let aad_len = record.build_aad(context, &mut aad);
    let mut plaintext = [0u8; 32];
    if ChaCha20Poly1305::decrypt(
        wrapping_key,
        &record.nonce,
        &aad[..aad_len],
        &record.ciphertext,
        &record.tag,
        &mut plaintext,
    )
    .is_err()
    {
        secure_zero(&mut plaintext);
        return Err(RootOfTrustError::AuthenticationFailed);
    }
    if plaintext == [0u8; 32] {
        return Err(RootOfTrustError::ZeroSecret);
    }
    Ok(plaintext)
}

/// Explicitly emulated software trust root for QEMU and development environments.
///
/// PLATFORM TRUTH: This is NOT a physical secure element or hardware TPM.
pub struct EmulatedTrustRoot {
    root_key: [u8; 32],
}

impl EmulatedTrustRoot {
    pub fn new(root_key: [u8; 32]) -> Result<Self, RootOfTrustError> {
        if root_key == [0u8; 32] {
            return Err(RootOfTrustError::ZeroSecret);
        }
        Ok(Self { root_key })
    }

    /// Combines an on-disk wrapping key with an optional off-disk virtual-device root
    /// (`opt/interos.device_rot`) so disk-image theft alone cannot unwrap companion secrets.
    pub fn with_off_disk_rot(
        disk_key: [u8; 32],
        off_disk_rot: Option<&[u8; 32]>,
    ) -> Result<(Self, RootOfTrustKind), RootOfTrustError> {
        if disk_key == [0u8; 32] {
            return Err(RootOfTrustError::ZeroSecret);
        }
        match off_disk_rot {
            Some(rot) => {
                if rot == &[0u8; 32] {
                    return Err(RootOfTrustError::ZeroSecret);
                }
                let mut info = [0u8; 56];
                info[..24].copy_from_slice(b"interos.companion.rot.v1");
                info[24..56].copy_from_slice(&disk_key);
                let mixed = crate::crypto::HmacSha256::compute(rot, &info);
                secure_zero(&mut info);
                Ok((Self { root_key: mixed }, RootOfTrustKind::VirtualDeviceFwCfg))
            }
            None => Ok((Self { root_key: disk_key }, RootOfTrustKind::EmulatedSoftware)),
        }
    }

    /// Queries the kernel for an off-disk virtual-device trust root on InterOS targets
    /// and mixes it with `disk_key`.
    pub fn from_device_or_emulated(
        disk_key: [u8; 32],
    ) -> Result<(Self, RootOfTrustKind), RootOfTrustError> {
        #[cfg(target_os = "none")]
        {
            if let Ok(mut off_disk) = crate::device_trust_root() {
                let res = Self::with_off_disk_rot(disk_key, Some(&off_disk));
                secure_zero(&mut off_disk);
                return res;
            }
        }
        Self::with_off_disk_rot(disk_key, None)
    }

    /// Test-only deterministic fixture key. Never compiled into production or QEMU builds.
    #[cfg(test)]
    pub fn test_fixture() -> Self {
        Self {
            root_key: [
                0x49, 0x6E, 0x74, 0x65, 0x72, 0x4F, 0x53, 0x2D,
                0x54, 0x65, 0x73, 0x74, 0x2D, 0x46, 0x69, 0x78,
                0x74, 0x75, 0x72, 0x65, 0x2D, 0x52, 0x6F, 0x54,
                0x2D, 0x4B, 0x65, 0x79, 0x2D, 0x76, 0x32, 0x21,
            ],
        }
    }

    fn derive_wrapping_key(
        &self,
        salt: &[u8; 16],
        context: &[u8],
    ) -> Result<[u8; 32], RootOfTrustError> {
        let prk = hkdf::hkdf_extract(salt, &self.root_key);
        let mut info = [0u8; 96];
        let prefix = b"InterOS-EmulatedRoT-v2:";
        info[..prefix.len()].copy_from_slice(prefix);
        let ctx_len = context.len().min(info.len() - prefix.len());
        info[prefix.len()..prefix.len() + ctx_len].copy_from_slice(&context[..ctx_len]);
        let mut key = [0u8; 32];
        let res = hkdf::hkdf_expand(&prk, &info[..prefix.len() + ctx_len], &mut key);
        secure_zero(&mut info);
        res.map_err(|_| RootOfTrustError::CryptoFailure)?;
        Ok(key)
    }
}

impl Drop for EmulatedTrustRoot {
    fn drop(&mut self) {
        secure_zero(&mut self.root_key);
    }
}

impl RootOfTrust for EmulatedTrustRoot {
    fn kind(&self) -> RootOfTrustKind {
        RootOfTrustKind::EmulatedSoftware
    }

    fn seal(
        &self,
        context: &[u8],
        generation: u32,
        secret: &[u8; 32],
        salt: &[u8; 16],
        nonce: &[u8; 12],
    ) -> Result<SealedMasterSeed, RootOfTrustError> {
        let mut wrapping_key = self.derive_wrapping_key(salt, context)?;
        let res = seal_with_key(
            RootOfTrustKind::EmulatedSoftware,
            &wrapping_key,
            context,
            generation,
            secret,
            salt,
            nonce,
        );
        secure_zero(&mut wrapping_key);
        res
    }

    fn unseal(
        &self,
        context: &[u8],
        record: &SealedMasterSeed,
    ) -> Result<[u8; 32], RootOfTrustError> {
        let mut wrapping_key = self.derive_wrapping_key(&record.salt, context)?;
        let res = unseal_with_key(
            RootOfTrustKind::EmulatedSoftware,
            &wrapping_key,
            context,
            record,
        );
        secure_zero(&mut wrapping_key);
        res
    }
}

/// Credential-bound trust root deriving wrapping keys via RFC 2898 / RFC 8018
/// PBKDF2-HMAC-SHA256 from a user secret, UID, salt, and domain context.
///
/// SECURITY LIMITATIONS (Platform Truth):
/// - Without a physical secure element or hardware TPM, a software KDF alone
///   cannot enforce hardware rate limiting against offline brute-force attacks
///   on low-entropy 4–6 digit PINs if raw storage is captured.
/// - Runtime PIN lockout and rate limiting are enforced by the kernel user
///   authentication subsystem; high-entropy passphrases are recommended when
///   hardware key custody is unavailable.
pub struct CredentialBoundTrustRoot<'a> {
    credential: &'a [u8],
    uid: u32,
    rounds: u32,
}

impl<'a> CredentialBoundTrustRoot<'a> {
    /// Calibrated default PBKDF2-HMAC-SHA256 iteration count for device credentials.
    pub const DEFAULT_ROUNDS: u32 = 100_000;
    /// Minimum permitted PBKDF2-HMAC-SHA256 iteration count in production paths.
    pub const MIN_PRODUCTION_ROUNDS: u32 = 10_000;

    pub fn new(credential: &'a [u8], uid: u32) -> Result<Self, RootOfTrustError> {
        Self::new_calibrated(credential, uid, Self::DEFAULT_ROUNDS)
    }

    pub fn new_calibrated(
        credential: &'a [u8],
        uid: u32,
        rounds: u32,
    ) -> Result<Self, RootOfTrustError> {
        if credential.is_empty() || uid == 0 || rounds < Self::MIN_PRODUCTION_ROUNDS {
            return Err(RootOfTrustError::InvalidCredential);
        }
        Ok(Self {
            credential,
            uid,
            rounds,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_rounds_for_test(
        credential: &'a [u8],
        uid: u32,
        rounds: u32,
    ) -> Result<Self, RootOfTrustError> {
        if credential.is_empty() || uid == 0 || rounds == 0 {
            return Err(RootOfTrustError::InvalidCredential);
        }
        Ok(Self {
            credential,
            uid,
            rounds,
        })
    }

    fn derive_wrapping_key(
        &self,
        salt: &[u8; 16],
        context: &[u8],
    ) -> Result<[u8; 32], RootOfTrustError> {
        let mut pbkdf2_salt = [0u8; 128];
        let prefix = b"InterOS-CredRoT-PBKDF2-v2:";
        pbkdf2_salt[..prefix.len()].copy_from_slice(prefix);
        pbkdf2_salt[prefix.len()..prefix.len() + 4].copy_from_slice(&self.uid.to_le_bytes());
        pbkdf2_salt[prefix.len() + 4..prefix.len() + 20].copy_from_slice(salt);
        let ctx_len = context.len().min(pbkdf2_salt.len() - prefix.len() - 20);
        pbkdf2_salt[prefix.len() + 20..prefix.len() + 20 + ctx_len]
            .copy_from_slice(&context[..ctx_len]);
        let total = prefix.len() + 20 + ctx_len;

        let mut okm = [0u8; 32];
        HmacSha256::pbkdf2(self.credential, &pbkdf2_salt[..total], self.rounds, &mut okm);
        secure_zero(&mut pbkdf2_salt);
        if okm == [0u8; 32] {
            return Err(RootOfTrustError::CryptoFailure);
        }
        Ok(okm)
    }
}

impl<'a> RootOfTrust for CredentialBoundTrustRoot<'a> {
    fn kind(&self) -> RootOfTrustKind {
        RootOfTrustKind::CredentialBound
    }

    fn seal(
        &self,
        context: &[u8],
        generation: u32,
        secret: &[u8; 32],
        salt: &[u8; 16],
        nonce: &[u8; 12],
    ) -> Result<SealedMasterSeed, RootOfTrustError> {
        let mut wrapping_key = self.derive_wrapping_key(salt, context)?;
        let res = seal_with_key(
            RootOfTrustKind::CredentialBound,
            &wrapping_key,
            context,
            generation,
            secret,
            salt,
            nonce,
        );
        secure_zero(&mut wrapping_key);
        res
    }

    fn unseal(
        &self,
        context: &[u8],
        record: &SealedMasterSeed,
    ) -> Result<[u8; 32], RootOfTrustError> {
        let mut wrapping_key = self.derive_wrapping_key(&record.salt, context)?;
        let res = unseal_with_key(
            RootOfTrustKind::CredentialBound,
            &wrapping_key,
            context,
            record,
        );
        secure_zero(&mut wrapping_key);
        res
    }
}

/// Rotates a persisted master seed: generates fresh CSPRNG material, increments
/// the generation counter, seals it with `trust_root`, and zeroizes the old seed.
pub fn rotate_master_seed(
    trust_root: &dyn RootOfTrust,
    context: &[u8],
    previous_generation: u32,
    old_secret: &mut [u8; 32],
    new_secret_bytes: [u8; 32],
    salt: &[u8; 16],
    nonce: &[u8; 12],
) -> Result<(SealedMasterSeed, [u8; 32]), RootOfTrustError> {
    let next_gen = previous_generation
        .checked_add(1)
        .ok_or(RootOfTrustError::CryptoFailure)?;
    let sealed = trust_root.seal(context, next_gen, &new_secret_bytes, salt, nonce)?;
    secure_zero(old_secret);
    Ok((sealed, new_secret_bytes))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretPersistenceError {
    StorageIoError,
    PersistenceFailed,
    EntropyUnavailable,
    RootOfTrust(RootOfTrustError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadRecordOutcome {
    Missing,
    Present(usize),
}

/// Abstract storage backend for durable, crash-safe secret persistence.
pub trait SecretStorageBackend {
    /// Reads up to `buf.len()` bytes from `path`, distinguishing missing files
    /// from I/O errors so an unreadable existing secret is never overwritten.
    fn read_record(&mut self, path: &str, buf: &mut [u8]) -> Result<ReadRecordOutcome, ()>;

    /// Durably writes `data` to `tmp_path` + fsync, then `primary_path` + fsync,
    /// then removes `tmp_path`. Fails closed if any write or sync fails.
    fn write_atomic(&mut self, primary_path: &str, tmp_path: &str, data: &[u8]) -> Result<(), ()>;

    /// Removes a temporary or migrated file if present.
    fn unlink(&mut self, path: &str);
}

struct VfsSecretStorage;

impl SecretStorageBackend for VfsSecretStorage {
    fn read_record(&mut self, path: &str, buf: &mut [u8]) -> Result<ReadRecordOutcome, ()> {
        const SYSCALL_FILE_NOT_FOUND: i64 = -8;
        match crate::fs_open(path, crate::FS_READ) {
            Ok(fd) => {
                let read_res = crate::fs_read(fd, buf);
                let _ = crate::fs_close(fd);
                match read_res {
                    Ok(n) => Ok(ReadRecordOutcome::Present(n)),
                    Err(_) => Err(()),
                }
            }
            Err(SYSCALL_FILE_NOT_FOUND) => Ok(ReadRecordOutcome::Missing),
            Err(_) => Err(()),
        }
    }

    fn write_atomic(&mut self, primary_path: &str, tmp_path: &str, data: &[u8]) -> Result<(), ()> {
        // 1. Write and fsync staging file first so primary is never half-written on crash.
        let tmp_fd = crate::fs_open(tmp_path, crate::FS_WRITE).map_err(|_| ())?;
        let tmp_write = crate::fs_write(tmp_fd, data);
        let tmp_sync = crate::fs_fsync(tmp_fd);
        let tmp_close = crate::fs_close(tmp_fd);
        if tmp_write != Ok(data.len()) || tmp_sync.is_err() || tmp_close.is_err() {
            let _ = crate::fs_unlink(tmp_path);
            return Err(());
        }

        // 2. Write and fsync primary file.
        let pri_fd = crate::fs_open(primary_path, crate::FS_WRITE).map_err(|_| ())?;
        let pri_write = crate::fs_write(pri_fd, data);
        let pri_sync = crate::fs_fsync(pri_fd);
        let pri_close = crate::fs_close(pri_fd);
        if pri_write != Ok(data.len()) || pri_sync.is_err() || pri_close.is_err() {
            return Err(());
        }

        let _ = crate::fs_unlink(tmp_path);
        Ok(())
    }

    fn unlink(&mut self, path: &str) {
        let _ = crate::fs_unlink(path);
    }
}

fn load_or_provision_rot_key<B: SecretStorageBackend>(
    backend: &mut B,
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), ()>,
) -> Result<[u8; 32], SecretPersistenceError> {
    let mut buf = [0u8; 32];
    match backend.read_record(PATH_DEVICE_ROT_KEY, &mut buf) {
        Ok(ReadRecordOutcome::Present(32)) => {
            if buf == [0u8; 32] {
                return Err(SecretPersistenceError::RootOfTrust(RootOfTrustError::ZeroSecret));
            }
            return Ok(buf);
        }
        Ok(ReadRecordOutcome::Present(_)) => {
            // Check crash-recovery staging file before failing closed.
            let mut tmp_buf = [0u8; 32];
            if let Ok(ReadRecordOutcome::Present(32)) = backend.read_record(PATH_DEVICE_ROT_KEY_TMP, &mut tmp_buf) {
                if tmp_buf != [0u8; 32]
                    && backend.write_atomic(PATH_DEVICE_ROT_KEY, PATH_DEVICE_ROT_KEY_TMP, &tmp_buf).is_ok()
                {
                    return Ok(tmp_buf);
                }
                secure_zero(&mut tmp_buf);
            }
            secure_zero(&mut buf);
            return Err(SecretPersistenceError::RootOfTrust(RootOfTrustError::MalformedRecord));
        }
        Ok(ReadRecordOutcome::Missing) => {
            // Check if a crash left a completed staging key before provisioning a new one.
            let mut tmp_buf = [0u8; 32];
            if let Ok(ReadRecordOutcome::Present(32)) = backend.read_record(PATH_DEVICE_ROT_KEY_TMP, &mut tmp_buf) {
                if tmp_buf != [0u8; 32] {
                    backend
                        .write_atomic(PATH_DEVICE_ROT_KEY, PATH_DEVICE_ROT_KEY_TMP, &tmp_buf)
                        .map_err(|_| {
                            secure_zero(&mut tmp_buf);
                            SecretPersistenceError::PersistenceFailed
                        })?;
                    return Ok(tmp_buf);
                }
                secure_zero(&mut tmp_buf);
            }
        }
        Err(()) => {
            secure_zero(&mut buf);
            return Err(SecretPersistenceError::StorageIoError);
        }
    }

    let mut key = [0u8; 32];
    if rng(&mut key).is_err() || key == [0u8; 32] {
        secure_zero(&mut key);
        return Err(SecretPersistenceError::EntropyUnavailable);
    }
    if backend
        .write_atomic(PATH_DEVICE_ROT_KEY, PATH_DEVICE_ROT_KEY_TMP, &key)
        .is_err()
    {
        secure_zero(&mut key);
        return Err(SecretPersistenceError::PersistenceFailed);
    }
    Ok(key)
}

/// Loads, migrates, or provisions the persistent device secret root using an
/// abstract storage backend and CSPRNG source.
///
/// SECURITY & DURABILITY INVARIANTS:
/// - Never uses a fixed publicly known wrapping key.
/// - Never returns `Ok(secret)` if persisting or fsyncing the record failed.
/// - Distinguishes missing records (first boot) from storage I/O or tamper
///   errors (fail closed without overwriting).
/// - Supports crash recovery from `.tmp` and one-way migration from legacy v1
///   `DeviceSecretRecord` (`ISDK`) to AEAD-sealed v2 `SealedMasterSeed` (`ISDS`).
pub fn load_or_generate_device_secret_with<B: SecretStorageBackend>(
    backend: &mut B,
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), ()>,
) -> Result<[u8; 32], SecretPersistenceError> {
    let mut rot_key = load_or_provision_rot_key(backend, rng)?;
    let trust_root = EmulatedTrustRoot::new(rot_key).map_err(|e| {
        secure_zero(&mut rot_key);
        SecretPersistenceError::RootOfTrust(e)
    })?;
    secure_zero(&mut rot_key);

    let mut buf = [0u8; SEALED_SECRET_SIZE];
    match backend.read_record(PATH_DEVICE_SECRET, &mut buf) {
        Ok(ReadRecordOutcome::Present(n)) if n == SEALED_SECRET_SIZE => {
            let sealed = SealedMasterSeed::from_bytes(&buf)
                .map_err(SecretPersistenceError::RootOfTrust)?;
            return trust_root
                .unseal(DEVICE_SECRET_CONTEXT, &sealed)
                .map_err(SecretPersistenceError::RootOfTrust);
        }
        Ok(ReadRecordOutcome::Present(64)) => {
            // Safe one-way migration from legacy v1 plaintext DeviceSecretRecord (`ISDK`).
            let mut legacy = [0u8; 64];
            legacy.copy_from_slice(&buf[..64]);
            let rec = DeviceSecretRecord::deserialize(&legacy).map_err(|_| {
                secure_zero(&mut legacy);
                SecretPersistenceError::RootOfTrust(RootOfTrustError::MalformedRecord)
            })?;
            secure_zero(&mut legacy);

            let mut secret = rec.secret;
            let mut salt = [0u8; 16];
            let mut nonce = [0u8; 12];
            if rng(&mut salt).is_err() || rng(&mut nonce).is_err() || nonce == [0u8; 12] {
                secure_zero(&mut secret);
                return Err(SecretPersistenceError::EntropyUnavailable);
            }
            let sealed = trust_root
                .seal(DEVICE_SECRET_CONTEXT, 1, &secret, &salt, &nonce)
                .map_err(|e| {
                    secure_zero(&mut secret);
                    SecretPersistenceError::RootOfTrust(e)
                })?;
            let mut out = [0u8; SEALED_SECRET_SIZE];
            sealed.to_bytes(&mut out);
            if backend
                .write_atomic(PATH_DEVICE_SECRET, PATH_DEVICE_SECRET_TMP, &out)
                .is_err()
            {
                secure_zero(&mut secret);
                return Err(SecretPersistenceError::PersistenceFailed);
            }
            return Ok(secret);
        }
        Ok(ReadRecordOutcome::Present(_)) => {
            // Check if primary was truncated during a crash while staging holds a valid v2 envelope.
            let mut tmp_buf = [0u8; SEALED_SECRET_SIZE];
            if let Ok(ReadRecordOutcome::Present(n)) = backend.read_record(PATH_DEVICE_SECRET_TMP, &mut tmp_buf) {
                if n == SEALED_SECRET_SIZE {
                    if let Ok(sealed) = SealedMasterSeed::from_bytes(&tmp_buf) {
                        if let Ok(secret) = trust_root.unseal(DEVICE_SECRET_CONTEXT, &sealed) {
                            if backend
                                .write_atomic(PATH_DEVICE_SECRET, PATH_DEVICE_SECRET_TMP, &tmp_buf)
                                .is_ok()
                            {
                                return Ok(secret);
                            }
                        }
                    }
                }
            }
            return Err(SecretPersistenceError::RootOfTrust(RootOfTrustError::MalformedRecord));
        }
        Ok(ReadRecordOutcome::Missing) => {
            // Recover from completed staging write if primary was not yet written.
            let mut tmp_buf = [0u8; SEALED_SECRET_SIZE];
            if let Ok(ReadRecordOutcome::Present(n)) = backend.read_record(PATH_DEVICE_SECRET_TMP, &mut tmp_buf) {
                if n == SEALED_SECRET_SIZE {
                    let sealed = SealedMasterSeed::from_bytes(&tmp_buf)
                        .map_err(SecretPersistenceError::RootOfTrust)?;
                    let mut secret = trust_root
                        .unseal(DEVICE_SECRET_CONTEXT, &sealed)
                        .map_err(SecretPersistenceError::RootOfTrust)?;
                    if backend
                        .write_atomic(PATH_DEVICE_SECRET, PATH_DEVICE_SECRET_TMP, &tmp_buf)
                        .is_err()
                    {
                        secure_zero(&mut secret);
                        return Err(SecretPersistenceError::PersistenceFailed);
                    }
                    return Ok(secret);
                }
            }
        }
        Err(()) => {
            return Err(SecretPersistenceError::StorageIoError);
        }
    }

    let mut secret = [0u8; 32];
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    if rng(&mut secret).is_err() || secret == [0u8; 32] {
        return Err(SecretPersistenceError::EntropyUnavailable);
    }
    if rng(&mut salt).is_err() || rng(&mut nonce).is_err() || nonce == [0u8; 12] {
        secure_zero(&mut secret);
        return Err(SecretPersistenceError::EntropyUnavailable);
    }

    let sealed = trust_root
        .seal(DEVICE_SECRET_CONTEXT, 1, &secret, &salt, &nonce)
        .map_err(|e| {
            secure_zero(&mut secret);
            SecretPersistenceError::RootOfTrust(e)
        })?;
    let mut out = [0u8; SEALED_SECRET_SIZE];
    sealed.to_bytes(&mut out);

    if backend
        .write_atomic(PATH_DEVICE_SECRET, PATH_DEVICE_SECRET_TMP, &out)
        .is_err()
    {
        secure_zero(&mut secret);
        return Err(SecretPersistenceError::PersistenceFailed);
    }
    Ok(secret)
}

/// Loads the persistent device secret root from `/data/.device_secret`, or provisions a
/// unique virtual-device wrapping key and CSPRNG master seed, sealing it with
/// `EmulatedTrustRoot` and failing closed on any storage, sync, or verification error.
pub fn load_or_generate_device_secret() -> Result<[u8; 32], ()> {
    let mut backend = VfsSecretStorage;
    load_or_generate_device_secret_with(&mut backend, &mut |buf| {
        crate::get_random(buf)
            .and_then(|n| if n == buf.len() { Ok(()) } else { Err(-1) })
            .map_err(|_| ())
    })
    .map_err(|_| ())
}

/// Volatile zeroization helper to prevent compiler dead-code elimination.
#[inline(never)]
pub fn secure_zero(slice: &mut [u8]) {
    for byte in slice.iter_mut() {
        unsafe {
            core::ptr::write_volatile(byte, 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Derives a 32-byte cryptographic service key bound to an authenticated user and a specific domain.
///
/// SECRECY ARCHITECTURE:
/// Key = HKDF-Expand(HKDF-Extract(domain, secret_root), "InterOS-v1-UserKey:" || uid || domain)
/// - Requires a non-zero device secret root.
/// - Requires an authenticated user (`uid > 0`).
/// - Strict domain separation prevents cross-service key reuse.
/// - Fails closed on invalid root, unauthenticated user, or empty domain.
pub fn derive_service_user_key(secret_root: &[u8; 32], uid: u32, domain: &[u8]) -> Result<[u8; 32], ()> {
    if secret_root == &[0u8; 32] || uid == 0 || domain.is_empty() {
        return Err(());
    }

    let prk = hkdf::hkdf_extract(domain, secret_root);
    let mut info = [0u8; 64];
    let prefix = b"InterOS-v1-UserKey:";
    let prefix_len = prefix.len();
    info[..prefix_len].copy_from_slice(prefix);
    info[prefix_len..prefix_len + 4].copy_from_slice(&uid.to_le_bytes());
    let domain_len = domain.len().min(info.len() - prefix_len - 4);
    info[prefix_len + 4..prefix_len + 4 + domain_len].copy_from_slice(&domain[..domain_len]);
    let total_info_len = prefix_len + 4 + domain_len;

    let mut okm = [0u8; 32];
    hkdf::hkdf_expand(&prk, &info[..total_info_len], &mut okm)?;
    secure_zero(&mut info);
    if okm == [0u8; 32] {
        return Err(());
    }
    Ok(okm)
}

/// Derives the companion state encryption key for an authenticated user.
pub fn try_derive_companion_user_key(secret_root: &[u8; 32], uid: u32) -> Result<[u8; 32], ()> {
    derive_service_user_key(secret_root, uid, DOMAIN_COMPANION_STATE)
}

/// Derives the semantic search index encryption key for an authenticated user.
pub fn try_derive_search_user_key(secret_root: &[u8; 32], uid: u32) -> Result<[u8; 32], ()> {
    derive_service_user_key(secret_root, uid, DOMAIN_SEMANTIC_SEARCH)
}

/// Derives the conversation history encryption key for an authenticated user.
pub fn try_derive_conversation_user_key(secret_root: &[u8; 32], uid: u32) -> Result<[u8; 32], ()> {
    derive_service_user_key(secret_root, uid, DOMAIN_CONVERSATION_HISTORY)
}

/// Legacy backward compatibility constant (for transitional checks only).
pub const COMPANION_KEY_SALT: [u8; 16] = [
    0x49, 0x4F, 0x43, 0x4D, 0x2D, 0x55, 0x53, 0x45, // "IOCM-USE"
    0x52, 0x2D, 0x4B, 0x45, 0x59, 0x2D, 0x53, 0x31, // "R-KEY-S1"
];

/// Generates a fresh, full 96-bit (12-byte) CSPRNG nonce.
/// Fails closed if TRNG / CSPRNG is unavailable or returns an all-zero nonce.
pub fn generate_crypto_nonce() -> Result<[u8; 12], ()> {
    let mut nonce = [0u8; 12];
    if crate::get_random(&mut nonce).is_ok() && nonce != [0u8; 12] {
        Ok(nonce)
    } else {
        Err(())
    }
}

/// Nonce Generator producing fresh CSPRNG nonces for every encryption operation,
/// with counter overflow protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonceGenerator {
    pub user_id: u32,
    pub generation: u64,
    pub counter: u32,
}

impl NonceGenerator {
    pub const fn new(user_id: u32, generation: u64) -> Self {
        Self {
            user_id,
            generation,
            counter: 0,
        }
    }

    /// Generates the next unique 12-byte CSPRNG nonce, failing closed if counter overflows.
    pub fn try_next_nonce(&mut self) -> Result<[u8; 12], ()> {
        let next = self.counter.checked_add(1).ok_or(())?;
        self.counter = next;
        generate_crypto_nonce()
    }

    /// Generates the next CSPRNG nonce. Fails closed with error if unavailable.
    pub fn next_nonce(&mut self) -> Result<[u8; 12], ()> {
        self.try_next_nonce()
    }
}

pub const MARKER_MAGIC: [u8; 4] = *b"IOMK";
pub const MARKER_VERSION: u16 = 1;
pub const MARKER_LEN: usize = 32;

/// On-disk marker identifying the active, authenticated two-slot journal partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotMarker {
    pub active_slot: u8, // b'A' or b'B'
    pub generation: u64,
    pub user_id: u32,
    pub record_len: u32,
    pub payload_crc32: u32,
}

impl SlotMarker {
    pub fn new(active_slot: u8, generation: u64, user_id: u32, record_len: u32, payload_crc32: u32) -> Self {
        Self {
            active_slot,
            generation,
            user_id,
            record_len,
            payload_crc32,
        }
    }

    pub fn serialize(&self, out: &mut [u8; 32]) {
        out[0..4].copy_from_slice(&MARKER_MAGIC);
        out[4..6].copy_from_slice(&MARKER_VERSION.to_le_bytes());
        out[6] = self.active_slot;
        out[7] = 0;
        out[8..16].copy_from_slice(&self.generation.to_le_bytes());
        out[16..20].copy_from_slice(&self.user_id.to_le_bytes());
        out[20..24].copy_from_slice(&self.record_len.to_le_bytes());
        out[24..28].copy_from_slice(&self.payload_crc32.to_le_bytes());
        let crc = crc32(&out[0..28]);
        out[28..32].copy_from_slice(&crc.to_le_bytes());
    }

    pub fn deserialize(buf: &[u8; 32]) -> Result<Self, ()> {
        if &buf[0..4] != &MARKER_MAGIC {
            return Err(());
        }
        let ver = u16::from_le_bytes([buf[4], buf[5]]);
        if ver != MARKER_VERSION {
            return Err(());
        }
        let want_crc = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]);
        if crc32(&buf[0..28]) != want_crc {
            return Err(());
        }
        let active_slot = buf[6];
        if active_slot != b'A' && active_slot != b'B' {
            return Err(());
        }
        let generation = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11],
            buf[12], buf[13], buf[14], buf[15],
        ]);
        let user_id = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
        let record_len = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);
        let payload_crc32 = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);

        Ok(Self {
            active_slot,
            generation,
            user_id,
            record_len,
            payload_crc32,
        })
    }
}

pub fn format_companion_user_path<'a>(uid: u32, suffix: &[u8], buf: &'a mut [u8; 64]) -> Result<&'a str, ()> {
    let prefix = b"/user/";
    let mut pos = 0;
    buf[pos..pos + prefix.len()].copy_from_slice(prefix);
    pos += prefix.len();

    let mut num_buf = [0u8; 10];
    let mut num = uid;
    let mut num_len = 0;
    if num == 0 {
        num_buf[0] = b'0';
        num_len = 1;
    } else {
        while num > 0 {
            num_buf[num_len] = b'0' + (num % 10) as u8;
            num /= 10;
            num_len += 1;
        }
        num_buf[..num_len].reverse();
    }

    if pos + num_len + suffix.len() > buf.len() {
        return Err(());
    }
    buf[pos..pos + num_len].copy_from_slice(&num_buf[..num_len]);
    pos += num_len;
    buf[pos..pos + suffix.len()].copy_from_slice(suffix);
    pos += suffix.len();

    core::str::from_utf8(&buf[..pos]).map_err(|_| ())
}

/// Builds the authoritative per-user companion memory path: `/user/{uid}/companion/state.bin`.
pub fn companion_user_storage_path<'a>(uid: u32, buf: &'a mut [u8; 64]) -> Result<&'a str, ()> {
    format_companion_user_path(uid, b"/companion/state.bin", buf)
}

pub fn companion_user_slot_a_path<'a>(uid: u32, buf: &'a mut [u8; 64]) -> Result<&'a str, ()> {
    format_companion_user_path(uid, b"/companion/state_a.bin", buf)
}

pub fn companion_user_slot_b_path<'a>(uid: u32, buf: &'a mut [u8; 64]) -> Result<&'a str, ()> {
    format_companion_user_path(uid, b"/companion/state_b.bin", buf)
}

pub fn companion_user_marker_path<'a>(uid: u32, buf: &'a mut [u8; 64]) -> Result<&'a str, ()> {
    format_companion_user_path(uid, b"/companion/state.marker", buf)
}

pub fn companion_user_gen_path<'a>(uid: u32, buf: &'a mut [u8; 64]) -> Result<&'a str, ()> {
    format_companion_user_path(uid, b"/companion/generation.meta", buf)
}

/// Maximum capacity of structured companion memory tables.
pub const MAX_PREFERENCES: usize = 32;
pub const MAX_CORRECTIONS: usize = 16;
pub const MAX_ROUTINES: usize = 16;
pub const MAX_INTENT_PATTERNS: usize = 16;
pub const MAX_TOOL_STATS: usize = 32;
pub const MAX_PLAN_STEPS: usize = 8;

/// Learning mode governing how the companion records user interactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LearningMode {
    /// Adaptive (Active): observes user corrections, preferences, and frequent routines.
    Adaptive = 0,
    /// ExplicitOnly (ReadOnly): uses permitted state; only records explicitly saved preferences/routines.
    ExplicitOnly = 1,
    /// Off (Disabled): completely ignores personal memory and disables personalization.
    Off = 2,
    /// Custom: fine-grained per-source learning controls.
    Custom = 3,
}

impl Default for LearningMode {
    fn default() -> Self {
        Self::Adaptive
    }
}

impl LearningMode {
    #[allow(non_upper_case_globals)]
    pub const Active: Self = Self::Adaptive;
    #[allow(non_upper_case_globals)]
    pub const ReadOnly: Self = Self::ExplicitOnly;
    #[allow(non_upper_case_globals)]
    pub const Disabled: Self = Self::Off;

    pub const fn from_u8(val: u8) -> Self {
        match val {
            1 => Self::ExplicitOnly,
            2 => Self::Off,
            3 => Self::Custom,
            _ => Self::Adaptive,
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Adaptive => "Active",
            Self::ExplicitOnly => "Read Only",
            Self::Off => "Disabled",
            Self::Custom => "Custom",
        }
    }

    pub const fn consumer_label(&self) -> &'static str {
        match self {
            Self::Adaptive => "Adaptive",
            Self::ExplicitOnly => "Explicit only",
            Self::Off => "Off",
            Self::Custom => "Custom",
        }
    }
}

/// Category of personal preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PreferenceCategory {
    Theme = 0,
    Audio = 1,
    Display = 2,
    Model = 3,
    Search = 4,
    Apps = 5,
    Custom = 6,
}

impl PreferenceCategory {
    pub const fn from_u8(val: u8) -> Self {
        match val {
            0 => Self::Theme,
            1 => Self::Audio,
            2 => Self::Display,
            3 => Self::Model,
            4 => Self::Search,
            5 => Self::Apps,
            _ => Self::Custom,
        }
    }
}

/// Memory provenance hierarchy ensuring model inference alone is never persisted to durable storage.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MemoryProvenance {
    ModelInference = 0,         // Transient only: NEVER committed to durable storage!
    HeuristicInference = 1,     // Heuristic inference, low confidence / legacy conservative default
    SingleObservation = 2,      // Single observation, low confidence
    RepeatedBehavior = 3,       // Empirical observation (count >= 3)
    ApprovedRoutine = 4,        // User approved suggestion
    ExplicitCorrection = 5,     // User overturned an action
    ExplicitUserInstruction = 6,// Highest priority, immune to automatic eviction
}

impl Default for MemoryProvenance {
    fn default() -> Self {
        Self::ExplicitUserInstruction
    }
}

impl MemoryProvenance {
    pub const fn from_u8(val: u8) -> Self {
        match val {
            0 => Self::ModelInference,
            1 => Self::HeuristicInference,
            2 => Self::SingleObservation,
            3 => Self::RepeatedBehavior,
            4 => Self::ApprovedRoutine,
            5 => Self::ExplicitCorrection,
            6 => Self::ExplicitUserInstruction,
            _ => Self::HeuristicInference,
        }
    }
}

/// A structured preference record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreferenceRecord {
    pub category: PreferenceCategory,
    pub key: [u8; 32],
    pub key_len: u8,
    pub value: [u8; 64],
    pub value_len: u8,
    pub confidence: u8,
    pub updated_at: u64,
    pub provenance: MemoryProvenance,
}

impl Default for PreferenceRecord {
    fn default() -> Self {
        Self {
            category: PreferenceCategory::Custom,
            key: [0u8; 32],
            key_len: 0,
            value: [0u8; 64],
            value_len: 0,
            confidence: 0,
            updated_at: 0,
            provenance: MemoryProvenance::ExplicitUserInstruction,
        }
    }
}

impl PreferenceRecord {
    pub fn new(cat: PreferenceCategory, key: &[u8], val: &[u8], confidence: u8, now: u64) -> Self {
        Self::with_provenance(cat, key, val, confidence, now, MemoryProvenance::ExplicitUserInstruction)
    }

    pub fn with_provenance(
        cat: PreferenceCategory,
        key: &[u8],
        val: &[u8],
        confidence: u8,
        now: u64,
        provenance: MemoryProvenance,
    ) -> Self {
        let mut rec = Self {
            category: cat,
            key: [0u8; 32],
            key_len: key.len().min(32) as u8,
            value: [0u8; 64],
            value_len: val.len().min(64) as u8,
            confidence: confidence.min(100),
            updated_at: now,
            provenance,
        };
        rec.key[..rec.key_len as usize].copy_from_slice(&key[..rec.key_len as usize]);
        rec.value[..rec.value_len as usize].copy_from_slice(&val[..rec.value_len as usize]);
        rec
    }

    pub fn key_str(&self) -> &str {
        core::str::from_utf8(&self.key[..self.key_len as usize]).unwrap_or("")
    }

    pub fn value_str(&self) -> &str {
        core::str::from_utf8(&self.value[..self.value_len as usize]).unwrap_or("")
    }
}

/// A user correction record capturing when the user overturned or amended a suggestion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserCorrection {
    pub query: [u8; 64],
    pub query_len: u8,
    pub system_action: [u8; 64],
    pub action_len: u8,
    pub user_fix: [u8; 64],
    pub fix_len: u8,
    pub timestamp: u64,
    pub provenance: MemoryProvenance,
}

impl Default for UserCorrection {
    fn default() -> Self {
        Self {
            query: [0u8; 64],
            query_len: 0,
            system_action: [0u8; 64],
            action_len: 0,
            user_fix: [0u8; 64],
            fix_len: 0,
            timestamp: 0,
            provenance: MemoryProvenance::ExplicitCorrection,
        }
    }
}

impl UserCorrection {
    pub fn new(query: &[u8], action: &[u8], fix: &[u8], now: u64) -> Self {
        Self::with_provenance(query, action, fix, now, MemoryProvenance::ExplicitCorrection)
    }

    pub fn with_provenance(
        query: &[u8],
        action: &[u8],
        fix: &[u8],
        now: u64,
        provenance: MemoryProvenance,
    ) -> Self {
        let mut rec = Self {
            query: [0u8; 64],
            query_len: query.len().min(64) as u8,
            system_action: [0u8; 64],
            action_len: action.len().min(64) as u8,
            user_fix: [0u8; 64],
            fix_len: fix.len().min(64) as u8,
            timestamp: now,
            provenance,
        };
        rec.query[..rec.query_len as usize].copy_from_slice(&query[..rec.query_len as usize]);
        rec.system_action[..rec.action_len as usize].copy_from_slice(&action[..rec.action_len as usize]);
        rec.user_fix[..rec.fix_len as usize].copy_from_slice(&fix[..rec.fix_len as usize]);
        rec
    }
}

/// A recurring routine pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutineRecord {
    pub trigger_name: [u8; 32],
    pub trigger_len: u8,
    pub action: [u8; 64],
    pub action_len: u8,
    pub count: u32,
    pub last_executed: u64,
    pub provenance: MemoryProvenance,
}

impl Default for RoutineRecord {
    fn default() -> Self {
        Self {
            trigger_name: [0u8; 32],
            trigger_len: 0,
            action: [0u8; 64],
            action_len: 0,
            count: 0,
            last_executed: 0,
            provenance: MemoryProvenance::ApprovedRoutine,
        }
    }
}

impl RoutineRecord {
    pub fn new(trigger: &[u8], action: &[u8], count: u32, now: u64) -> Self {
        Self::with_provenance(trigger, action, count, now, MemoryProvenance::ApprovedRoutine)
    }

    pub fn with_provenance(
        trigger: &[u8],
        action: &[u8],
        count: u32,
        now: u64,
        provenance: MemoryProvenance,
    ) -> Self {
        let mut rec = Self {
            trigger_name: [0u8; 32],
            trigger_len: trigger.len().min(32) as u8,
            action: [0u8; 64],
            action_len: action.len().min(64) as u8,
            count,
            last_executed: now,
            provenance,
        };
        rec.trigger_name[..rec.trigger_len as usize].copy_from_slice(&trigger[..rec.trigger_len as usize]);
        rec.action[..rec.action_len as usize].copy_from_slice(&action[..rec.action_len as usize]);
        rec
    }
}

/// An intent match pattern mapped to an AppMCP tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntentPattern {
    pub pattern: [u8; 48],
    pub pattern_len: u8,
    pub tool_id: u32,
    pub confidence: u8,
    pub provenance: MemoryProvenance,
}

impl Default for IntentPattern {
    fn default() -> Self {
        Self {
            pattern: [0u8; 48],
            pattern_len: 0,
            tool_id: 0,
            confidence: 0,
            provenance: MemoryProvenance::RepeatedBehavior,
        }
    }
}

impl IntentPattern {
    pub fn new(pattern: &[u8], tool_id: u32, confidence: u8) -> Self {
        Self::with_provenance(pattern, tool_id, confidence, MemoryProvenance::RepeatedBehavior)
    }

    pub fn with_provenance(
        pattern: &[u8],
        tool_id: u32,
        confidence: u8,
        provenance: MemoryProvenance,
    ) -> Self {
        let mut pat = [0u8; 48];
        let plen = pattern.len().min(48);
        pat[..plen].copy_from_slice(&pattern[..plen]);
        Self {
            pattern: pat,
            pattern_len: plen as u8,
            tool_id,
            confidence: confidence.min(100),
            provenance,
        }
    }
}

/// Statistics on tool execution success and failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolSuccessRecord {
    pub tool_id: u32,
    pub invocations: u32,
    pub successes: u32,
    pub failures: u32,
    pub last_failure_code: i32,
    pub provenance: MemoryProvenance,
}

impl Default for ToolSuccessRecord {
    fn default() -> Self {
        Self {
            tool_id: 0,
            invocations: 0,
            successes: 0,
            failures: 0,
            last_failure_code: 0,
            provenance: MemoryProvenance::RepeatedBehavior,
        }
    }
}

impl ToolSuccessRecord {
    pub fn new(tool_id: u32, invocations: u32, successes: u32, failures: u32, last_failure_code: i32) -> Self {
        Self::with_provenance(tool_id, invocations, successes, failures, last_failure_code, MemoryProvenance::RepeatedBehavior)
    }

    pub fn with_provenance(
        tool_id: u32,
        invocations: u32,
        successes: u32,
        failures: u32,
        last_failure_code: i32,
        provenance: MemoryProvenance,
    ) -> Self {
        Self {
            tool_id,
            invocations,
            successes,
            failures,
            last_failure_code,
            provenance,
        }
    }
}

/// Execution status of an interactive plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PlanStatus {
    Proposed = 0,
    AwaitingConsent = 1,
    Running = 2,
    Completed = 3,
    Failed = 4,
    Cancelled = 5,
}

impl PlanStatus {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Proposed => "Proposed",
            Self::AwaitingConsent => "Awaiting Consent",
            Self::Running => "Running",
            Self::Completed => "Completed",
            Self::Failed => "Failed",
            Self::Cancelled => "Cancelled",
        }
    }
}

/// Execution status of a single step within a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StepStatus {
    Pending = 0,
    AwaitingConsent = 1,
    Executing = 2,
    Succeeded = 3,
    Failed = 4,
    Skipped = 5,
}

/// A single discrete step in an execution plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanStep {
    pub tool_id: u32,
    pub risk_class: ToolRiskClass,
    pub consent_class: ToolConsentClass,
    pub status: StepStatus,
    pub args: [u8; 64],
    pub args_len: u8,
}

impl Default for PlanStep {
    fn default() -> Self {
        Self {
            tool_id: 0,
            risk_class: ToolRiskClass::Observe,
            consent_class: ToolConsentClass::AlwaysAsk,
            status: StepStatus::Pending,
            args: [0u8; 64],
            args_len: 0,
        }
    }
}

impl PlanStep {
    pub fn args_bytes(&self) -> &[u8] {
        &self.args[..self.args_len as usize]
    }

    pub fn args_str(&self) -> &str {
        core::str::from_utf8(self.args_bytes()).unwrap_or("")
    }

    pub fn args_crc(&self) -> u32 {
        crc32(self.args_bytes())
    }

    /// Computes the 32-byte cryptographic SHA-256 digest of step arguments
    /// for tamper-proof invocation consent verification.
    pub fn args_digest(&self) -> [u8; 32] {
        crate::crypto::Sha256::digest(self.args_bytes())
    }
}

/// An interactive multi-step execution plan subject to user consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionPlan {
    pub id: u64,
    pub status: PlanStatus,
    pub steps: [PlanStep; MAX_PLAN_STEPS],
    pub step_count: usize,
    pub current_step: usize,
    pub user_consent_granted: bool,
    pub generation: u64,
}

impl Default for ExecutionPlan {
    fn default() -> Self {
        Self {
            id: 0,
            status: PlanStatus::Proposed,
            steps: [PlanStep::default(); MAX_PLAN_STEPS],
            step_count: 0,
            current_step: 0,
            user_consent_granted: false,
            generation: 0,
        }
    }
}

impl ExecutionPlan {
    pub fn new(id: u64) -> Self {
        Self {
            id,
            status: PlanStatus::Proposed,
            steps: [PlanStep::default(); MAX_PLAN_STEPS],
            step_count: 0,
            current_step: 0,
            user_consent_granted: false,
            generation: 0,
        }
    }

    pub fn new_with_gen(id: u64, generation: u64) -> Self {
        Self {
            id,
            status: PlanStatus::Proposed,
            steps: [PlanStep::default(); MAX_PLAN_STEPS],
            step_count: 0,
            current_step: 0,
            user_consent_granted: false,
            generation,
        }
    }

    pub fn add_step(
        &mut self,
        tool_id: u32,
        risk: ToolRiskClass,
        consent: ToolConsentClass,
        args: &[u8],
    ) -> bool {
        if self.step_count >= MAX_PLAN_STEPS || args.len() > 64 {
            return false;
        }
        let mut step = PlanStep {
            tool_id,
            risk_class: risk,
            consent_class: consent,
            status: StepStatus::Pending,
            args: [0u8; 64],
            args_len: args.len() as u8,
        };
        step.args[..step.args_len as usize].copy_from_slice(&args[..step.args_len as usize]);
        self.steps[self.step_count] = step;
        self.step_count += 1;
        true
    }

    pub fn requires_user_consent(&self) -> bool {
        for i in 0..self.step_count {
            match self.steps[i].consent_class {
                ToolConsentClass::AlwaysAsk | ToolConsentClass::AllowOnce => return true,
                ToolConsentClass::NeverAllow => return true,
                _ => {}
            }
            if matches!(self.steps[i].risk_class, ToolRiskClass::SecuritySensitive | ToolRiskClass::PersonalMutation) {
                return true;
            }
        }
        false
    }

    pub fn advance_step(&mut self, success: bool) -> PlanStatus {
        if self.current_step >= self.step_count {
            self.status = PlanStatus::Completed;
            return self.status;
        }

        if !success {
            self.steps[self.current_step].status = StepStatus::Failed;
            self.status = PlanStatus::Failed;
            return self.status;
        }

        self.steps[self.current_step].status = StepStatus::Succeeded;
        self.current_step += 1;

        if self.current_step >= self.step_count {
            self.status = PlanStatus::Completed;
        } else {
            self.status = PlanStatus::Running;
        }
        self.status
    }

    pub fn cancel(&mut self) {
        self.status = PlanStatus::Cancelled;
        if self.current_step < self.step_count {
            self.steps[self.current_step].status = StepStatus::Skipped;
        }
    }
}

pub const REC_TAG_PREFERENCE: u8 = 0x01;
pub const REC_TAG_CORRECTION: u8 = 0x02;
pub const REC_TAG_ROUTINE: u8    = 0x03;
pub const REC_TAG_PATTERN: u8    = 0x04;
pub const REC_TAG_TOOL_STAT: u8  = 0x05;

/// Standard IEEE 802.3 CRC-32 for binary header validation.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Primary companion state managing memory, privacy settings, lock sanitation, and plans.
pub struct CompanionState {
    pub preferences: [PreferenceRecord; MAX_PREFERENCES],
    pub pref_count: usize,
    pub corrections: [UserCorrection; MAX_CORRECTIONS],
    pub corr_count: usize,
    pub routines: [RoutineRecord; MAX_ROUTINES],
    pub routine_count: usize,
    pub patterns: [IntentPattern; MAX_INTENT_PATTERNS],
    pub pattern_count: usize,
    pub tool_stats: [ToolSuccessRecord; MAX_TOOL_STATS],
    pub tool_stat_count: usize,
    pub active_plan: Option<ExecutionPlan>,
    pub learning_mode: LearningMode,
    pub is_private_session: bool,
    pub is_locked: bool,
    pub user_id: u32,
    pub generation: u64,
}

impl Default for CompanionState {
    fn default() -> Self {
        Self::new()
    }
}

impl CompanionState {
    pub const fn new() -> Self {
        Self {
            preferences: [PreferenceRecord {
                category: PreferenceCategory::Custom,
                key: [0u8; 32],
                key_len: 0,
                value: [0u8; 64],
                value_len: 0,
                confidence: 0,
                updated_at: 0,
                provenance: MemoryProvenance::ExplicitUserInstruction,
            }; MAX_PREFERENCES],
            pref_count: 0,
            corrections: [UserCorrection {
                query: [0u8; 64],
                query_len: 0,
                system_action: [0u8; 64],
                action_len: 0,
                user_fix: [0u8; 64],
                fix_len: 0,
                timestamp: 0,
                provenance: MemoryProvenance::ExplicitCorrection,
            }; MAX_CORRECTIONS],
            corr_count: 0,
            routines: [RoutineRecord {
                trigger_name: [0u8; 32],
                trigger_len: 0,
                action: [0u8; 64],
                action_len: 0,
                count: 0,
                last_executed: 0,
                provenance: MemoryProvenance::ApprovedRoutine,
            }; MAX_ROUTINES],
            routine_count: 0,
            patterns: [IntentPattern {
                pattern: [0u8; 48],
                pattern_len: 0,
                tool_id: 0,
                confidence: 0,
                provenance: MemoryProvenance::RepeatedBehavior,
            }; MAX_INTENT_PATTERNS],
            pattern_count: 0,
            tool_stats: [ToolSuccessRecord {
                tool_id: 0,
                invocations: 0,
                successes: 0,
                failures: 0,
                last_failure_code: 0,
                provenance: MemoryProvenance::RepeatedBehavior,
            }; MAX_TOOL_STATS],
            tool_stat_count: 0,
            active_plan: None,
            learning_mode: LearningMode::Adaptive,
            is_private_session: false,
            is_locked: false,
            user_id: 1000,
            generation: 1,
        }
    }

    /// Sets the lock state. When locked, in-memory plaintexts are wiped to prevent leak.
    pub fn set_locked(&mut self, locked: bool) {
        self.is_locked = locked;
        if locked {
            self.wipe_in_memory_plaintext();
        }
    }

    /// Wipes in-memory plaintexts using volatile writes to prevent compiler dead-code elimination.
    pub fn wipe_in_memory_plaintext(&mut self) {
        for pref in self.preferences.iter_mut() {
            secure_zero(&mut pref.key);
            secure_zero(&mut pref.value);
            pref.key_len = 0;
            pref.value_len = 0;
            pref.confidence = 0;
            pref.updated_at = 0;
        }
        self.pref_count = 0;

        for corr in self.corrections.iter_mut() {
            secure_zero(&mut corr.query);
            secure_zero(&mut corr.system_action);
            secure_zero(&mut corr.user_fix);
            corr.query_len = 0;
            corr.action_len = 0;
            corr.fix_len = 0;
            corr.timestamp = 0;
        }
        self.corr_count = 0;

        for routine in self.routines.iter_mut() {
            secure_zero(&mut routine.trigger_name);
            secure_zero(&mut routine.action);
            routine.trigger_len = 0;
            routine.action_len = 0;
            routine.count = 0;
            routine.last_executed = 0;
        }
        self.routine_count = 0;

        for pat in self.patterns.iter_mut() {
            secure_zero(&mut pat.pattern);
            pat.pattern_len = 0;
            pat.tool_id = 0;
            pat.confidence = 0;
        }
        self.pattern_count = 0;

        for stat in self.tool_stats.iter_mut() {
            stat.tool_id = 0;
            stat.invocations = 0;
            stat.successes = 0;
            stat.failures = 0;
            stat.last_failure_code = 0;
        }
        self.tool_stat_count = 0;

        if let Some(ref mut plan) = self.active_plan {
            for step in plan.steps.iter_mut() {
                secure_zero(&mut step.args);
                step.args_len = 0;
            }
        }
        self.active_plan = None;
    }

    pub fn set_learning_mode(&mut self, mode: LearningMode) {
        self.learning_mode = mode;
    }

    pub fn set_private_session(&mut self, private: bool) {
        self.is_private_session = private;
    }

    pub fn clear_memory(&mut self) {
        self.wipe_in_memory_plaintext();
    }

    /// Evicts the lowest priority item across CompanionState when storage budget or capacity is reached.
    ///
    /// CAPACITY EVICTION HIERARCHY (Hardest to evict -> easiest to evict):
    /// 1. Explicit persistent preferences (confidence >= 80) - protected, never evicted here
    /// 2. Explicit corrections (`corrections`)
    /// 3. Approved routines (`routines`)
    /// 4. Adaptive preferences (confidence < 80)
    /// 5. Intent patterns (`patterns`)
    /// 6. Tool statistics (`tool_stats`)
    pub fn evict_lowest_priority(&mut self) -> bool {
        // 1. Tool statistics (oldest/least active)
        if self.tool_stat_count > 0 {
            let mut min_idx = 0;
            let mut min_inv = self.tool_stats[0].invocations;
            for i in 1..self.tool_stat_count {
                if self.tool_stats[i].invocations < min_inv {
                    min_inv = self.tool_stats[i].invocations;
                    min_idx = i;
                }
            }
            for i in min_idx..self.tool_stat_count - 1 {
                self.tool_stats[i] = self.tool_stats[i + 1];
            }
            self.tool_stat_count -= 1;
            return true;
        }

        // 2. Intent patterns (lowest confidence)
        if self.pattern_count > 0 {
            let mut min_idx = 0;
            let mut min_conf = self.patterns[0].confidence;
            for i in 1..self.pattern_count {
                if self.patterns[i].confidence < min_conf {
                    min_conf = self.patterns[i].confidence;
                    min_idx = i;
                }
            }
            for i in min_idx..self.pattern_count - 1 {
                self.patterns[i] = self.patterns[i + 1];
            }
            self.pattern_count -= 1;
            return true;
        }

        // 3. Adaptive preferences (low confidence < 80)
        if self.pref_count > 0 {
            let mut min_idx = None;
            let mut min_conf = 80u8;
            for i in 0..self.pref_count {
                if self.preferences[i].confidence < min_conf {
                    min_conf = self.preferences[i].confidence;
                    min_idx = Some(i);
                }
            }
            if let Some(idx) = min_idx {
                for i in idx..self.pref_count - 1 {
                    self.preferences[i] = self.preferences[i + 1];
                }
                self.pref_count -= 1;
                return true;
            }
        }

        // 4. Routines (lowest execution count)
        if self.routine_count > 0 {
            let mut min_idx = 0;
            let mut min_cnt = self.routines[0].count;
            for i in 1..self.routine_count {
                if self.routines[i].count < min_cnt {
                    min_cnt = self.routines[i].count;
                    min_idx = i;
                }
            }
            for i in min_idx..self.routine_count - 1 {
                self.routines[i] = self.routines[i + 1];
            }
            self.routine_count -= 1;
            return true;
        }

        // 5. Corrections (oldest timestamp)
        if self.corr_count > 0 {
            let mut min_idx = 0;
            let mut min_ts = self.corrections[0].timestamp;
            for i in 1..self.corr_count {
                if self.corrections[i].timestamp < min_ts {
                    min_ts = self.corrections[i].timestamp;
                    min_idx = i;
                }
            }
            for i in min_idx..self.corr_count - 1 {
                self.corrections[i] = self.corrections[i + 1];
            }
            self.corr_count -= 1;
            return true;
        }

        false
    }

    pub fn add_preference(
        &mut self,
        category: PreferenceCategory,
        key: &[u8],
        val: &[u8],
        confidence: u8,
        now: u64,
    ) -> bool {
        self.add_preference_with_provenance(
            category,
            key,
            val,
            confidence,
            now,
            MemoryProvenance::ExplicitUserInstruction,
        )
    }

    pub fn add_preference_with_provenance(
        &mut self,
        category: PreferenceCategory,
        key: &[u8],
        val: &[u8],
        confidence: u8,
        now: u64,
        provenance: MemoryProvenance,
    ) -> bool {
        if self.is_locked || self.is_private_session || self.learning_mode == LearningMode::Off {
            return false;
        }

        // Update if existing key matches
        for i in 0..self.pref_count {
            if self.preferences[i].category == category
                && &self.preferences[i].key[..self.preferences[i].key_len as usize] == key
            {
                let vlen = val.len().min(64);
                self.preferences[i].value[..vlen].copy_from_slice(&val[..vlen]);
                self.preferences[i].value_len = vlen as u8;
                self.preferences[i].confidence = confidence.min(100);
                self.preferences[i].updated_at = now;
                self.preferences[i].provenance = provenance;
                return true;
            }
        }

        if self.pref_count >= MAX_PREFERENCES {
            // Find lowest confidence adaptive preference (< 80) to evict
            let mut min_idx = None;
            let mut min_conf = 80u8;
            for i in 0..self.pref_count {
                if self.preferences[i].confidence < min_conf {
                    min_conf = self.preferences[i].confidence;
                    min_idx = Some(i);
                }
            }
            if let Some(idx) = min_idx {
                for i in idx..self.pref_count - 1 {
                    self.preferences[i] = self.preferences[i + 1];
                }
                self.pref_count -= 1;
            } else {
                // All preferences are explicit/high-confidence; cannot evict
                return false;
            }
        }

        self.preferences[self.pref_count] =
            PreferenceRecord::with_provenance(category, key, val, confidence, now, provenance);
        self.pref_count += 1;
        true
    }

    pub fn get_preference(&self, category: PreferenceCategory, key: &[u8]) -> Option<&PreferenceRecord> {
        if self.is_locked || self.learning_mode == LearningMode::Off {
            return None;
        }
        for i in 0..self.pref_count {
            if self.preferences[i].category == category
                && &self.preferences[i].key[..self.preferences[i].key_len as usize] == key
            {
                return Some(&self.preferences[i]);
            }
        }
        None
    }

    pub fn add_correction(&mut self, query: &[u8], action: &[u8], fix: &[u8], now: u64) -> bool {
        if self.is_locked || self.is_private_session || self.learning_mode != LearningMode::Adaptive {
            return false;
        }
        self.add_correction_with_provenance(query, action, fix, now, MemoryProvenance::ExplicitCorrection)
    }

    pub fn add_correction_with_provenance(
        &mut self,
        query: &[u8],
        action: &[u8],
        fix: &[u8],
        now: u64,
        provenance: MemoryProvenance,
    ) -> bool {
        if self.is_locked || self.is_private_session || self.learning_mode != LearningMode::Adaptive {
            return false;
        }
        if self.corr_count < MAX_CORRECTIONS || self.evict_lowest_priority() {
            self.corrections[self.corr_count] = UserCorrection::with_provenance(query, action, fix, now, provenance);
            self.corr_count += 1;
            true
        } else {
            // Overwrite oldest
            self.corrections[0] = UserCorrection::with_provenance(query, action, fix, now, provenance);
            true
        }
    }

    pub fn record_routine(&mut self, trigger: &[u8], action: &[u8], now: u64) -> bool {
        self.record_routine_with_provenance(trigger, action, now, MemoryProvenance::ApprovedRoutine)
    }

    pub fn record_routine_with_provenance(
        &mut self,
        trigger: &[u8],
        action: &[u8],
        now: u64,
        provenance: MemoryProvenance,
    ) -> bool {
        if self.is_locked || self.is_private_session || self.learning_mode != LearningMode::Adaptive {
            return false;
        }
        for i in 0..self.routine_count {
            if &self.routines[i].trigger_name[..self.routines[i].trigger_len as usize] == trigger
                && &self.routines[i].action[..self.routines[i].action_len as usize] == action
            {
                self.routines[i].count = self.routines[i].count.saturating_add(1);
                self.routines[i].last_executed = now;
                self.routines[i].provenance = provenance;
                return true;
            }
        }
        if self.routine_count < MAX_ROUTINES {
            let r = RoutineRecord::with_provenance(trigger, action, 1, now, provenance);
            self.routines[self.routine_count] = r;
            self.routine_count += 1;
            true
        } else {
            // Overwrite routine with lowest execution count
            let mut min_idx = 0;
            let mut min_cnt = self.routines[0].count;
            for i in 1..self.routine_count {
                if self.routines[i].count < min_cnt {
                    min_cnt = self.routines[i].count;
                    min_idx = i;
                }
            }
            let r = RoutineRecord::with_provenance(trigger, action, 1, now, provenance);
            self.routines[min_idx] = r;
            true
        }
    }

    pub fn record_tool_result(&mut self, tool_id: u32, success: bool, err_code: i32) {
        self.record_tool_result_with_provenance(tool_id, success, err_code, MemoryProvenance::RepeatedBehavior);
    }

    pub fn record_tool_result_with_provenance(
        &mut self,
        tool_id: u32,
        success: bool,
        err_code: i32,
        provenance: MemoryProvenance,
    ) {
        if self.is_locked || self.is_private_session || self.learning_mode != LearningMode::Adaptive {
            return;
        }
        for i in 0..self.tool_stat_count {
            if self.tool_stats[i].tool_id == tool_id {
                self.tool_stats[i].invocations = self.tool_stats[i].invocations.saturating_add(1);
                if success {
                    self.tool_stats[i].successes = self.tool_stats[i].successes.saturating_add(1);
                } else {
                    self.tool_stats[i].failures = self.tool_stats[i].failures.saturating_add(1);
                    self.tool_stats[i].last_failure_code = err_code;
                }
                self.tool_stats[i].provenance = provenance;
                return;
            }
        }
        if self.tool_stat_count < MAX_TOOL_STATS {
            self.tool_stats[self.tool_stat_count] = ToolSuccessRecord::with_provenance(
                tool_id,
                1,
                if success { 1 } else { 0 },
                if success { 0 } else { 1 },
                err_code,
                provenance,
            );
            self.tool_stat_count += 1;
        } else {
            let mut min_idx = 0;
            let mut min_inv = self.tool_stats[0].invocations;
            for i in 1..self.tool_stat_count {
                if self.tool_stats[i].invocations < min_inv {
                    min_inv = self.tool_stats[i].invocations;
                    min_idx = i;
                }
            }
            self.tool_stats[min_idx] = ToolSuccessRecord::with_provenance(
                tool_id,
                1,
                if success { 1 } else { 0 },
                if success { 0 } else { 1 },
                err_code,
                provenance,
            );
        }
    }

    pub fn record_intent_pattern(&mut self, pattern: &[u8], tool_id: u32, confidence: u8) -> bool {
        self.record_intent_pattern_with_provenance(pattern, tool_id, confidence, MemoryProvenance::RepeatedBehavior)
    }

    pub fn record_intent_pattern_with_provenance(
        &mut self,
        pattern: &[u8],
        tool_id: u32,
        confidence: u8,
        provenance: MemoryProvenance,
    ) -> bool {
        if self.is_locked || self.is_private_session || self.learning_mode != LearningMode::Adaptive {
            return false;
        }
        if self.pattern_count < MAX_INTENT_PATTERNS {
            self.patterns[self.pattern_count] = IntentPattern::with_provenance(pattern, tool_id, confidence, provenance);
            self.pattern_count += 1;
            true
        } else {
            // Overwrite pattern with lowest confidence
            let mut min_idx = 0;
            let mut min_conf = self.patterns[0].confidence;
            for i in 1..self.pattern_count {
                if self.patterns[i].confidence < min_conf {
                    min_conf = self.patterns[i].confidence;
                    min_idx = i;
                }
            }
            self.patterns[min_idx] = IntentPattern::with_provenance(pattern, tool_id, confidence, provenance);
            true
        }
    }

    /// Serializes and encrypts state with ChaCha20Poly1305.
    /// Wire format:
    /// [0..4]: COMPANION_FORMAT_MAGIC ("IOCM")
    /// [4..6]: COMPANION_FORMAT_VERSION (1)
    /// [6..14]: generation (u64 LE)
    /// [14..18]: user_binding (u32 LE)
    /// \[18]: LearningMode
    /// \[19]: privacy_flags
    /// [20..22]: record_count (u16 LE)
    /// [22..24]: record_type_mask (u16 LE)
    /// [24..28]: record_length (u32 LE)
    /// [28..32]: cipher_metadata (0x0001 = ChaCha20Poly1305)
    /// [32..44]: 12-byte Nonce
    /// [44..60]: 16-byte Poly1305 Tag
    /// [60..64]: CRC32 of bytes 0..60
    /// [64..64+N]: Encrypted records payload
    pub fn serialize_encrypted(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        out_buf: &mut [u8],
    ) -> Result<usize, ()> {
        if self.is_private_session {
            // Private session policy: NO records persisted to disk
            return Err(());
        }
        if key == &[0u8; 32] || nonce == &[0u8; 12] {
            // Refuse unauthenticated or zero key / zero nonce
            return Err(());
        }
        if self.learning_mode == LearningMode::Off {
            // Companion learning disabled: no learned state persisted
            return Ok(0);
        }

        let hdr_len = COMPANION_HEADER_SIZE;
        if out_buf.len() < hdr_len + 16 {
            return Err(());
        }

        // Pack plaintext records into scratch buffer
        let mut scratch = [0u8; 4096];
        let (pt_len, total_records, record_type_mask) = self.pack_records(&mut scratch);

        if hdr_len + pt_len + 16 > out_buf.len() {
            return Err(());
        }

        // Header construction (64 bytes)
        out_buf[0..4].copy_from_slice(&COMPANION_FORMAT_MAGIC);
        out_buf[4..6].copy_from_slice(&COMPANION_FORMAT_VERSION.to_le_bytes());
        out_buf[6..14].copy_from_slice(&self.generation.to_le_bytes());
        out_buf[14..18].copy_from_slice(&self.user_id.to_le_bytes());
        out_buf[18] = self.learning_mode as u8;
        let mut priv_flags = 0u8;
        if self.is_private_session { priv_flags |= 1 << 0; }
        if self.is_locked { priv_flags |= 1 << 1; }
        out_buf[19] = priv_flags;
        out_buf[20..22].copy_from_slice(&total_records.to_le_bytes());
        out_buf[22..24].copy_from_slice(&record_type_mask.to_le_bytes());
        out_buf[24..28].copy_from_slice(&(pt_len as u32).to_le_bytes());
        out_buf[28..32].copy_from_slice(&CIPHER_CHACHA20_POLY1305.to_le_bytes());
        out_buf[32..44].copy_from_slice(nonce);

        // Encrypt scratch plaintext into out_buf[64..64+pt_len]
        let mut tag = [0u8; 16];
        let (header_part, rest) = out_buf.split_at_mut(hdr_len);
        let (ct_part, _tag_part) = rest.split_at_mut(pt_len);
        ChaCha20Poly1305::encrypt(
            key,
            nonce,
            &header_part[..44], // authenticated additional data: header bytes 0..44
            &scratch[..pt_len],
            ct_part,
            &mut tag,
        );
        header_part[44..60].copy_from_slice(&tag);

        // Calculate CRC32 of header bytes 0..60
        let crc = crc32(&header_part[..60]);
        header_part[60..64].copy_from_slice(&crc.to_le_bytes());

        // Zeroize scratch buffer
        secure_zero(&mut scratch[..pt_len]);

        Ok(hdr_len + pt_len)
    }

    /// Serializes and encrypts state via opaque `KeyHandle` custody in `keystored`.
    ///
    /// Raw cryptographic keys never enter this process.
    pub fn serialize_encrypted_with_handle(
        &self,
        handle: crate::keystore::KeyHandle,
        nonce: &[u8; 12],
        out_buf: &mut [u8],
        keystored_task: u64,
    ) -> Result<usize, ()> {
        if self.is_private_session {
            return Err(());
        }
        if nonce == &[0u8; 12] {
            return Err(());
        }
        if self.learning_mode == LearningMode::Off {
            return Ok(0);
        }

        let hdr_len = COMPANION_HEADER_SIZE;
        if out_buf.len() < hdr_len + 16 {
            return Err(());
        }

        let mut scratch = [0u8; 1024];
        let (pt_len, total_records, record_type_mask) = self.pack_records(&mut scratch);
        if hdr_len + pt_len + 16 > out_buf.len() {
            return Err(());
        }

        // Header construction (64 bytes)
        out_buf[0..4].copy_from_slice(&COMPANION_FORMAT_MAGIC);
        out_buf[4..6].copy_from_slice(&COMPANION_FORMAT_VERSION.to_le_bytes());
        out_buf[6..14].copy_from_slice(&self.generation.to_le_bytes());
        out_buf[14..18].copy_from_slice(&self.user_id.to_le_bytes());
        out_buf[18] = self.learning_mode as u8;
        let mut priv_flags = 0u8;
        if self.is_private_session { priv_flags |= 1 << 0; }
        if self.is_locked { priv_flags |= 1 << 1; }
        out_buf[19] = priv_flags;
        out_buf[20..22].copy_from_slice(&total_records.to_le_bytes());
        out_buf[22..24].copy_from_slice(&record_type_mask.to_le_bytes());
        out_buf[24..28].copy_from_slice(&(pt_len as u32).to_le_bytes());
        out_buf[28..32].copy_from_slice(&CIPHER_CHACHA20_POLY1305.to_le_bytes());
        out_buf[32..44].copy_from_slice(nonce);

        // Encrypt scratch plaintext into out_buf[64..64+pt_len] via keystored
        let (header_part, rest) = out_buf.split_at_mut(hdr_len);
        let (ct_part, _tag_part) = rest.split_at_mut(pt_len);
        let result = crate::keystore::keystore_encrypt(
            keystored_task, handle, nonce, &header_part[..44],
            &scratch[..pt_len], ct_part,
        );
        secure_zero(&mut scratch);
        let tag = result.map_err(|_| ())?;
        header_part[44..60].copy_from_slice(&tag);

        let crc = crc32(&header_part[..60]);
        header_part[60..64].copy_from_slice(&crc.to_le_bytes());

        secure_zero(&mut scratch[..pt_len]);
        Ok(hdr_len + pt_len)
    }

    /// Decrypts and deserializes state using ChaCha20Poly1305.
    pub fn deserialize_encrypted(
        &mut self,
        key: &[u8; 32],
        in_buf: &[u8],
    ) -> Result<(), ()> {
        self.deserialize_encrypted_for_user(key, in_buf, 0, 0)
    }

    /// Decrypts and deserializes state, enforcing a minimum monotonic generation to defeat rollback.
    pub fn deserialize_encrypted_with_min_generation(
        &mut self,
        key: &[u8; 32],
        in_buf: &[u8],
        min_expected_generation: u64,
    ) -> Result<(), ()> {
        self.deserialize_encrypted_for_user(key, in_buf, 0, min_expected_generation)
    }

    /// Decrypts and deserializes state, enforcing expected authenticated UID binding and minimum generation.
    pub fn deserialize_encrypted_for_user(
        &mut self,
        key: &[u8; 32],
        in_buf: &[u8],
        expected_uid: u32,
        min_expected_generation: u64,
    ) -> Result<(), ()> {
        if key == &[0u8; 32] {
            return Err(());
        }
        let hdr_len = COMPANION_HEADER_SIZE;
        if in_buf.len() < hdr_len {
            return Err(());
        }

        // Check magic
        let magic = [in_buf[0], in_buf[1], in_buf[2], in_buf[3]];
        if magic != COMPANION_FORMAT_MAGIC {
            // Check legacy COMP magic for backwards compatibility
            if u32::from_le_bytes(magic) == COMPANION_MAGIC
                && expected_uid == 0 && min_expected_generation == 0
            {
                return self.deserialize_legacy(key, in_buf);
            }
            return Err(());
        }

        // Verify CRC32 of header bytes 0..60
        let want_crc = u32::from_le_bytes([in_buf[60], in_buf[61], in_buf[62], in_buf[63]]);
        if crc32(&in_buf[..60]) != want_crc {
            return Err(());
        }

        let version = u16::from_le_bytes([in_buf[4], in_buf[5]]);
        if version != COMPANION_FORMAT_VERSION {
            return Err(());
        }

        let generation = u64::from_le_bytes([
            in_buf[6], in_buf[7], in_buf[8], in_buf[9],
            in_buf[10], in_buf[11], in_buf[12], in_buf[13],
        ]);
        if min_expected_generation > 0 && generation < min_expected_generation {
            // Replay/rollback detected: reject stale state
            return Err(());
        }

        let user_binding = u32::from_le_bytes([in_buf[14], in_buf[15], in_buf[16], in_buf[17]]);
        if expected_uid != 0 && user_binding != expected_uid {
            // Foreign UID load strictly rejected (Fail Closed)
            return Err(());
        }
        let learning_mode = LearningMode::from_u8(in_buf[18]);
        let privacy_flags = in_buf[19];
        let total_records = u16::from_le_bytes([in_buf[20], in_buf[21]]);
        let record_length = u32::from_le_bytes([in_buf[24], in_buf[25], in_buf[26], in_buf[27]]) as usize;
        let cipher_id = u32::from_le_bytes([in_buf[28], in_buf[29], in_buf[30], in_buf[31]]);

        if cipher_id != CIPHER_CHACHA20_POLY1305 {
            return Err(());
        }

        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&in_buf[32..44]);

        let mut tag = [0u8; 16];
        tag.copy_from_slice(&in_buf[44..60]);

        if in_buf.len() < hdr_len + record_length {
            return Err(());
        }

        let ct = &in_buf[hdr_len..hdr_len + record_length];
        let mut scratch = [0u8; 4096];
        if record_length > scratch.len() {
            return Err(());
        }
        scratch[..record_length].copy_from_slice(ct);

        // Open in place using header bytes 0..44 as AAD
        if ChaCha20Poly1305::open_in_place(key, &nonce, &in_buf[..44], &mut scratch[..record_length], &tag).is_err() {
            secure_zero(&mut scratch[..record_length]);
            return Err(());
        }

        // Clear existing state before applying restored records
        self.clear_memory();
        self.generation = generation;
        self.user_id = user_binding;
        self.learning_mode = learning_mode;
        self.is_private_session = (privacy_flags & (1 << 0)) != 0;
        self.is_locked = (privacy_flags & (1 << 1)) != 0;

        self.unpack_records_from_scratch(&scratch, record_length, total_records);

        secure_zero(&mut scratch[..record_length]);
        Ok(())
    }

    /// Decrypts and deserializes state via opaque `KeyHandle` custody in `keystored`.
    ///
    /// Raw cryptographic keys never enter this process.
    pub fn deserialize_encrypted_for_user_with_handle(
        &mut self,
        handle: crate::keystore::KeyHandle,
        in_buf: &[u8],
        expected_uid: u32,
        min_expected_generation: u64,
        keystored_task: u64,
    ) -> Result<(), ()> {
        let hdr_len = COMPANION_HEADER_SIZE;
        if in_buf.len() < hdr_len {
            return Err(());
        }

        let magic = [in_buf[0], in_buf[1], in_buf[2], in_buf[3]];
        if magic != COMPANION_FORMAT_MAGIC {
            return Err(());
        }

        let want_crc = u32::from_le_bytes([in_buf[60], in_buf[61], in_buf[62], in_buf[63]]);
        if crc32(&in_buf[..60]) != want_crc {
            return Err(());
        }

        let version = u16::from_le_bytes([in_buf[4], in_buf[5]]);
        if version != COMPANION_FORMAT_VERSION {
            return Err(());
        }

        let generation = u64::from_le_bytes([
            in_buf[6], in_buf[7], in_buf[8], in_buf[9],
            in_buf[10], in_buf[11], in_buf[12], in_buf[13],
        ]);
        if min_expected_generation > 0 && generation < min_expected_generation {
            return Err(());
        }

        let user_binding = u32::from_le_bytes([in_buf[14], in_buf[15], in_buf[16], in_buf[17]]);
        if expected_uid != 0 && user_binding != expected_uid {
            return Err(());
        }
        let learning_mode = LearningMode::from_u8(in_buf[18]);
        let privacy_flags = in_buf[19];
        let total_records = u16::from_le_bytes([in_buf[20], in_buf[21]]);
        let record_length = u32::from_le_bytes([in_buf[24], in_buf[25], in_buf[26], in_buf[27]]) as usize;
        let cipher_id = u32::from_le_bytes([in_buf[28], in_buf[29], in_buf[30], in_buf[31]]);

        if cipher_id != CIPHER_CHACHA20_POLY1305 {
            return Err(());
        }

        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&in_buf[32..44]);

        let mut tag = [0u8; 16];
        tag.copy_from_slice(&in_buf[44..60]);

        if in_buf.len() < hdr_len + record_length {
            return Err(());
        }

        let ct = &in_buf[hdr_len..hdr_len + record_length];
        let mut scratch = [0u8; 1024];
        if record_length > scratch.len() {
            return Err(());
        }

        // Empty records still authenticate the user and generation header.
        let result = crate::keystore::keystore_decrypt(
            keystored_task, handle, &nonce, &in_buf[..44], ct, &tag,
            &mut scratch[..record_length],
        );
        if result != Ok(record_length) {
            secure_zero(&mut scratch);
            return Err(());
        }

        self.clear_memory();
        self.generation = generation;
        self.user_id = user_binding;
        self.learning_mode = learning_mode;
        self.is_private_session = (privacy_flags & (1 << 0)) != 0;
        self.is_locked = (privacy_flags & (1 << 1)) != 0;

        self.unpack_records_from_scratch(&scratch, record_length, total_records);
        secure_zero(&mut scratch[..record_length]);
        Ok(())
    }

    fn pack_records(&self, scratch: &mut [u8]) -> (usize, u16, u16) {
        let mut pt_cursor = 0usize;
        let mut total_records = 0u16;
        let mut record_type_mask = 0u16;

        // 1. Preferences (allowed in Adaptive, ExplicitOnly, Custom)
        for i in 0..self.pref_count {
            let p = &self.preferences[i];
            if p.provenance == MemoryProvenance::ModelInference {
                // Transient only: NEVER committed to durable storage!
                continue;
            }
            let rec_len = 1 + 1 + 32 + 1 + 64 + 1 + 8 + 1; // 109
            if pt_cursor + 2 + rec_len > scratch.len() {
                break;
            }
            scratch[pt_cursor] = REC_TAG_PREFERENCE;
            scratch[pt_cursor + 1] = rec_len as u8;
            scratch[pt_cursor + 2] = p.category as u8;
            scratch[pt_cursor + 3] = p.key_len;
            scratch[pt_cursor + 4..pt_cursor + 36].copy_from_slice(&p.key);
            scratch[pt_cursor + 36] = p.value_len;
            scratch[pt_cursor + 37..pt_cursor + 101].copy_from_slice(&p.value);
            scratch[pt_cursor + 101] = p.confidence;
            scratch[pt_cursor + 102..pt_cursor + 110].copy_from_slice(&p.updated_at.to_le_bytes());
            scratch[pt_cursor + 110] = p.provenance as u8;
            pt_cursor += 2 + rec_len;
            total_records += 1;
            record_type_mask |= 1 << 0;
        }

        // 2. Corrections (Adaptive only)
        if self.learning_mode == LearningMode::Adaptive {
            for i in 0..self.corr_count {
                let c = &self.corrections[i];
                if c.provenance == MemoryProvenance::ModelInference {
                    continue;
                }
                let rec_len = 1 + 64 + 1 + 64 + 1 + 64 + 8 + 1; // 204
                if pt_cursor + 2 + rec_len > scratch.len() {
                    break;
                }
                scratch[pt_cursor] = REC_TAG_CORRECTION;
                scratch[pt_cursor + 1] = rec_len as u8;
                scratch[pt_cursor + 2] = c.query_len;
                scratch[pt_cursor + 3..pt_cursor + 67].copy_from_slice(&c.query);
                scratch[pt_cursor + 67] = c.action_len;
                scratch[pt_cursor + 68..pt_cursor + 132].copy_from_slice(&c.system_action);
                scratch[pt_cursor + 132] = c.fix_len;
                scratch[pt_cursor + 133..pt_cursor + 197].copy_from_slice(&c.user_fix);
                scratch[pt_cursor + 197..pt_cursor + 205].copy_from_slice(&c.timestamp.to_le_bytes());
                scratch[pt_cursor + 205] = c.provenance as u8;
                pt_cursor += 2 + rec_len;
                total_records += 1;
                record_type_mask |= 1 << 1;
            }
        }

        // 3. Routines (Adaptive and ExplicitOnly)
        for i in 0..self.routine_count {
            let r = &self.routines[i];
            if r.provenance == MemoryProvenance::ModelInference {
                continue;
            }
            let rec_len = 1 + 32 + 1 + 64 + 4 + 8 + 1; // 111
            if pt_cursor + 2 + rec_len > scratch.len() {
                break;
            }
            scratch[pt_cursor] = REC_TAG_ROUTINE;
            scratch[pt_cursor + 1] = rec_len as u8;
            scratch[pt_cursor + 2] = r.trigger_len;
            scratch[pt_cursor + 3..pt_cursor + 35].copy_from_slice(&r.trigger_name);
            scratch[pt_cursor + 35] = r.action_len;
            scratch[pt_cursor + 36..pt_cursor + 100].copy_from_slice(&r.action);
            scratch[pt_cursor + 100..pt_cursor + 104].copy_from_slice(&r.count.to_le_bytes());
            scratch[pt_cursor + 104..pt_cursor + 112].copy_from_slice(&r.last_executed.to_le_bytes());
            scratch[pt_cursor + 112] = r.provenance as u8;
            pt_cursor += 2 + rec_len;
            total_records += 1;
            record_type_mask |= 1 << 2;
        }

        // 4. Intent Patterns (Adaptive only)
        if self.learning_mode == LearningMode::Adaptive {
            for i in 0..self.pattern_count {
                let pat = &self.patterns[i];
                if pat.provenance == MemoryProvenance::ModelInference {
                    continue;
                }
                let rec_len = 1 + 48 + 4 + 1 + 1; // 55
                if pt_cursor + 2 + rec_len > scratch.len() {
                    break;
                }
                scratch[pt_cursor] = REC_TAG_PATTERN;
                scratch[pt_cursor + 1] = rec_len as u8;
                scratch[pt_cursor + 2] = pat.pattern_len;
                scratch[pt_cursor + 3..pt_cursor + 51].copy_from_slice(&pat.pattern);
                scratch[pt_cursor + 51..pt_cursor + 55].copy_from_slice(&pat.tool_id.to_le_bytes());
                scratch[pt_cursor + 55] = pat.confidence;
                scratch[pt_cursor + 56] = pat.provenance as u8;
                pt_cursor += 2 + rec_len;
                total_records += 1;
                record_type_mask |= 1 << 3;
            }
        }

        // 5. Tool Success Records (Adaptive only)
        if self.learning_mode == LearningMode::Adaptive {
            for i in 0..self.tool_stat_count {
                let ts = &self.tool_stats[i];
                if ts.provenance == MemoryProvenance::ModelInference {
                    continue;
                }
                let rec_len = 4 + 4 + 4 + 4 + 4 + 1; // 21
                if pt_cursor + 2 + rec_len > scratch.len() {
                    break;
                }
                scratch[pt_cursor] = REC_TAG_TOOL_STAT;
                scratch[pt_cursor + 1] = rec_len as u8;
                scratch[pt_cursor + 2..pt_cursor + 6].copy_from_slice(&ts.tool_id.to_le_bytes());
                scratch[pt_cursor + 6..pt_cursor + 10].copy_from_slice(&ts.invocations.to_le_bytes());
                scratch[pt_cursor + 10..pt_cursor + 14].copy_from_slice(&ts.successes.to_le_bytes());
                scratch[pt_cursor + 14..pt_cursor + 18].copy_from_slice(&ts.failures.to_le_bytes());
                scratch[pt_cursor + 18..pt_cursor + 22].copy_from_slice(&ts.last_failure_code.to_le_bytes());
                scratch[pt_cursor + 22] = ts.provenance as u8;
                pt_cursor += 2 + rec_len;
                total_records += 1;
                record_type_mask |= 1 << 4;
            }
        }

        (pt_cursor, total_records, record_type_mask)
    }

    fn unpack_records_from_scratch(&mut self, scratch: &[u8], record_length: usize, total_records: u16) {
        let mut cursor = 0usize;
        let mut records_read = 0u16;

        while cursor + 2 <= record_length && records_read < total_records {
            let rtag = scratch[cursor];
            let rec_len = scratch[cursor + 1] as usize;
            cursor += 2;
            if cursor + rec_len > record_length {
                break;
            }

            match rtag {
                REC_TAG_PREFERENCE => {
                    if rec_len >= 108 && self.pref_count < MAX_PREFERENCES {
                        let cat = PreferenceCategory::from_u8(scratch[cursor]);
                        let klen = scratch[cursor + 1].min(32);
                        let mut k = [0u8; 32];
                        k.copy_from_slice(&scratch[cursor + 2..cursor + 34]);
                        let vlen = scratch[cursor + 34].min(64);
                        let mut v = [0u8; 64];
                        v.copy_from_slice(&scratch[cursor + 35..cursor + 99]);
                        let conf = scratch[cursor + 99];
                        let upd = u64::from_le_bytes([
                            scratch[cursor + 100], scratch[cursor + 101], scratch[cursor + 102], scratch[cursor + 103],
                            scratch[cursor + 104], scratch[cursor + 105], scratch[cursor + 106], scratch[cursor + 107],
                        ]);
                        let provenance = if rec_len >= 109 {
                            MemoryProvenance::from_u8(scratch[cursor + 108])
                        } else {
                            MemoryProvenance::HeuristicInference
                        };
                        self.preferences[self.pref_count] = PreferenceRecord {
                            category: cat,
                            key: k,
                            key_len: klen,
                            value: v,
                            value_len: vlen,
                            confidence: conf,
                            updated_at: upd,
                            provenance,
                        };
                        self.pref_count += 1;
                    }
                }
                REC_TAG_CORRECTION => {
                    if rec_len >= 203 && self.corr_count < MAX_CORRECTIONS {
                        let qlen = scratch[cursor].min(64);
                        let mut q = [0u8; 64];
                        q.copy_from_slice(&scratch[cursor + 1..cursor + 65]);
                        let actlen = scratch[cursor + 65].min(64);
                        let mut act = [0u8; 64];
                        act.copy_from_slice(&scratch[cursor + 66..cursor + 130]);
                        let fixlen = scratch[cursor + 130].min(64);
                        let mut fix = [0u8; 64];
                        fix.copy_from_slice(&scratch[cursor + 131..cursor + 195]);
                        let ts = u64::from_le_bytes([
                            scratch[cursor + 195], scratch[cursor + 196], scratch[cursor + 197], scratch[cursor + 198],
                            scratch[cursor + 199], scratch[cursor + 200], scratch[cursor + 201], scratch[cursor + 202],
                        ]);
                        let provenance = if rec_len >= 204 {
                            MemoryProvenance::from_u8(scratch[cursor + 203])
                        } else {
                            MemoryProvenance::ExplicitCorrection
                        };
                        self.corrections[self.corr_count] = UserCorrection {
                            query: q,
                            query_len: qlen,
                            system_action: act,
                            action_len: actlen,
                            user_fix: fix,
                            fix_len: fixlen,
                            timestamp: ts,
                            provenance,
                        };
                        self.corr_count += 1;
                    }
                }
                REC_TAG_ROUTINE => {
                    if rec_len >= 110 && self.routine_count < MAX_ROUTINES {
                        let tlen = scratch[cursor].min(32);
                        let mut trig = [0u8; 32];
                        trig.copy_from_slice(&scratch[cursor + 1..cursor + 33]);
                        let actlen = scratch[cursor + 33].min(64);
                        let mut act = [0u8; 64];
                        act.copy_from_slice(&scratch[cursor + 34..cursor + 98]);
                        let count = u32::from_le_bytes([
                            scratch[cursor + 98], scratch[cursor + 99], scratch[cursor + 100], scratch[cursor + 101],
                        ]);
                        let last_exec = u64::from_le_bytes([
                            scratch[cursor + 102], scratch[cursor + 103], scratch[cursor + 104], scratch[cursor + 105],
                            scratch[cursor + 106], scratch[cursor + 107], scratch[cursor + 108], scratch[cursor + 109],
                        ]);
                        let provenance = if rec_len >= 111 {
                            MemoryProvenance::from_u8(scratch[cursor + 110])
                        } else {
                            MemoryProvenance::ApprovedRoutine
                        };
                        self.routines[self.routine_count] = RoutineRecord {
                            trigger_name: trig,
                            trigger_len: tlen,
                            action: act,
                            action_len: actlen,
                            count,
                            last_executed: last_exec,
                            provenance,
                        };
                        self.routine_count += 1;
                    }
                }
                REC_TAG_PATTERN => {
                    if rec_len >= 54 && self.pattern_count < MAX_INTENT_PATTERNS {
                        let patlen = scratch[cursor].min(48);
                        let mut pat = [0u8; 48];
                        pat.copy_from_slice(&scratch[cursor + 1..cursor + 49]);
                        let tid = u32::from_le_bytes([
                            scratch[cursor + 49], scratch[cursor + 50], scratch[cursor + 51], scratch[cursor + 52],
                        ]);
                        let conf = scratch[cursor + 53];
                        let provenance = if rec_len >= 55 {
                            MemoryProvenance::from_u8(scratch[cursor + 54])
                        } else {
                            MemoryProvenance::RepeatedBehavior
                        };
                        self.patterns[self.pattern_count] = IntentPattern {
                            pattern: pat,
                            pattern_len: patlen,
                            tool_id: tid,
                            confidence: conf,
                            provenance,
                        };
                        self.pattern_count += 1;
                    }
                }
                REC_TAG_TOOL_STAT => {
                    if rec_len >= 20 && self.tool_stat_count < MAX_TOOL_STATS {
                        let tid = u32::from_le_bytes([
                            scratch[cursor], scratch[cursor + 1], scratch[cursor + 2], scratch[cursor + 3],
                        ]);
                        let inv = u32::from_le_bytes([
                            scratch[cursor + 4], scratch[cursor + 5], scratch[cursor + 6], scratch[cursor + 7],
                        ]);
                        let succ = u32::from_le_bytes([
                            scratch[cursor + 8], scratch[cursor + 9], scratch[cursor + 10], scratch[cursor + 11],
                        ]);
                        let fail = u32::from_le_bytes([
                            scratch[cursor + 12], scratch[cursor + 13], scratch[cursor + 14], scratch[cursor + 15],
                        ]);
                        let err = i32::from_le_bytes([
                            scratch[cursor + 16], scratch[cursor + 17], scratch[cursor + 18], scratch[cursor + 19],
                        ]);
                        let provenance = if rec_len >= 21 {
                            MemoryProvenance::from_u8(scratch[cursor + 20])
                        } else {
                            MemoryProvenance::RepeatedBehavior
                        };
                        self.tool_stats[self.tool_stat_count] = ToolSuccessRecord {
                            tool_id: tid,
                            invocations: inv,
                            successes: succ,
                            failures: fail,
                            last_failure_code: err,
                            provenance,
                        };
                        self.tool_stat_count += 1;
                    }
                }
                _ => {}
            }

            cursor += rec_len;
            records_read += 1;
        }
    }

    fn deserialize_legacy(&mut self, key: &[u8; 32], in_buf: &[u8]) -> Result<(), ()> {
        let hdr_len = 28;
        if in_buf.len() < hdr_len + 16 {
            return Err(());
        }
        let pref_count = u16::from_le_bytes([in_buf[10], in_buf[11]]) as usize;
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&in_buf[16..28]);

        let ct_len = in_buf.len() - hdr_len - 16;
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&in_buf[in_buf.len() - 16..]);

        let mut scratch = [0u8; 4096];
        if ct_len > scratch.len() {
            return Err(());
        }
        scratch[..ct_len].copy_from_slice(&in_buf[hdr_len..hdr_len + ct_len]);

        if ChaCha20Poly1305::open_in_place(key, &nonce, &in_buf[..hdr_len], &mut scratch[..ct_len], &tag).is_err() {
            return Err(());
        }

        self.pref_count = 0;
        let mut cursor = 0usize;
        let rec_size = 1 + 1 + 32 + 1 + 64 + 1 + 8;
        for _ in 0..pref_count.min(MAX_PREFERENCES) {
            if cursor + rec_size > ct_len {
                break;
            }
            let cat = PreferenceCategory::from_u8(scratch[cursor]);
            let klen = scratch[cursor + 1].min(32);
            let mut key_buf = [0u8; 32];
            key_buf.copy_from_slice(&scratch[cursor + 2..cursor + 34]);
            let vlen = scratch[cursor + 34].min(64);
            let mut val_buf = [0u8; 64];
            val_buf.copy_from_slice(&scratch[cursor + 35..cursor + 99]);
            let conf = scratch[cursor + 99];
            let updated = u64::from_le_bytes([
                scratch[cursor + 100], scratch[cursor + 101], scratch[cursor + 102], scratch[cursor + 103],
                scratch[cursor + 104], scratch[cursor + 105], scratch[cursor + 106], scratch[cursor + 107],
            ]);

            self.preferences[self.pref_count] = PreferenceRecord {
                category: cat,
                key: key_buf,
                key_len: klen,
                value: val_buf,
                value_len: vlen,
                confidence: conf,
                updated_at: updated,
                provenance: MemoryProvenance::HeuristicInference,
            };
            self.pref_count += 1;
            cursor += rec_size;
        }

        Ok(())
    }
}

/// Generic model role defaults and replacement routing, unified with system AI definitions.
pub use crate::ai::ModelRole;

/// A binding between a ModelRole and a configured model identity/provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelRoleBinding {
    pub role: ModelRole,
    pub model_id: [u8; 32],
    pub model_id_len: u8,
    pub provider_type: u8, // 0 = native gguf, 1 = litert, 2 = custom
    pub is_custom: bool,
    pub enabled: bool,
}

impl Default for ModelRoleBinding {
    fn default() -> Self {
        Self {
            role: ModelRole::TextGeneration,
            model_id: [0u8; 32],
            model_id_len: 0,
            provider_type: 0,
            is_custom: false,
            enabled: true,
        }
    }
}

impl ModelRoleBinding {
    pub fn new(role: ModelRole, id: &[u8], provider_type: u8, is_custom: bool) -> Self {
        let mut b = Self {
            role,
            model_id: [0u8; 32],
            model_id_len: id.len().min(32) as u8,
            provider_type,
            is_custom,
            enabled: true,
        };
        b.model_id[..b.model_id_len as usize].copy_from_slice(&id[..b.model_id_len as usize]);
        b
    }

    pub fn model_id_str(&self) -> &str {
        core::str::from_utf8(&self.model_id[..self.model_id_len as usize]).unwrap_or("")
    }
}

/// Registry of default model bindings for all system AI roles.
pub struct ModelRegistryDefaults {
    pub bindings: [ModelRoleBinding; 6],
}

impl Default for ModelRegistryDefaults {
    fn default() -> Self {
        Self::new()
    }
}

impl ModelRegistryDefaults {
    /// Constructs an unselected default configuration.
    /// An empty or new installation has no hardcoded model names;
    /// every role starts as 'Not selected' unless provisioned.
    pub const fn new() -> Self {
        Self {
            bindings: [
                ModelRoleBinding {
                    role: ModelRole::TextGeneration,
                    model_id: [0u8; 32],
                    model_id_len: 0,
                    provider_type: 0,
                    is_custom: false,
                    enabled: false,
                },
                ModelRoleBinding {
                    role: ModelRole::TextEmbedding,
                    model_id: [0u8; 32],
                    model_id_len: 0,
                    provider_type: 0,
                    is_custom: false,
                    enabled: false,
                },
                ModelRoleBinding {
                    role: ModelRole::SpeechToText,
                    model_id: [0u8; 32],
                    model_id_len: 0,
                    provider_type: 0,
                    is_custom: false,
                    enabled: false,
                },
                ModelRoleBinding {
                    role: ModelRole::TextToSpeech,
                    model_id: [0u8; 32],
                    model_id_len: 0,
                    provider_type: 0,
                    is_custom: false,
                    enabled: false,
                },
                ModelRoleBinding {
                    role: ModelRole::VisionUnderstanding,
                    model_id: [0u8; 32],
                    model_id_len: 0,
                    provider_type: 0,
                    is_custom: false,
                    enabled: false,
                },
                ModelRoleBinding {
                    role: ModelRole::Planning,
                    model_id: [0u8; 32],
                    model_id_len: 0,
                    provider_type: 0,
                    is_custom: false,
                    enabled: false,
                },
            ],
        }
    }

    /// Explicitly loads provisioned model weights when present on reference images.
    pub fn with_provisioned() -> Self {
        let mut reg = Self::new();
        reg.set_binding(ModelRole::TextGeneration, b"gemma-2-2b-it", 0, false);
        reg.set_binding(ModelRole::TextEmbedding, b"embeddinggemma-256", 0, false);
        reg.set_binding(ModelRole::SpeechToText, b"whisper-tiny-en", 1, false);
        reg.set_binding(ModelRole::TextToSpeech, b"piper-en-low", 1, false);
        reg.set_binding(ModelRole::VisionUnderstanding, b"paligemma-3b", 0, false);
        reg.set_binding(ModelRole::Planning, b"gemma-2-2b-it", 0, false);
        reg
    }

    pub fn get_binding(&self, role: ModelRole) -> Option<&ModelRoleBinding> {
        self.bindings.iter().find(|b| b.role == role && b.enabled && b.model_id_len > 0)
    }

    pub fn set_binding(&mut self, role: ModelRole, model_id: &[u8], provider: u8, is_custom: bool) {
        for b in self.bindings.iter_mut() {
            if b.role == role {
                *b = ModelRoleBinding::new(role, model_id, provider, is_custom);
                return;
            }
        }
    }

    pub fn toggle_enabled(&mut self, role: ModelRole, enabled: bool) {
        for b in self.bindings.iter_mut() {
            if b.role == role {
                b.enabled = enabled;
                return;
            }
        }
    }

    /// Serializes model role bindings to a compact binary format for persistence.
    pub fn serialize(&self, out: &mut [u8]) -> Result<usize, ()> {
        let required_len = 4 + self.bindings.len() * 36;
        if out.len() < required_len {
            return Err(());
        }
        out[0..4].copy_from_slice(b"MRDF");
        let mut cursor = 4;
        for b in &self.bindings {
            out[cursor] = (b.role as u32) as u8;
            out[cursor + 1] = b.model_id_len;
            out[cursor + 2..cursor + 34].copy_from_slice(&b.model_id);
            out[cursor + 34] = b.provider_type;
            let flags = (if b.is_custom { 1 } else { 0 }) | (if b.enabled { 2 } else { 0 });
            out[cursor + 35] = flags;
            cursor += 36;
        }
        Ok(cursor)
    }

    /// Deserializes model role bindings from binary storage.
    pub fn deserialize(&mut self, in_buf: &[u8]) -> Result<(), ()> {
        if in_buf.len() < 4 + 5 * 36 || &in_buf[0..4] != b"MRDF" {
            return Err(());
        }
        let count = if in_buf.len() >= 4 + 6 * 36 { 6 } else { 5 };
        let mut cursor = 4;
        for i in 0..count {
            let role_u8 = in_buf[cursor];
            let id_len = in_buf[cursor + 1].min(32);
            let mut id = [0u8; 32];
            id.copy_from_slice(&in_buf[cursor + 2..cursor + 34]);
            let provider = in_buf[cursor + 34];
            let flags = in_buf[cursor + 35];
            cursor += 36;

            let role = match role_u8 {
                1 => ModelRole::TextEmbedding,
                2 => ModelRole::TextGeneration,
                3 => ModelRole::SpeechToText,
                4 => ModelRole::TextToSpeech,
                5 => ModelRole::VisionUnderstanding,
                6 => ModelRole::Planning,
                // Legacy fallback: 0 was TextGeneration in legacy enum
                0 => ModelRole::TextGeneration,
                _ => ModelRole::Planning,
            };

            self.bindings[i] = ModelRoleBinding {
                role,
                model_id: id,
                model_id_len: id_len,
                provider_type: provider,
                is_custom: (flags & 1) != 0,
                enabled: (flags & 2) != 0,
            };
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SECRET_ROOT: [u8; 32] = [0x7B; 32];

    #[test]
    fn test_companion_key_derivation_user_isolation() {
        let key_user_a = try_derive_companion_user_key(&TEST_SECRET_ROOT, 1000).expect("user A");
        let key_user_b = try_derive_companion_user_key(&TEST_SECRET_ROOT, 1001).expect("user B");
        assert_ne!(key_user_a, key_user_b, "different users must receive distinct cryptographic keys");

        let key_user_a_again = try_derive_companion_user_key(&TEST_SECRET_ROOT, 1000).expect("user A again");
        assert_eq!(key_user_a, key_user_a_again, "key derivation must be deterministic for the same user");
    }

    #[test]
    fn test_service_key_derivation_domain_separation() {
        let root = [0x42u8; 32];
        let uid = 1000;

        let key_comp = derive_service_user_key(&root, uid, DOMAIN_COMPANION_STATE).expect("comp key");
        let key_search = derive_service_user_key(&root, uid, DOMAIN_SEMANTIC_SEARCH).expect("search key");
        let key_conv = derive_service_user_key(&root, uid, DOMAIN_CONVERSATION_HISTORY).expect("conv key");

        // Strict domain separation
        assert_ne!(key_comp, key_search, "companion domain key must differ from search domain key");
        assert_ne!(key_search, key_conv, "search domain key must differ from conversation domain key");
        assert_ne!(key_comp, key_conv, "companion domain key must differ from conversation domain key");

        // Deterministic
        let key_comp2 = derive_service_user_key(&root, uid, DOMAIN_COMPANION_STATE).expect("comp key 2");
        assert_eq!(key_comp, key_comp2);

        // Fails closed on zero secret root
        assert!(derive_service_user_key(&[0u8; 32], uid, DOMAIN_COMPANION_STATE).is_err());
        // Fails closed on unauthenticated UID
        assert!(derive_service_user_key(&root, 0, DOMAIN_COMPANION_STATE).is_err());
        // Fails closed on empty domain
        assert!(derive_service_user_key(&root, uid, b"").is_err());
    }

    #[test]
    fn test_device_secret_record_serialization_and_validation() {
        let secret = [0x99u8; 32];
        let record = DeviceSecretRecord::new(secret);
        assert_eq!(record.version, DEVICE_SECRET_VERSION);
        assert_eq!(record.flags, DEVICE_SECRET_FLAG_SOFTWARE);
        assert_eq!(&record.label, DEVICE_SECRET_LABEL);
        assert_eq!(record.secret, secret);

        let mut buf = [0u8; 64];
        record.serialize(&mut buf);
        assert_eq!(&buf[0..4], &DEVICE_SECRET_MAGIC);

        let decoded = DeviceSecretRecord::deserialize(&buf).expect("deserialize record");
        assert_eq!(decoded, record);

        // Tamper with magic
        let mut bad_magic = buf;
        bad_magic[0] = b'X';
        assert!(DeviceSecretRecord::deserialize(&bad_magic).is_err());

        // Tamper with version
        let mut bad_ver = buf;
        bad_ver[4] = 99;
        assert!(DeviceSecretRecord::deserialize(&bad_ver).is_err());

        // Tamper with label
        let mut bad_label = buf;
        bad_label[8] = b'H'; // Hardware claim must be rejected!
        assert!(DeviceSecretRecord::deserialize(&bad_label).is_err());

        // Zero secret fails closed
        let mut zero_sec = buf;
        zero_sec[32..64].copy_from_slice(&[0u8; 32]);
        assert!(DeviceSecretRecord::deserialize(&zero_sec).is_err());
    }

    #[test]
    fn test_sealed_master_seed_emulated_trust_root_roundtrip_and_tamper() {
        let rot = EmulatedTrustRoot::test_fixture();
        assert_eq!(rot.kind(), RootOfTrustKind::EmulatedSoftware);
        let secret = [0xA5u8; 32];
        let salt = [0x11u8; 16];
        let nonce = [0x22u8; 12];

        let sealed = rot
            .seal(DEVICE_SECRET_CONTEXT, 1, &secret, &salt, &nonce)
            .expect("seal master seed");
        // Ciphertext on disk must never contain the plaintext secret.
        assert_ne!(sealed.ciphertext, secret);

        let mut wire = [0u8; SEALED_SECRET_SIZE];
        sealed.to_bytes(&mut wire);
        assert_eq!(&wire[0..4], &SEALED_SECRET_MAGIC);
        // No plaintext secret anywhere in the serialized envelope.
        assert!(!wire.windows(32).any(|w| w == secret));

        let parsed = SealedMasterSeed::from_bytes(&wire).expect("parse sealed envelope");
        let unsealed = rot
            .unseal(DEVICE_SECRET_CONTEXT, &parsed)
            .expect("unseal master seed");
        assert_eq!(unsealed, secret);

        // Wrong context fails AEAD authentication.
        assert_eq!(
            rot.unseal(b"wrong-context", &parsed),
            Err(RootOfTrustError::AuthenticationFailed)
        );

        // Tampering with ciphertext or tag fails closed.
        let mut tampered_ct = wire;
        tampered_ct[45] ^= 0x01;
        let parsed_ct = SealedMasterSeed::from_bytes(&tampered_ct).expect("format ok");
        assert_eq!(
            rot.unseal(DEVICE_SECRET_CONTEXT, &parsed_ct),
            Err(RootOfTrustError::AuthenticationFailed)
        );

        let mut tampered_tag = wire;
        tampered_tag[80] ^= 0x80;
        let parsed_tag = SealedMasterSeed::from_bytes(&tampered_tag).expect("format ok");
        assert_eq!(
            rot.unseal(DEVICE_SECRET_CONTEXT, &parsed_tag),
            Err(RootOfTrustError::AuthenticationFailed)
        );
    }

    #[test]
    fn test_credential_bound_trust_root_and_key_rotation() {
        // Production calibrated constructor must reject weak iteration counts.
        assert_eq!(
            CredentialBoundTrustRoot::new_calibrated(b"pin1234", 1000, 16).err(),
            Some(RootOfTrustError::InvalidCredential)
        );

        let rot = CredentialBoundTrustRoot::with_rounds_for_test(b"user-passphrase-123", 1000, 16)
            .expect("valid credential root");
        assert_eq!(rot.kind(), RootOfTrustKind::CredentialBound);

        let mut secret = [0x3Cu8; 32];
        let salt = [0x44u8; 16];
        let nonce = [0x55u8; 12];
        let sealed = rot
            .seal(DEVICE_SECRET_CONTEXT, 1, &secret, &salt, &nonce)
            .expect("seal with credential");

        // Correct credential unseals.
        let opened = rot.unseal(DEVICE_SECRET_CONTEXT, &sealed).expect("unseal");
        assert_eq!(opened, secret);

        // Wrong credential or wrong UID fails closed.
        let wrong_pass = CredentialBoundTrustRoot::with_rounds_for_test(b"wrong-passphrase", 1000, 16)
            .expect("valid");
        assert_eq!(
            wrong_pass.unseal(DEVICE_SECRET_CONTEXT, &sealed),
            Err(RootOfTrustError::AuthenticationFailed)
        );
        let wrong_uid = CredentialBoundTrustRoot::with_rounds_for_test(b"user-passphrase-123", 1001, 16)
            .expect("valid");
        assert_eq!(
            wrong_uid.unseal(DEVICE_SECRET_CONTEXT, &sealed),
            Err(RootOfTrustError::AuthenticationFailed)
        );

        // Key rotation increments generation and zeroizes old secret.
        let next_secret = [0x7Eu8; 32];
        let (rotated, active) = rotate_master_seed(
            &rot,
            DEVICE_SECRET_CONTEXT,
            1,
            &mut secret,
            next_secret,
            &[0x66u8; 16],
            &[0x77u8; 12],
        )
        .expect("rotate seed");
        assert_eq!(secret, [0u8; 32]);
        assert_eq!(rotated.generation, 2);
        assert_eq!(active, next_secret);
        assert_eq!(
            rot.unseal(DEVICE_SECRET_CONTEXT, &rotated).expect("unseal rotated"),
            next_secret
        );
    }

    struct MemSecretBackend {
        files: [(&'static str, [u8; 96], usize, bool); 4],
        fail_reads: bool,
        fail_writes: bool,
    }

    impl MemSecretBackend {
        fn new() -> Self {
            Self {
                files: [
                    (PATH_DEVICE_SECRET, [0u8; 96], 0, false),
                    (PATH_DEVICE_SECRET_TMP, [0u8; 96], 0, false),
                    (PATH_DEVICE_ROT_KEY, [0u8; 96], 0, false),
                    (PATH_DEVICE_ROT_KEY_TMP, [0u8; 96], 0, false),
                ],
                fail_reads: false,
                fail_writes: false,
            }
        }
    }

    impl SecretStorageBackend for MemSecretBackend {
        fn read_record(&mut self, path: &str, buf: &mut [u8]) -> Result<ReadRecordOutcome, ()> {
            if self.fail_reads {
                return Err(());
            }
            for (p, data, len, exists) in &self.files {
                if *p == path {
                    if !*exists {
                        return Ok(ReadRecordOutcome::Missing);
                    }
                    let take = (*len).min(buf.len());
                    buf[..take].copy_from_slice(&data[..take]);
                    return Ok(ReadRecordOutcome::Present(take));
                }
            }
            Ok(ReadRecordOutcome::Missing)
        }

        fn write_atomic(&mut self, primary_path: &str, tmp_path: &str, data: &[u8]) -> Result<(), ()> {
            if self.fail_writes || data.len() > 96 {
                return Err(());
            }
            for (p, dst, len, exists) in &mut self.files {
                if *p == primary_path {
                    dst[..data.len()].copy_from_slice(data);
                    *len = data.len();
                    *exists = true;
                } else if *p == tmp_path {
                    *len = 0;
                    *exists = false;
                }
            }
            Ok(())
        }

        fn unlink(&mut self, path: &str) {
            for (p, _, len, exists) in &mut self.files {
                if *p == path {
                    *len = 0;
                    *exists = false;
                }
            }
        }
    }

    #[test]
    fn test_device_secret_persistence_fail_closed_migration_and_crash_recovery() {
        let mut ctr = 1u8;
        let mut rng = |buf: &mut [u8]| -> Result<(), ()> {
            for b in buf.iter_mut() {
                *b = ctr;
                ctr = ctr.wrapping_add(1).max(1);
            }
            Ok(())
        };

        // 1. Write failure must NEVER return Ok(secret).
        let mut fail_write_backend = MemSecretBackend::new();
        fail_write_backend.fail_writes = true;
        assert_eq!(
            load_or_generate_device_secret_with(&mut fail_write_backend, &mut rng),
            Err(SecretPersistenceError::PersistenceFailed)
        );

        // 2. First boot provisions unique RoT key and sealed secret; second boot restores identically.
        let mut backend = MemSecretBackend::new();
        let s1 = load_or_generate_device_secret_with(&mut backend, &mut rng).expect("provision");
        let s2 = load_or_generate_device_secret_with(&mut backend, &mut rng).expect("restore");
        assert_eq!(s1, s2);
        // Persisted secret must NOT contain plaintext s1.
        assert!(!backend.files[0].1[..SEALED_SECRET_SIZE].windows(32).any(|w| w == s1));

        // 3. Storage I/O error fails closed without overwriting.
        backend.fail_reads = true;
        assert_eq!(
            load_or_generate_device_secret_with(&mut backend, &mut rng),
            Err(SecretPersistenceError::StorageIoError)
        );
        backend.fail_reads = false;

        // 4. Tampering fails closed without overwriting.
        backend.files[0].1[50] ^= 0xFF;
        assert_eq!(
            load_or_generate_device_secret_with(&mut backend, &mut rng),
            Err(SecretPersistenceError::RootOfTrust(RootOfTrustError::AuthenticationFailed))
        );

        // 5. Legacy v1 ISDK record migrates safely to v2 ISDS.
        let mut mig_backend = MemSecretBackend::new();
        let legacy_secret = [0x42u8; 32];
        let legacy_rec = DeviceSecretRecord::new(legacy_secret);
        let mut legacy_bytes = [0u8; 64];
        legacy_rec.serialize(&mut legacy_bytes);
        mig_backend.files[0].1[..64].copy_from_slice(&legacy_bytes);
        mig_backend.files[0].2 = 64;
        mig_backend.files[0].3 = true;
        let migrated = load_or_generate_device_secret_with(&mut mig_backend, &mut rng).expect("migrate");
        assert_eq!(migrated, legacy_secret);
        assert_eq!(mig_backend.files[0].2, SEALED_SECRET_SIZE);
        assert_eq!(&mig_backend.files[0].1[..4], &SEALED_SECRET_MAGIC);
    }

    #[test]
    fn test_consecutive_saves_use_unique_nonces() {
        let mut gen = NonceGenerator::new(1000, 42);
        let n1 = gen.next_nonce().expect("nonce 1");
        let n2 = gen.next_nonce().expect("nonce 2");
        let n3 = gen.next_nonce().expect("nonce 3");

        assert_ne!(n1, n2);
        assert_ne!(n2, n3);
        assert_ne!(n1, n3);
        assert_ne!(n1, [0u8; 12]);
    }

    #[test]
    fn test_companion_state_learning_and_preferences() {
        let mut state = CompanionState::new();
        assert_eq!(state.learning_mode, LearningMode::Active);

        let ok = state.add_preference(PreferenceCategory::Theme, b"dark_mode", b"true", 95, 1000);
        assert!(ok);
        assert_eq!(state.pref_count, 1);

        let pref = state.get_preference(PreferenceCategory::Theme, b"dark_mode").unwrap();
        assert_eq!(pref.key_str(), "dark_mode");
        assert_eq!(pref.value_str(), "true");
        assert_eq!(pref.confidence, 95);

        // Update preference
        state.add_preference(PreferenceCategory::Theme, b"dark_mode", b"false", 99, 2000);
        assert_eq!(state.pref_count, 1);
        let pref = state.get_preference(PreferenceCategory::Theme, b"dark_mode").unwrap();
        assert_eq!(pref.value_str(), "false");
        assert_eq!(pref.updated_at, 2000);
    }

    #[test]
    fn test_companion_state_lock_sanitization() {
        let mut state = CompanionState::new();
        state.add_preference(PreferenceCategory::Apps, b"favorite", b"calculator", 80, 100);
        state.add_correction(b"calc", b"eval", b"launch", 150);
        state.record_routine(b"morning", b"weather", 200);
        state.record_tool_result(1, true, 0);

        assert_eq!(state.pref_count, 1);
        assert_eq!(state.corr_count, 1);
        assert_eq!(state.routine_count, 1);
        assert_eq!(state.tool_stat_count, 1);

        // Lock the device
        state.set_locked(true);
        assert!(state.is_locked);
        assert_eq!(state.pref_count, 0);
        assert_eq!(state.corr_count, 0);
        assert_eq!(state.routine_count, 0);
        assert_eq!(state.tool_stat_count, 0);

        // Plaintexts are completely wiped with volatile zeros
        assert!(state.get_preference(PreferenceCategory::Apps, b"favorite").is_none());

        // Cannot add while locked
        let ok = state.add_preference(PreferenceCategory::Apps, b"favorite", b"camera", 90, 200);
        assert!(!ok);
    }

    #[test]
    fn test_companion_private_session_and_disabled_mode() {
        let mut state = CompanionState::new();
        state.set_private_session(true);

        assert!(!state.add_preference(PreferenceCategory::Search, b"recent", b"query", 50, 100));
        assert!(!state.add_correction(b"turn off", b"settings", b"power", 100));
        assert!(!state.record_routine(b"alarm", b"sound", 100));

        let key = try_derive_companion_user_key(&TEST_SECRET_ROOT, 1000).expect("key");
        let mut buf = [0u8; 1024];
        let mut gen = NonceGenerator::new(1000, 1);
        let nonce = gen.next_nonce().expect("nonce");
        // Private session refuses to serialize to disk
        assert!(state.serialize_encrypted(&key, &nonce, &mut buf).is_err());

        state.set_private_session(false);
        state.set_learning_mode(LearningMode::Disabled);
        assert!(!state.add_preference(PreferenceCategory::Search, b"recent", b"query", 50, 100));
        assert!(!state.add_correction(b"turn off", b"settings", b"power", 100));

        // In Disabled mode, zero bytes are serialized
        let n2 = gen.next_nonce().expect("nonce 2");
        assert_eq!(state.serialize_encrypted(&key, &n2, &mut buf).unwrap(), 0);
    }

    #[test]
    fn test_companion_readonly_mode_prevents_passive_mutation() {
        let mut state = CompanionState::new();
        state.set_learning_mode(LearningMode::ReadOnly);

        // Passive corrections and routine observations must be refused in ReadOnly
        assert!(!state.add_correction(b"type", b"typo", b"fix", 100));
        assert!(!state.record_routine(b"lunch", b"open_music", 200));
        state.record_tool_result(5, true, 0);
        assert_eq!(state.tool_stat_count, 0, "ReadOnly mode must not record tool stats");
    }

    #[test]
    fn test_companion_encryption_at_rest_roundtrip() {
        let mut state = CompanionState::new();
        state.user_id = 1000;
        state.generation = 15;
        state.add_preference(PreferenceCategory::Display, b"brightness", b"80", 90, 500);
        state.add_preference(PreferenceCategory::Audio, b"volume", b"60", 85, 600);
        state.add_correction(b"open song", b"search", b"music_play", 700);
        state.record_routine(b"evening", b"night_mode", 800);
        state.record_intent_pattern(b"check weather", 42, 90);
        state.record_tool_result(42, true, 0);

        let key = try_derive_companion_user_key(&TEST_SECRET_ROOT, 1000).expect("key");
        let mut gen = NonceGenerator::new(1000, state.generation);
        let nonce = gen.next_nonce().expect("nonce");
        let mut buf = [0u8; 2048];

        let len = state.serialize_encrypted(&key, &nonce, &mut buf).unwrap();
        assert!(len >= COMPANION_HEADER_SIZE + 16);

        // Verify header magic and fields
        assert_eq!(&buf[0..4], b"IOCM");

        let mut loaded = CompanionState::new();
        loaded.deserialize_encrypted(&key, &buf[..len]).unwrap();

        assert_eq!(loaded.user_id, 1000);
        assert_eq!(loaded.generation, 15);
        assert_eq!(loaded.pref_count, 2);
        let p1 = loaded.get_preference(PreferenceCategory::Display, b"brightness").unwrap();
        assert_eq!(p1.value_str(), "80");
        let p2 = loaded.get_preference(PreferenceCategory::Audio, b"volume").unwrap();
        assert_eq!(p2.value_str(), "60");
        assert_eq!(loaded.corr_count, 1);
        assert_eq!(loaded.routine_count, 1);
        assert_eq!(loaded.pattern_count, 1);
        assert_eq!(loaded.tool_stat_count, 1);
    }

    #[test]
    fn test_companion_tamper_and_corruption_fails_closed() {
        let mut state = CompanionState::new();
        state.add_preference(PreferenceCategory::Display, b"brightness", b"80", 90, 500);

        let key = try_derive_companion_user_key(&TEST_SECRET_ROOT, 1000).expect("key");
        let mut gen = NonceGenerator::new(1000, 1);
        let nonce = gen.next_nonce().expect("nonce");
        let mut buf = [0u8; 1024];
        let len = state.serialize_encrypted(&key, &nonce, &mut buf).unwrap();

        // 1. Tamper with ciphertext
        let mut corrupted = buf;
        corrupted[COMPANION_HEADER_SIZE + 2] ^= 0xFF;
        let mut loaded = CompanionState::new();
        assert!(loaded.deserialize_encrypted(&key, &corrupted[..len]).is_err(), "corrupted ciphertext must fail closed");

        // 2. Tamper with header CRC
        let mut bad_crc = buf;
        bad_crc[60] ^= 0xFF;
        assert!(loaded.deserialize_encrypted(&key, &bad_crc[..len]).is_err(), "header CRC mismatch must fail closed");

        // 3. Tamper with magic
        let mut bad_magic = buf;
        bad_magic[0] = b'X';
        assert!(loaded.deserialize_encrypted(&key, &bad_magic[..len]).is_err(), "bad magic must fail closed");

        // 4. Rollback detection
        assert!(loaded.deserialize_encrypted_with_min_generation(&key, &buf[..len], 100).is_err(), "replay of generation 1 when generation 100 expected must be rejected");

        // 5. Zero key fails closed
        assert!(loaded.deserialize_encrypted_for_user(&[0u8; 32], &buf[..len], 1000, 0).is_err(), "zero key must fail closed");
    }

    #[test]
    fn plan_refuses_arguments_it_cannot_preserve() {
        let mut plan = ExecutionPlan::new(101);
        assert!(!plan.add_step(1, ToolRiskClass::Observe, ToolConsentClass::AlwaysAsk, &[0x61; 65]));
        assert_eq!(plan.step_count, 0);
        assert!(plan.add_step(1, ToolRiskClass::Observe, ToolConsentClass::AlwaysAsk, &[0x61; 64]));
        assert_eq!(plan.steps[0].args_bytes(), &[0x61; 64]);
    }

    #[test]
    fn test_execution_plan_lifecycle() {
        let mut plan = ExecutionPlan::new(101);
        plan.add_step(
            1,
            ToolRiskClass::Observe,
            ToolConsentClass::AlwaysAllow,
            b"calc: 1+1",
        );
        plan.add_step(
            2,
            ToolRiskClass::PersonalMutation,
            ToolConsentClass::AlwaysAsk,
            b"set_alarm: 07:00",
        );

        assert_eq!(plan.step_count, 2);
        assert!(plan.requires_user_consent());
        assert_eq!(plan.status, PlanStatus::Proposed);

        let s1 = plan.advance_step(true);
        assert_eq!(s1, PlanStatus::Running);
        assert_eq!(plan.current_step, 1);

        let s2 = plan.advance_step(true);
        assert_eq!(s2, PlanStatus::Completed);
    }

    #[test]
    fn test_plan_step_args_digest() {
        let mut step = PlanStep::default();
        let args = b"{\"recipient\": \"Alice\", \"message\": \"Hello\"}";
        step.args[..args.len()].copy_from_slice(args);
        step.args_len = args.len() as u8;

        let digest = step.args_digest();
        let expected = crate::crypto::Sha256::digest(args);
        assert_eq!(digest, expected);
        assert_ne!(digest, [0u8; 32]);
    }

    #[test]
    fn test_companion_capacity_eviction_hierarchy() {
        let mut state = CompanionState::new();

        // 1. Add 1 tool stat
        state.record_tool_result(101, true, 0);
        assert_eq!(state.tool_stat_count, 1);

        // 2. Add 1 pattern
        state.record_intent_pattern(b"pat", 102, 50);
        assert_eq!(state.pattern_count, 1);

        // 3. Add 1 routine
        state.record_routine(b"trig", b"act", 100);
        assert_eq!(state.routine_count, 1);

        // 4. Add 1 correction
        state.add_correction(b"q", b"a", b"f", 200);
        assert_eq!(state.corr_count, 1);

        // 5. Add 1 adaptive preference (conf < 80)
        state.add_preference(PreferenceCategory::Search, b"adapt", b"val", 50, 10);
        assert_eq!(state.pref_count, 1);

        // 6. Add 1 explicit preference (conf >= 80)
        state.add_preference(PreferenceCategory::Theme, b"expl", b"val", 95, 20);
        assert_eq!(state.pref_count, 2);

        // Eviction order verification:
        // First eviction must drop tool stat:
        assert!(state.evict_lowest_priority());
        assert_eq!(state.tool_stat_count, 0, "tool stats must be evicted first");

        // Second eviction must drop intent pattern:
        assert!(state.evict_lowest_priority());
        assert_eq!(state.pattern_count, 0, "patterns must be evicted second");

        // Third eviction must drop adaptive preference:
        assert!(state.evict_lowest_priority());
        assert_eq!(state.pref_count, 1, "adaptive preference must be evicted third");
        assert_eq!(state.preferences[0].key_str(), "expl");

        // Fourth eviction must drop routine:
        assert!(state.evict_lowest_priority());
        assert_eq!(state.routine_count, 0, "routines must be evicted fourth");

        // Fifth eviction must drop correction:
        assert!(state.evict_lowest_priority());
        assert_eq!(state.corr_count, 0, "corrections must be evicted fifth");

        // Sixth eviction: only explicit preference remains, cannot evict!
        assert!(!state.evict_lowest_priority(), "explicit preferences must be protected from eviction");
        assert_eq!(state.pref_count, 1);

        // Test preference table capacity eviction when table is full (32 items)
        let mut full_state = CompanionState::new();
        for i in 0..16 {
            let k = [b'A' + i as u8; 4];
            full_state.add_preference(PreferenceCategory::Search, &k, b"val", 40, 10);
        }
        for i in 16..MAX_PREFERENCES {
            let k = [b'E' + i as u8; 4];
            full_state.add_preference(PreferenceCategory::Custom, &k, b"val", 95, 20);
        }
        assert_eq!(full_state.pref_count, MAX_PREFERENCES);

        // Adding an explicit preference when table is full evicts an adaptive preference:
        let ok = full_state.add_preference(PreferenceCategory::Theme, b"dark", b"1", 99, 500);
        assert!(ok);
        assert_eq!(full_state.pref_count, MAX_PREFERENCES);
        assert!(full_state.get_preference(PreferenceCategory::Theme, b"dark").is_some());
    }

    #[test]
    fn test_model_registry_defaults_unselected_by_default() {
        let defaults = ModelRegistryDefaults::new();
        // Zero models selected by default:
        for role in ModelRole::ALL {
            assert!(defaults.get_binding(role).is_none(), "no hardcoded models in new unprovisioned install");
        }

        // Test persistence roundtrip
        let provisioned = ModelRegistryDefaults::with_provisioned();
        let mut ser_buf = [0u8; 256];
        let bytes = provisioned.serialize(&mut ser_buf).unwrap();

        let mut restored = ModelRegistryDefaults::new();
        restored.deserialize(&ser_buf[..bytes]).unwrap();
        let gen = restored.get_binding(ModelRole::TextGeneration).unwrap();
        assert_eq!(gen.model_id_str(), "gemma-2-2b-it");
    }

    #[test]
    fn test_memory_provenance_model_inference_filtered_from_persistence() {
        let mut state = CompanionState::new();
        state.add_preference(PreferenceCategory::Theme, b"theme", b"dark", 90, 100);
        state.add_preference_with_provenance(
            PreferenceCategory::Custom,
            b"inferred_hobby",
            b"gardening",
            50,
            101,
            MemoryProvenance::ModelInference,
        );
        assert_eq!(state.pref_count, 2);

        let mut scratch = [0u8; 4096];
        let (pt_len, count, _mask) = state.pack_records(&mut scratch);
        // Only 1 record (the ExplicitUserInstruction) should be packed; ModelInference is strictly filtered out!
        assert_eq!(count, 1);
        assert!(pt_len > 0);
    }

    #[test]
    fn test_preference_provenance_roundtrip_109_bytes() {
        let mut state = CompanionState::new();
        state.add_preference_with_provenance(
            PreferenceCategory::Custom,
            b"editor",
            b"helix",
            95,
            1234,
            MemoryProvenance::RepeatedBehavior,
        );
        state.add_preference_with_provenance(
            PreferenceCategory::Theme,
            b"dark_mode",
            b"true",
            100,
            1235,
            MemoryProvenance::ExplicitUserInstruction,
        );

        let mut scratch = [0u8; 4096];
        let (pt_len, count, mask) = state.pack_records(&mut scratch);
        assert_eq!(count, 2);
        assert_eq!(mask, 1);
        // Each record has 2-byte tag/len header + 109 bytes payload = 111 bytes
        assert_eq!(pt_len, 2 * 111);

        let mut restored = CompanionState::new();
        restored.unpack_records_from_scratch(&scratch, pt_len, count);
        assert_eq!(restored.pref_count, 2);
        assert_eq!(restored.preferences[0].provenance, MemoryProvenance::RepeatedBehavior);
        assert_eq!(restored.preferences[1].provenance, MemoryProvenance::ExplicitUserInstruction);
    }

    #[test]
    fn test_legacy_record_deserializes_as_heuristic_inference() {
        // Manually build a legacy 108-byte preference record
        let mut scratch = [0u8; 256];
        scratch[0] = REC_TAG_PREFERENCE;
        scratch[1] = 108; // Legacy length without provenance byte
        scratch[2] = PreferenceCategory::Theme as u8;
        scratch[3] = 5; // key_len
        scratch[4..9].copy_from_slice(b"theme");
        scratch[36] = 4; // value_len
        scratch[37..41].copy_from_slice(b"dark");
        scratch[101] = 80; // confidence
        scratch[102..110].copy_from_slice(&500u64.to_le_bytes());

        let mut restored = CompanionState::new();
        restored.unpack_records_from_scratch(&scratch, 110, 1);
        assert_eq!(restored.pref_count, 1);
        assert_eq!(restored.preferences[0].key_str(), "theme");
        assert_eq!(restored.preferences[0].value_str(), "dark");
        // Conservative default: must be HeuristicInference, NEVER upgraded to ExplicitUserInstruction
        assert_eq!(restored.preferences[0].provenance, MemoryProvenance::HeuristicInference);
    }

    #[test]
    fn test_all_learned_memory_filters_model_inference() {
        let mut state = CompanionState::new();
        state.learning_mode = LearningMode::Adaptive;

        // Routines: 1 valid, 1 model inference
        state.record_routine_with_provenance(b"morning", b"weather", 100, MemoryProvenance::ApprovedRoutine);
        state.record_routine_with_provenance(b"night", b"dim_lights", 101, MemoryProvenance::ModelInference);

        // Corrections: 1 valid, 1 model inference
        state.add_correction_with_provenance(b"open file", b"vim", b"helix", 102, MemoryProvenance::ExplicitCorrection);
        state.add_correction_with_provenance(b"search", b"bing", b"local", 103, MemoryProvenance::ModelInference);

        // Patterns: 1 valid, 1 model inference
        state.record_intent_pattern_with_provenance(b"note", 10, 90, MemoryProvenance::RepeatedBehavior);
        state.record_intent_pattern_with_provenance(b"guess", 11, 40, MemoryProvenance::ModelInference);

        // Tool stats: 1 valid, 1 model inference
        state.record_tool_result_with_provenance(10, true, 0, MemoryProvenance::RepeatedBehavior);
        state.record_tool_result_with_provenance(99, false, -1, MemoryProvenance::ModelInference);

        let mut scratch = [0u8; 4096];
        let (_pt_len, total_records, _mask) = state.pack_records(&mut scratch);

        // Exactly 4 valid records should be packed; all 4 ModelInference records must be strictly filtered out!
        assert_eq!(total_records, 4);

        let mut unpacked = CompanionState::new();
        unpacked.unpack_records_from_scratch(&scratch, _pt_len, total_records);
        assert_eq!(unpacked.routine_count, 1);
        assert_eq!(unpacked.routines[0].trigger_name[..unpacked.routines[0].trigger_len as usize], *b"morning");
        assert_eq!(unpacked.corr_count, 1);
        assert_eq!(unpacked.corrections[0].query[..unpacked.corrections[0].query_len as usize], *b"open file");
        assert_eq!(unpacked.pattern_count, 1);
        assert_eq!(unpacked.patterns[0].tool_id, 10);
        assert_eq!(unpacked.tool_stat_count, 1);
        assert_eq!(unpacked.tool_stats[0].tool_id, 10);
    }

    #[test]
    fn test_private_session_end_to_end_zero_durable_state() {
        let mut state = CompanionState::new();
        state.set_private_session(true);

        assert!(!state.add_preference(PreferenceCategory::Custom, b"secret_pref", b"secret_val", 90, 100));
        assert!(!state.add_correction(b"query", b"act", b"fix", 101));
        assert!(!state.record_routine(b"trig", b"act", 102));
        assert!(!state.record_intent_pattern(b"pat", 1, 90));
        state.record_tool_result(1, true, 0);

        assert_eq!(state.pref_count, 0);
        assert_eq!(state.corr_count, 0);
        assert_eq!(state.routine_count, 0);
        assert_eq!(state.pattern_count, 0);
        assert_eq!(state.tool_stat_count, 0);

        let mut scratch = [0u8; 1024];
        let (pt_len, count, mask) = state.pack_records(&mut scratch);
        assert_eq!(count, 0);
        assert_eq!(pt_len, 0);
        assert_eq!(mask, 0);
    }

    #[test]
    fn test_slot_marker_roundtrip_and_crc() {
        let marker = SlotMarker::new(b'A', 42, 1000, 1024, 0xDEAD_BEEF);
        let mut buf = [0u8; 32];
        marker.serialize(&mut buf);

        let parsed = SlotMarker::deserialize(&buf).expect("deserialize marker");
        assert_eq!(parsed.active_slot, b'A');
        assert_eq!(parsed.generation, 42);
        assert_eq!(parsed.user_id, 1000);
        assert_eq!(parsed.record_len, 1024);
        assert_eq!(parsed.payload_crc32, 0xDEAD_BEEF);

        // Tamper with magic
        let mut bad_magic = buf;
        bad_magic[0] = b'X';
        assert!(SlotMarker::deserialize(&bad_magic).is_err());

        // Tamper with CRC
        let mut bad_crc = buf;
        bad_crc[30] ^= 0xFF;
        assert!(SlotMarker::deserialize(&bad_crc).is_err());

        // Tamper with slot (and update CRC so CRC passes but slot validation fails)
        let mut bad_slot = buf;
        bad_slot[6] = b'C';
        let new_crc = crc32(&bad_slot[0..28]);
        bad_slot[28..32].copy_from_slice(&new_crc.to_le_bytes());
        assert!(SlotMarker::deserialize(&bad_slot).is_err());
    }

    #[test]
    fn test_try_derive_companion_user_key_failing_closed_on_root() {
        assert!(try_derive_companion_user_key(&[0u8; 32], 1000).is_err());
        assert!(try_derive_search_user_key(&[0u8; 32], 1000).is_err());
        assert!(try_derive_companion_user_key(&TEST_SECRET_ROOT, 0).is_err());
        assert!(try_derive_search_user_key(&TEST_SECRET_ROOT, 0).is_err());

        let key = try_derive_companion_user_key(&TEST_SECRET_ROOT, 1000).expect("valid user");
        assert_ne!(key, [0u8; 32]);
    }

    #[test]
    fn test_deserialize_encrypted_for_user_rejects_foreign_uid() {
        let mut state = CompanionState::new();
        state.user_id = 1000;
        state.generation = 5;
        state.add_preference(PreferenceCategory::Theme, b"dark_mode", b"true", 90, 100);

        let key = try_derive_companion_user_key(&TEST_SECRET_ROOT, 1000).unwrap();
        let mut gen = NonceGenerator::new(1000, state.generation);
        let nonce = gen.next_nonce().expect("nonce");
        let mut buf = [0u8; 2048];
        let len = state.serialize_encrypted(&key, &nonce, &mut buf).unwrap();

        let mut loaded = CompanionState::new();
        // Foreign user 1001 must be rejected
        assert!(loaded.deserialize_encrypted_for_user(&key, &buf[..len], 1001, 0).is_err());
        // Stale generation 10 must be rejected
        assert!(loaded.deserialize_encrypted_for_user(&key, &buf[..len], 1000, 10).is_err());
        // Matching UID and valid generation succeeds
        assert!(loaded.deserialize_encrypted_for_user(&key, &buf[..len], 1000, 5).is_ok());
    }

    #[test]
    fn test_nonce_generator_checked_overflow() {
        let mut gen = NonceGenerator::new(1000, 1);
        gen.counter = u32::MAX;
        assert!(gen.try_next_nonce().is_err());
    }

    #[test]
    fn test_companion_off_disk_rot_protects_against_disk_theft() {
        let disk_key = [0x31u8; 32];
        let off_disk = [0x77u8; 32];
        let (rot, kind) = EmulatedTrustRoot::with_off_disk_rot(disk_key, Some(&off_disk)).unwrap();
        assert_eq!(kind, RootOfTrustKind::VirtualDeviceFwCfg);
        assert!(!kind.hardware_backed());
        assert!(kind.protects_against_disk_theft());

        let secret = [0xAAu8; 32];
        let sealed = rot.seal(b"companion", 1, &secret, &[0x11u8; 16], &[0x22u8; 12]).unwrap();
        assert_eq!(rot.unseal(b"companion", &sealed), Ok(secret));

        // Disk-only attacker (no off-disk root) must fail closed.
        let (disk_only, disk_kind) = EmulatedTrustRoot::with_off_disk_rot(disk_key, None).unwrap();
        assert_eq!(disk_kind, RootOfTrustKind::EmulatedSoftware);
        assert!(!disk_kind.protects_against_disk_theft());
        assert_eq!(
            disk_only.unseal(b"companion", &sealed),
            Err(RootOfTrustError::AuthenticationFailed)
        );
    }
}
