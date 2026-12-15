// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Kernel-owned model-artifact publication used by the storage service.
//!
//! The storage service is the only service with authority to publish or revoke
//! a model artifact. This module does not make that authority ambient: it
//! stages candidate bytes below a model namespace, asks the kernel to hash and
//! publish them in one durable transaction, and asks the kernel to revoke a
//! publication through the descriptor that named it.
//!
//! Strictly `#![no_std]`, zero heap allocation: every path and byte window is
//! fixed, and a request that does not fit is refused rather than truncated.

use interos_std as std;

/// The platform-owned model namespace.
pub const DATA_MODEL_ROOT: &str = "/data/models/";
/// The person-owned model namespace.
pub const STORAGE_MODEL_ROOT: &str = "/storage/models/";
/// Staging area below the platform-owned model namespace.
pub const DATA_STAGING_ROOT: &str = "/data/models/.staging/";
/// Staging area below the person-owned model namespace.
pub const STORAGE_STAGING_ROOT: &str = "/storage/models/.staging/";

/// The largest staging path this module constructs.
pub const MAX_STAGING_PATH_BYTES: usize = 160;
/// Bytes moved from a source file into a staging candidate per filesystem call.
const COPY_CHUNK_BYTES: usize = 2048;

/// The immutable identity of one published generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishedArtifact {
    /// The kernel publication generation covered by this identity.
    pub generation: u64,
    /// The exact byte count of the published payload.
    pub size: u64,
    /// The SHA-256 payload identity measured by the kernel at publication.
    pub payload_id: [u8; 32],
}

/// Why a lifecycle operation did not complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactError {
    /// The requested final path is not a model-artifact path.
    InvalidTarget,
    /// The source file could not be opened or read.
    SourceUnavailable,
    /// A filesystem or kernel operation failed.
    Io,
    /// The copied bytes did not have the required length.
    SizeMismatch,
    /// The copied bytes did not have the required digest.
    DigestMismatch,
    /// The kernel refused the publication transaction.
    PublicationRefused,
    /// The path named no current publication.
    NotPublished,
}

/// Whether `path` names a final model-artifact path the lifecycle may act on.
///
/// WHY the extension is checked: the model namespaces also hold mutable
/// platform records such as `registry.state`. Publication authority is
/// authority over model payloads, not over every file below a model directory.
pub fn is_model_artifact_target(path: &str) -> bool {
    let Some((_, name)) = model_root_and_name(path) else {
        return false;
    };
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\0')
        && !name.contains("..")
        && (name.ends_with(".gguf") || name.ends_with(".bin"))
}

/// Splits a validated final model path into its namespace root and file name.
fn model_root_and_name(path: &str) -> Option<(&'static str, &str)> {
    if let Some(name) = path.strip_prefix(DATA_MODEL_ROOT) {
        return Some((DATA_MODEL_ROOT, name));
    }
    path.strip_prefix(STORAGE_MODEL_ROOT)
        .map(|name| (STORAGE_MODEL_ROOT, name))
}

/// Builds the staging path for a final model path.
///
/// WHY the final file name is retained: a candidate has to remain a model
/// payload on disk, and a fixed name unrelated to the target would make two
/// model publications share one staging inode.
pub fn staging_path_for<'a>(
    target: &str,
    out: &'a mut [u8; MAX_STAGING_PATH_BYTES],
) -> Option<&'a str> {
    if !is_model_artifact_target(target) {
        return None;
    }
    let (root, name) = model_root_and_name(target)?;
    let staging_root = match root {
        DATA_MODEL_ROOT => DATA_STAGING_ROOT,
        STORAGE_MODEL_ROOT => STORAGE_STAGING_ROOT,
        _ => return None,
    };
    if staging_root.len() + name.len() > out.len() {
        return None;
    }
    out[..staging_root.len()].copy_from_slice(staging_root.as_bytes());
    out[staging_root.len()..staging_root.len() + name.len()].copy_from_slice(name.as_bytes());
    core::str::from_utf8(&out[..staging_root.len() + name.len()]).ok()
}

/// The current publication at `path`, if the path names one.
///
/// WHY the identity is read through a descriptor: the generation is bound to
/// the inode the descriptor opened. A path lookup alone cannot say which
/// generation a replacement left at that name.
pub fn observe_published(path: &str) -> Option<PublishedArtifact> {
    let fd = std::fs_open(path, std::FS_READ).ok()?;
    let identity = std::fs_artifact_identity(fd).ok();
    let _ = std::fs_close(fd);
    identity_from_record(identity?)
}

/// Converts a decoded kernel identity into a current publication.
fn identity_from_record(identity: std::ArtifactIdentityRecord) -> Option<PublishedArtifact> {
    if identity.status != std::ARTIFACT_STATUS_PUBLISHED
        || identity.generation == 0
        || identity.size == 0
        || identity.payload_id == [0u8; 32]
    {
        return None;
    }
    Some(PublishedArtifact {
        generation: identity.generation,
        size: identity.size,
        payload_id: identity.payload_id,
    })
}

/// What the final path held before a replacement began.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExistingArtifact {
    Absent,
    Ordinary,
    Published(PublishedArtifact),
}

/// Measures the publication expectation for the path a replacement will replace.
fn existing_artifact(path: &str) -> ExistingArtifact {
    let Ok(fd) = std::fs_open(path, std::FS_READ) else {
        return ExistingArtifact::Absent;
    };
    let identity = std::fs_artifact_identity(fd).ok();
    let _ = std::fs_close(fd);
    match identity {
        Some(identity) => match identity_from_record(identity) {
            Some(published) => ExistingArtifact::Published(published),
            None => ExistingArtifact::Ordinary,
        },
        None => ExistingArtifact::Ordinary,
    }
}

/// Copies a source into private staging and returns the copied identity.
fn stage_source(
    source_path: &str,
    staging_path: &str,
) -> Result<(u32, u64, [u8; 32]), ArtifactError> {
    let source_fd =
        std::fs_open(source_path, std::FS_READ).map_err(|_| ArtifactError::SourceUnavailable)?;
    let candidate_fd = match std::fs_open(staging_path, std::FS_READ | std::FS_WRITE) {
        Ok(fd) => fd,
        Err(_) => {
            let _ = std::fs_close(source_fd);
            return Err(ArtifactError::Io);
        }
    };

    let mut hasher = std::crypto::Sha256::new();
    let mut copied = 0u64;
    let mut failed = false;
    loop {
        let mut chunk = [0u8; COPY_CHUNK_BYTES];
        let read = match std::fs_read(source_fd, &mut chunk) {
            Ok(read) => read,
            Err(_) => {
                failed = true;
                break;
            }
        };
        if read == 0 {
            break;
        }
        hasher.update(&chunk[..read]);
        let mut written = 0usize;
        while written < read {
            match std::fs_write(candidate_fd, &chunk[written..read]) {
                Ok(0) => {
                    failed = true;
                    break;
                }
                Ok(count) if count <= read - written => written += count,
                Ok(_) => {
                    failed = true;
                    break;
                }
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if failed {
            break;
        }
        copied = match copied.checked_add(read as u64) {
            Some(copied) => copied,
            None => {
                failed = true;
                break;
            }
        };
    }

    let _ = std::fs_close(source_fd);
    if failed {
        let _ = std::fs_close(candidate_fd);
        let _ = std::fs_unlink(staging_path);
        return Err(ArtifactError::Io);
    }
    if copied == 0 {
        let _ = std::fs_close(candidate_fd);
        let _ = std::fs_unlink(staging_path);
        return Err(ArtifactError::SizeMismatch);
    }
    if std::fs_fsync(candidate_fd).is_err() {
        let _ = std::fs_close(candidate_fd);
        let _ = std::fs_unlink(staging_path);
        return Err(ArtifactError::Io);
    }
    Ok((candidate_fd, copied, hasher.finalize()))
}

/// Publishes `source_path` as the current generation at `target_path`.
///
/// `expected_size` and `expected_digest` are the imported bytes' declared
/// identity. Either may be absent only for the local import route, whose
/// digest is measured while it is copied. The old generation and payload id
/// are captured immediately before the replacement and checked by the kernel,
/// so a stale publication cannot be replaced silently.
pub fn publish_source(
    source_path: &str,
    target_path: &str,
    expected_size: Option<u64>,
    expected_digest: Option<[u8; 32]>,
) -> Result<PublishedArtifact, ArtifactError> {
    if !is_model_artifact_target(target_path) || source_path.is_empty() {
        return Err(ArtifactError::InvalidTarget);
    }
    if expected_size == Some(0) || expected_digest == Some([0u8; 32]) {
        return Err(ArtifactError::InvalidTarget);
    }

    let old = existing_artifact(target_path);
    let (old_generation, old_payload_id) = match old {
        ExistingArtifact::Published(identity) => (identity.generation, identity.payload_id),
        ExistingArtifact::Absent | ExistingArtifact::Ordinary => (0, [0u8; 32]),
    };

    let mut staging_bytes = [0u8; MAX_STAGING_PATH_BYTES];
    let staging_path =
        staging_path_for(target_path, &mut staging_bytes).ok_or(ArtifactError::InvalidTarget)?;
    let (candidate_fd, copied_size, copied_digest) = stage_source(source_path, staging_path)?;
    if let Some(size) = expected_size {
        if copied_size != size {
            let _ = std::fs_close(candidate_fd);
            let _ = std::fs_unlink(staging_path);
            return Err(ArtifactError::SizeMismatch);
        }
    }
    if let Some(digest) = expected_digest {
        if copied_digest != digest {
            let _ = std::fs_close(candidate_fd);
            let _ = std::fs_unlink(staging_path);
            return Err(ArtifactError::DigestMismatch);
        }
    }

    let request = match std::ArtifactReplaceRequest::new(
        candidate_fd,
        old_generation,
        copied_size,
        old_payload_id,
        copied_digest,
        target_path,
    ) {
        Ok(request) => request,
        Err(_) => {
            let _ = std::fs_close(candidate_fd);
            let _ = std::fs_unlink(staging_path);
            return Err(ArtifactError::InvalidTarget);
        }
    };
    if std::fs_artifact_replace(&request).is_err() {
        let _ = std::fs_close(candidate_fd);
        let _ = std::fs_unlink(staging_path);
        return Err(ArtifactError::PublicationRefused);
    }

    // The candidate descriptor was bound to the publication by the kernel and
    // its write bit was removed in the same commit. Querying it is therefore
    // the descriptor-bound proof that this exact candidate is current.
    let identity = std::fs_artifact_identity(candidate_fd).ok();
    let _ = std::fs_close(candidate_fd);
    let Some(identity) = identity else {
        return Err(ArtifactError::PublicationRefused);
    };
    let published = identity_from_record(identity).ok_or(ArtifactError::PublicationRefused)?;
    if published.size != copied_size || published.payload_id != copied_digest {
        return Err(ArtifactError::PublicationRefused);
    }
    Ok(published)
}

/// Whether a filesystem error means that the named path does not exist.
fn file_not_found(error: i64) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        error == -8
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        error == -2
    }
}

/// Removes the model artifact at `target_path` through the lifecycle ABI.
///
/// A published path is revoked by the generation named by its descriptor. A
/// legacy ordinary file uses generation zero and the zero payload id, which
/// states explicitly that no publication is being revoked. The kernel removes
/// the public path and revokes every generation associated with it.
pub fn remove_target(target_path: &str) -> Result<(), ArtifactError> {
    if !is_model_artifact_target(target_path) {
        return Err(ArtifactError::InvalidTarget);
    }
    let fd = match std::fs_open(target_path, std::FS_READ) {
        Ok(fd) => fd,
        Err(error) if file_not_found(error) => return Err(ArtifactError::NotPublished),
        Err(_) => return Err(ArtifactError::Io),
    };
    let identity = std::fs_artifact_identity(fd).ok();
    let (generation, payload_id) = match identity {
        Some(identity) if identity.status == std::ARTIFACT_STATUS_PUBLISHED => {
            (identity.generation, identity.payload_id)
        }
        Some(_) => {
            let _ = std::fs_close(fd);
            return Err(ArtifactError::PublicationRefused);
        }
        None => (0, [0u8; 32]),
    };
    let request = std::ArtifactRemoveRequest::new(fd, generation, payload_id);
    let result = std::fs_artifact_remove(&request);
    let _ = std::fs_close(fd);
    result.map_err(|_| ArtifactError::PublicationRefused)
}

/// Removes stale staging candidates left by an interrupted import.
///
/// WHY startup is the right place: a power loss can leave a partial candidate
/// below `.staging`, but it cannot leave a partial publication at a final
/// path because publication is one durable kernel transaction. The next
/// publication truncates its own staging inode, and this sweep also releases
/// candidates no later request will use.
pub fn cleanup_staging() {
    for root in [DATA_STAGING_ROOT, STORAGE_STAGING_ROOT] {
        let directory = root.trim_end_matches('/');
        let mut listing = [0u8; 512];
        let Ok(read) = std::fs_list(directory, &mut listing) else {
            continue;
        };
        for line in listing[..read.min(listing.len())].split(|byte| *byte == b'\n') {
            let Some(name) = line.split(|byte| *byte == b'|').next() else {
                continue;
            };
            if name.len() < 5
                || name.contains(&b'/')
                || name.contains(&b'\\')
                || name.contains(&b'\0')
                || name.windows(2).any(|window| window == b"..")
                || !(name.ends_with(b".gguf") || name.ends_with(b".bin"))
            {
                continue;
            }
            let mut path_bytes = [0u8; MAX_STAGING_PATH_BYTES];
            if root.len() + name.len() > path_bytes.len() {
                continue;
            }
            path_bytes[..root.len()].copy_from_slice(root.as_bytes());
            path_bytes[root.len()..root.len() + name.len()].copy_from_slice(name);
            if let Ok(path) = core::str::from_utf8(&path_bytes[..root.len() + name.len()]) {
                let _ = std::fs_unlink(path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_final_model_payload_paths_are_publication_targets() {
        assert!(is_model_artifact_target("/data/models/one.gguf"));
        assert!(is_model_artifact_target("/storage/models/one.bin"));
        assert!(!is_model_artifact_target("/data/models/registry.state"));
        assert!(!is_model_artifact_target("/data/models/.staging/one.gguf"));
        assert!(!is_model_artifact_target("/data/other/one.gguf"));
        assert!(!is_model_artifact_target("/data/models/../one.gguf"));
    }

    #[test]
    fn a_staging_path_stays_in_the_targets_own_namespace() {
        let mut bytes = [0u8; MAX_STAGING_PATH_BYTES];
        assert_eq!(
            staging_path_for("/data/models/one.gguf", &mut bytes),
            Some("/data/models/.staging/one.gguf")
        );
        assert_eq!(
            staging_path_for("/storage/models/one.bin", &mut bytes),
            Some("/storage/models/.staging/one.bin")
        );
        assert_eq!(
            staging_path_for("/data/models/registry.state", &mut bytes),
            None
        );
    }
}
