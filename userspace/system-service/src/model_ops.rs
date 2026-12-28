// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! The device's model management verbs.
//!
//! WHAT THIS MODULE IS FOR: the platform publishes a catalogue of the models
//! it may run, and the device holds some of them. This module answers the five
//! questions a caller may ask about that pair -- what this device holds, and
//! how one named model is installed, removed, made resident or released -- and
//! every answer it gives is a measurement of the device rather than a claim
//! about what should have happened.
//!
//! WHY the verbs live in the inference service and not in the app: the model
//! namespace is the platform's and the catalogue is the platform's. An app that
//! counted files or resolved paths on its own would be answering a different
//! question from the one that was asked, and its answer would change the
//! moment the platform's own view of the model changed.
//!
//! WHY an install is a trust decision and not a copy: the bytes of a model
//! arrive on the device by an offline import, and the file the device holds is
//! already the file the catalogue described. What an install adds is the
//! person's decision that this device may run it, and the platform records that
//! decision against the bytes the filesystem reports for the file.
//!
//! Strictly `#![no_std]`, zero heap allocation: every buffer is a fixed
//! window, and an answer that does not fit its window is cut rather than
//! truncated in the middle of a number.

use crate::artifact_lifecycle;
use crate::catalogue;
use crate::gguf;
use crate::weights;
use interos_std as std;

/// How many times a removal is measured before the service says it did not
/// happen.
///
/// WHY the budget is bounded: the storage service acts on its own task, and a
/// wait without a bound is a service that has stopped answering. A removal
/// that has not landed within the budget is reported as not removed, which is
/// the truth at that moment.
const REMOVAL_WAIT_PASSES: usize = 512;
/// How many publication observations a named install may wait for.
const PUBLICATION_WAIT_PASSES: usize = 4096;
/// How many registry-record observations an install or removal may wait for.
const REGISTRY_WAIT_PASSES: usize = 512;

/// Whether a message kind is one of this module's verbs.
pub fn is_model_verb(msg_type: u32) -> bool {
    matches!(
        msg_type,
        std::ai::MSG_TYPE_MODEL_LIST
            | std::ai::MSG_TYPE_MODEL_INSTALL
            | std::ai::MSG_TYPE_MODEL_UNINSTALL
            | std::ai::MSG_TYPE_MODEL_LOAD
            | std::ai::MSG_TYPE_MODEL_UNLOAD
    )
}

/// Answers a model-management request.
///
/// Returns whether the kind was one of this module's verbs, so the caller can
/// stop before the inference routes read the request as a prompt.
pub fn handle(sender_task_id: u64, msg_type: u32, payload: &[u8]) -> bool {
    match msg_type {
        std::ai::MSG_TYPE_MODEL_LIST => {
            list(sender_task_id);
            true
        }
        std::ai::MSG_TYPE_MODEL_INSTALL => {
            install(sender_task_id, msg_type, payload);
            true
        }
        std::ai::MSG_TYPE_MODEL_UNINSTALL => {
            uninstall(sender_task_id, msg_type, payload);
            true
        }
        std::ai::MSG_TYPE_MODEL_LOAD => {
            load(sender_task_id, msg_type, payload);
            true
        }
        std::ai::MSG_TYPE_MODEL_UNLOAD => {
            unload(sender_task_id, msg_type, payload);
            true
        }
        _ => false,
    }
}

/// Answers with one sentence, over the channel when there is one.
///
/// WHY the answer carries the verb: the five verbs share one answer type, and
/// a caller that had two requests outstanding could not tell which one this
/// answer belonged to. The verb travels in the notice that names the channel.
fn reply(sender_task_id: u64, verb: u32, status: u32, message: &[u8]) {
    let mut tx_buf = [0u8; 1024];
    if !crate::stream_model_answer(sender_task_id, verb, status, message) {
        crate::emit_response_as(sender_task_id, status, verb, message, &mut tx_buf);
    }
}

/// The catalogue entry the request names, or the reason the request cannot be
/// answered about a model at all.
fn entry_or_refusal<'a>(
    payload: &[u8],
    out: &'a mut [u8; 320],
) -> Result<catalogue::ModelEntry, (u32, &'a [u8])> {
    let id = match core::str::from_utf8(payload) {
        Ok(id) if !id.is_empty() => id,
        _ => {
            let mut notice = crate::Notice::new(out);
            notice.word(b"No model was named: the request carried no identifier.");
            return Err((std::ai::STATUS_UNAVAILABLE, notice.finish()));
        }
    };
    let mut entries = [catalogue::ModelEntry::EMPTY; catalogue::MAX_MODELS];
    let count = catalogue::load(&mut entries);
    let found = entries[..count]
        .iter()
        .find(|entry| entry.id_str() == id)
        .copied();
    match found {
        Some(entry) => Ok(entry),
        None => {
            let mut notice = crate::Notice::new(out);
            notice.word(b"The catalogue names no model with that identifier.");
            notice.word(b" The catalogue lists ");
            notice.number(count as u32);
            notice.word(b" model(s).");
            Err((std::ai::STATUS_UNAVAILABLE, notice.finish()))
        }
    }
}

/// The refusal the platform's own admission decision carries.
fn admission_refusal<'a>(
    entry: &catalogue::ModelEntry,
    out: &'a mut [u8; 320],
) -> Option<(u32, &'a [u8])> {
    if entry.admission != catalogue::ADMISSION_REFUSED {
        return None;
    }
    let mut notice = crate::Notice::new(out);
    notice.word(b"The platform will not run this model: ");
    notice.word(entry.refusal_reason_str().as_bytes());
    Some((std::ai::STATUS_UNAVAILABLE, notice.finish()))
}

/// Whether one observed publication may acknowledge the request.
pub(crate) fn publication_satisfies(
    identity: &artifact_lifecycle::PublishedArtifact,
    after_generation: Option<u64>,
) -> bool {
    after_generation
        .map(|previous| identity.generation > previous)
        .unwrap_or(true)
}

/// Waits for one current publication with the required identity.
///
/// WHY the request-and-poll shape is used: the storage service has filesystem
/// and lifecycle authority but no IPC send authority. The publication itself
/// is therefore the acknowledgement, and the caller measures that state rather
/// than inventing a reply channel the service does not hold.
fn wait_for_publication(
    path: &str,
    expected_size: u64,
    expected_digest: [u8; 32],
    after_generation: Option<u64>,
) -> Option<artifact_lifecycle::PublishedArtifact> {
    for _ in 0..PUBLICATION_WAIT_PASSES {
        if let Some(identity) = artifact_lifecycle::observe_published(path) {
            let is_new_generation = publication_satisfies(&identity, after_generation);
            if is_new_generation
                && identity.size == expected_size
                && identity.payload_id == expected_digest
            {
                return Some(identity);
            }
        }
        std::yield_now();
    }
    None
}

/// Waits for the device's published registry record to reach a required state.
fn wait_for_registry_state(model_id: &str, mut accepted: impl FnMut(u8) -> bool) -> bool {
    for _ in 0..REGISTRY_WAIT_PASSES {
        if let Some(state) = catalogue::registry_state_for(model_id) {
            if accepted(state) {
                return true;
            }
        }
        std::yield_now();
    }
    false
}

/// Lists the models this device holds.
///
/// WHY the record is the platform's own comparison and not a directory
/// listing: a listing says which files are on the device and nothing else. It
/// cannot say whether the file is the one the platform published, whether the
/// platform will run it, or why it will not.
fn list(sender_task_id: u64) {
    let mut entries = [catalogue::ModelEntry::EMPTY; catalogue::MAX_MODELS];
    let (count, dropped) = catalogue::load_and_observe_with_drops(&mut entries);
    if count == 0 {
        reply(
            sender_task_id,
            std::ai::MSG_TYPE_MODEL_LIST,
            std::ai::STATUS_UNAVAILABLE,
            b"This device read no model catalogue, so it can say nothing about the models it holds.",
        );
        return;
    }
    let mut buf = [0u8; catalogue::MAX_STATE_BYTES];
    let len = catalogue::render_state(&entries[..count], count, dropped, &mut buf);
    if len == 0 {
        reply(
            sender_task_id,
            std::ai::MSG_TYPE_MODEL_LIST,
            std::ai::STATUS_ERROR,
            b"The model registry could not be rendered for this device.",
        );
        return;
    }
    reply(
        sender_task_id,
        std::ai::MSG_TYPE_MODEL_LIST,
        std::ai::STATUS_SUCCESS,
        &buf[..len],
    );
}

/// Installs one named model on this device.
///
/// WHY the request names a model and not a file: the catalogue's own
/// `device_path` is the only path the platform acts on, and a request that
/// could name a path could put any file into the model namespace.
///
/// WHY the storage service performs the publication: it alone holds lifecycle
/// authority. This service asks it to publish, measures the resulting
/// descriptor-bound generation, and grants trust only to that exact identity.
fn install(sender_task_id: u64, verb: u32, payload: &[u8]) {
    let mut text = [0u8; 320];
    let entry = match entry_or_refusal(payload, &mut text) {
        Ok(entry) => entry,
        Err((status, message)) => {
            reply(sender_task_id, verb, status, message);
            return;
        }
    };
    if let Some((status, message)) = admission_refusal(&entry, &mut text) {
        reply(sender_task_id, verb, status, message);
        return;
    }
    let path = entry.device_path_str();
    let before = artifact_lifecycle::observe_published(path);
    let already_published = before.is_some_and(|identity| {
        identity.size == entry.size_bytes && identity.payload_id == entry.digest
    });
    // A matching current generation is an adoption: the request grants trust
    // to that publication. Any other pre-request state means this request may
    // publish a replacement, so the old generation cannot satisfy the wait.
    let after_generation = if already_published {
        None
    } else {
        Some(before.map_or(0, |identity| identity.generation))
    };

    // The storage service checks the catalogue digest against the final path
    // and every fixed import tree. A path of the right length is not enough,
    // and the requester does not get to name a candidate path.
    if std::ipc_send(
        std::ai::SERVICE_STORAGE_TASK_ID,
        std::ai::MSG_TYPE_MODEL_INSTALL,
        payload,
    )
    .is_err()
    {
        let mut notice = crate::Notice::new(&mut text);
        notice.word(b"The storage service would not take the publication request.");
        reply(sender_task_id, verb, std::ai::STATUS_ERROR, notice.finish());
        return;
    }

    let Some(published) =
        wait_for_publication(path, entry.size_bytes, entry.digest, after_generation)
    else {
        let mut notice = crate::Notice::new(&mut text);
        notice.word(b"The model bytes did not match the catalogue, or the publication did not complete. Trust was not granted.");
        reply(sender_task_id, verb, std::ai::STATUS_ERROR, notice.finish());
        return;
    };
    if !wait_for_registry_state(entry.id_str(), |state| state == catalogue::STATE_INSTALLED) {
        let mut notice = crate::Notice::new(&mut text);
        notice.word(b"The model was published, but the device registry did not report that publication. Trust was not granted.");
        reply(sender_task_id, verb, std::ai::STATUS_ERROR, notice.finish());
        return;
    }
    // The trust decision names the exact generation the kernel published. A
    // later publication at the same path receives a fresh decision.
    if crate::trust_current_published_artifact(
        path,
        (entry.size_bytes, entry.digest, published.generation),
    )
    .is_none()
    {
        let mut notice = crate::Notice::new(&mut text);
        notice.word(b"The published model artifact could not be bound to the trust decision.");
        reply(sender_task_id, verb, std::ai::STATUS_ERROR, notice.finish());
        return;
    }
    crate::note_model_namespace_changed();
    let mut notice = crate::Notice::new(&mut text);
    notice.word(b"Model installed: ");
    notice.word(entry.id_str().as_bytes());
    notice.word(b", ");
    notice.byte_count(published.size);
    notice.word(b" bytes at ");
    notice.word(path.as_bytes());
    notice.word(b".");
    reply(
        sender_task_id,
        verb,
        std::ai::STATUS_SUCCESS,
        notice.finish(),
    );
}

/// Reclaims resident model cache, trust state, and namespace state after an
/// installed model file is removed from the device.
fn reclaim_uninstalled_model(path: &str) {
    // Revoking trust also unloads the backend model and every session and
    // resident cache derived from the revoked publication.
    let _ = crate::revoke_model_trust(path);
    crate::note_model_namespace_changed();
}

fn model_file_absent(error: i64) -> bool {
    #[cfg(target_arch = "x86_64")]
    { error == -8 }
    #[cfg(not(target_arch = "x86_64"))]
    { error == -2 }
}

/// Whether a request names the platform's own local model slot.
///
/// WHY the name is the platform's and not the catalogue's: the slot holds
/// whatever the person imported onto the device, so the catalogue does not
/// publish it. The verbs still have to be able to name it, because a request
/// that carried a path would let the caller choose which file the platform
/// removes.
fn names_local_slot(payload: &[u8]) -> bool {
    payload == std::ai::MODEL_LOCAL_SLOT_ID.as_bytes()
}

/// Removes one named model from this device.
///
/// WHY the storage service does the removal: it holds filesystem write
/// authority over the model namespace, and an inference service given that
/// authority would put a write door in front of everything a model is fed.
fn uninstall(sender_task_id: u64, verb: u32, payload: &[u8]) {
    // WHY the local slot is answered before the catalogue is read: the slot
    // holds whatever the person imported, so the catalogue does not name it,
    // and a reader that looked for it there would refuse a removal the
    // platform can carry out.
    if names_local_slot(payload) {
        uninstall_local_slot(sender_task_id, verb, payload);
        return;
    }
    let mut text = [0u8; 320];
    let entry = match entry_or_refusal(payload, &mut text) {
        Ok(entry) => entry,
        Err((status, message)) => {
            reply(sender_task_id, verb, status, message);
            return;
        }
    };
    let path = entry.device_path_str();
    if std::ipc_send(std::ai::SERVICE_STORAGE_TASK_ID, verb, payload).is_err() {
        reply(
            sender_task_id,
            verb,
            std::ai::STATUS_ERROR,
            b"The storage service would not take the removal request.",
        );
        return;
    }
    // The answer is a measurement: nothing comes back from the storage
    // service, so the only fact available is whether the file is still there.
    let mut stat_buf = [0u8; std::FILE_STAT_BYTES];
    // x86 uses the sovereign syscall error vocabulary; ARM/RISC-V return
    // errno values. Permission and I/O errors are not evidence of deletion.
    let mut removed = false;
    for _ in 0..REMOVAL_WAIT_PASSES {
        match std::fs_stat(path, &mut stat_buf) {
            Err(error) if model_file_absent(error) => { removed = true; break; }
            Err(_) => {
                reply(sender_task_id, verb, std::ai::STATUS_ERROR,
                    b"Removal could not be verified: the model namespace could not be read.");
                return;
            }
            Ok(_) => std::yield_now(),
        }
    }
    if removed {
        // The kernel has revoked every generation associated with the public
        // path. Reclaim the trust decision, resident caches, backend load, and
        // sessions before reporting success.
        reclaim_uninstalled_model(path);
        let registry_updated = wait_for_registry_state(entry.id_str(), |state| {
            state == catalogue::STATE_ABSENT || state == catalogue::STATE_REFUSED
        });
        if !registry_updated {
            let mut notice = crate::Notice::new(&mut text);
            notice.word(b"The model publication was revoked, but the device registry did not report the removal.");
            reply(sender_task_id, verb, std::ai::STATUS_ERROR, notice.finish());
            return;
        }
        let mut notice = crate::Notice::new(&mut text);
        notice.word(b"Model removed: ");
        notice.word(entry.id_str().as_bytes());
        notice.word(b" is no longer on the device.");
        reply(sender_task_id, verb, std::ai::STATUS_SUCCESS, notice.finish());
    } else {
        let mut notice = crate::Notice::new(&mut text);
        notice.word(b"The model is still on the device: the storage service did not remove ");
        notice.word(path.as_bytes());
        notice.word(b".");
        reply(sender_task_id, verb, std::ai::STATUS_ERROR, notice.finish());
    }
}

/// Removes the platform's own local model slot.
///
/// WHY the slot is removed the way a catalogue model's is: the slot holds a
/// model publication, and the kernel refuses an ordinary unlink of a model
/// artifact path. The storage service holds the lifecycle authority, so it
/// revokes the publication and the file goes with it.
///
/// WHY the registry is not consulted: the record names the catalogue's models,
/// and the local slot is not one of them. A reader that waited for the record
/// to change would wait for a line that was never there.
fn uninstall_local_slot(sender_task_id: u64, verb: u32, payload: &[u8]) {
    let mut text = [0u8; 320];
    let path = crate::gguf::PATH_LOCAL_MODEL_DATA;
    let mut stat_buf = [0u8; std::FILE_STAT_BYTES];
    // WHY the slot is measured before the request: a removal of something the
    // device never held is not a removal, and the answer has to say which of
    // the two happened.
    let held_before = std::fs_stat(path, &mut stat_buf).is_ok();
    if std::ipc_send(std::ai::SERVICE_STORAGE_TASK_ID, verb, payload).is_err() {
        reply(
            sender_task_id,
            verb,
            std::ai::STATUS_ERROR,
            b"The storage service would not take the removal request.",
        );
        return;
    }
    let mut removed = false;
    for _ in 0..REMOVAL_WAIT_PASSES {
        match std::fs_stat(path, &mut stat_buf) {
            Err(error) if model_file_absent(error) => {
                removed = true;
                break;
            }
            Err(_) => {
                reply(
                    sender_task_id,
                    verb,
                    std::ai::STATUS_ERROR,
                    b"Removal could not be verified: the model namespace could not be read.",
                );
                return;
            }
            Ok(_) => std::yield_now(),
        }
    }
    if !removed {
        let mut notice = crate::Notice::new(&mut text);
        notice.word(b"The local model is still on the device: the storage service did not remove ");
        notice.word(path.as_bytes());
        notice.word(b".");
        reply(sender_task_id, verb, std::ai::STATUS_ERROR, notice.finish());
        return;
    }
    // The kernel has revoked every generation associated with the public
    // path. Reclaim the trust decision, resident caches, backend load, and
    // sessions before reporting success.
    reclaim_uninstalled_model(path);
    let mut notice = crate::Notice::new(&mut text);
    if held_before {
        notice.word(b"Model removed: the platform's local model slot is no longer on the device.");
        reply(
            sender_task_id,
            verb,
            std::ai::STATUS_SUCCESS,
            notice.finish(),
        );
    } else {
        notice.word(b"There was no local model on the device to remove.");
        reply(
            sender_task_id,
            verb,
            std::ai::STATUS_UNAVAILABLE,
            notice.finish(),
        );
    }
}

/// Makes one named model resident.
///
/// WHY resident means "its own geometry is held and the next run does not
/// re-read it": the device keeps one model's tensor table at a time, and the
/// table is the file's own declaration of what it holds. Nothing here reads a
/// tensor, and the answer says so.
fn load(sender_task_id: u64, verb: u32, payload: &[u8]) {
    let mut text = [0u8; 320];
    let entry = match entry_or_refusal(payload, &mut text) {
        Ok(entry) => entry,
        Err((status, message)) => {
            reply(sender_task_id, verb, status, message);
            return;
        }
    };
    if let Some((status, message)) = admission_refusal(&entry, &mut text) {
        reply(sender_task_id, verb, status, message);
        return;
    }
    let path = entry.device_path_str();
    // The trust record is the record of the install decision: a model that was
    // never installed on this device has no bytes this device may run.
    if !crate::is_model_trusted(path) {
        let mut notice = crate::Notice::new(&mut text);
        notice.word(b"The model is not installed on this device: install it before it can be made resident.");
        reply(sender_task_id, verb, std::ai::STATUS_UNAVAILABLE, notice.finish());
        return;
    }
    let fd = match std::fs_open(path, std::FS_READ) {
        Ok(fd) => fd,
        Err(_) => {
            reply(
                sender_task_id,
                verb,
                std::ai::STATUS_UNAVAILABLE,
                b"The model's file could not be opened for reading.",
            );
            return;
        }
    };
    if crate::verified_open_model(path, fd).is_none() {
        let _ = std::fs_close(fd);
        crate::invalidate_resident_model_cache();
        let _ = crate::revoke_model_trust(path);
        reply(sender_task_id, verb, std::ai::STATUS_ERROR,
            b"Model load refused: artifact no longer matches its trusted bytes.");
        return;
    }
    let table = {
        let mut stream = gguf::GgufStream::buffered_from_file(fd);
        weights::TensorTable::walk(&mut stream)
    };
    let table = match table {
        Ok(table) => table,
        Err(_) => {
            let _ = std::fs_close(fd);
            let mut notice = crate::Notice::new(&mut text);
            notice.word(b"The model's file could not be walked: its header, metadata or tensor table did not read.");
            reply(sender_task_id, verb, std::ai::STATUS_UNAVAILABLE, notice.finish());
            return;
        }
    };
    let info = {
        let mut stream = gguf::GgufStream::buffered_from_file(fd);
        gguf::read_model_info_stream(&mut stream)
    };
    // WHY the identity is read before the descriptor is closed: the
    // configuration walk stops at the vocabulary, and the resident description
    // of a file is what the platform knows about it -- a file that names its own
    // type after its vocabulary has not been named yet.
    let mut info = match info {
        Ok(info) => info,
        Err(_) => {
            let _ = std::fs_close(fd);
            let mut notice = crate::Notice::new(&mut text);
            notice.word(b"The model's file states no geometry this platform can read.");
            reply(sender_task_id, verb, std::ai::STATUS_UNAVAILABLE, notice.finish());
            return;
        }
    };
    // WHY the identity is folded in here: the walk that reached the tensor
    // table already passed the keys the file states after its vocabulary, and
    // the resident description of a file is what the platform knows about it.
    info.merge_identity(&table.identity);
    let _ = std::fs_close(fd);
    let tensors = table.count();
    let held = table.held_bytes();
    // WHY the refusal is reported rather than swallowed: "resident" is the
    // device's promise that the next run does not walk the table again, and a
    // table longer than the resident cache holds cannot make that promise. The
    // file is still installed and still runnable; it is the cache that cannot
    // hold it, and the answer says so with both numbers.
    if !crate::set_resident_model_cache(path, &table, &info) {
        let mut notice = crate::Notice::new(&mut text);
        notice.word(b"The model's file states ");
        notice.number(tensors as u32);
        notice.word(b" tensors and this device's resident cache holds ");
        notice.number(crate::inference::RESIDENT_TENSOR_CAP as u32);
        notice.word(b": the table is not resident, and every run walks it again.");
        reply(sender_task_id, verb, std::ai::STATUS_UNAVAILABLE, notice.finish());
        return;
    }
    let mut notice = crate::Notice::new(&mut text);
    notice.word(b"Model resident: ");
    notice.word(entry.id_str().as_bytes());
    notice.word(b", ");
    notice.number(tensors as u32);
    notice.word(b" tensor(s) held, ");
    notice.byte_count(held as u64);
    notice.word(b" bytes of the table. No tensor of the model was read.");
    reply(sender_task_id, verb, std::ai::STATUS_SUCCESS, notice.finish());
}

/// What the device held for one model path, and what releasing it achieved.
///
/// WHY the outcome is measured and not assumed: an unload answers with a fact
/// about the device, and the device holds a model in two places -- the resident
/// tensor cache `LOAD` fills, and the backend's loaded model a run creates,
/// with the broker ledger's reservation for its bytes. Only the measurement
/// says which of those existed and whether every one of them was let go.
enum ModelRelease {
    /// The model was resident, loaded, or both, and every hold the device
    /// held for it is released: the resident table is gone, and where the
    /// backend held a loaded model, its handle and the ledger's reservation
    /// for its bytes are gone with it.
    Released,
    /// The device held neither a resident table nor a loaded model for this
    /// path. Nothing was changed, and no other model's hold was touched.
    NotHeld,
    /// The backend refused to release the loaded model. The caller must not
    /// answer that the model was released.
    BackendRefused,
}

/// Releases every hold one model path has on the device.
///
/// WHY both halves are released here: the resident cache and the backend load
/// are made by different verbs -- `LOAD` fills the cache, and a run loads the
/// model into the backend and charges the ledger for its bytes -- so a model
/// can be held by one half, the other, or both. Releasing only the cache
/// leaves the backend holding bytes the ledger still charges for, and an
/// answer that says "released" would be false at the accounting layer. This
/// is the same combined release that replacement, revocation and admission
/// failure already use (`unload_model_everywhere`), reached through the same
/// path-to-handle lookup `invalidate_model_runtime` uses.
///
/// WHY "not held" changes nothing: the device holds one resident table at a
/// time, so a release that found nothing must not invalidate caches or touch
/// the ledger -- doing so could destroy a *different* model's hold or its
/// accounting.
fn release_model_hold(path: &str) -> ModelRelease {
    let resident = crate::get_resident_model_cache(path).is_some();
    let handle = {
        let backend = crate::NATIVE_GGUF_BACKEND.lock();
        backend.active_model_by_path(path).map(|(handle, _, _, _)| handle)
    };
    if !resident && handle.is_none() {
        return ModelRelease::NotHeld;
    }
    if resident {
        crate::invalidate_resident_model_cache();
    }
    if let Some(handle) = handle {
        // WHY the ledger release is not conditional on the backend's answer:
        // the two sides are reclaimed together so neither keeps charging for
        // bytes the other let go, and the ledger's release is idempotent for
        // a handle it never charged.
        if !crate::unload_model_everywhere(handle) {
            return ModelRelease::BackendRefused;
        }
    }
    ModelRelease::Released
}

/// Releases the named model from the device.
///
/// WHY the answer names both halves: the device holds one model's table at a
/// time and may additionally hold its loaded model and the ledger's
/// reservation for it, so the answer says the model is no longer resident and
/// that no loaded model or reservation of it remains -- but only once the
/// release of every held half has been measured to have happened.
fn unload(sender_task_id: u64, verb: u32, payload: &[u8]) {
    let mut text = [0u8; 320];
    let entry = match entry_or_refusal(payload, &mut text) {
        Ok(entry) => entry,
        Err((status, message)) => {
            reply(sender_task_id, verb, status, message);
            return;
        }
    };
    let path = entry.device_path_str();
    match release_model_hold(path) {
        ModelRelease::Released => {
            let mut notice = crate::Notice::new(&mut text);
            notice.word(b"Model released: ");
            notice.word(entry.id_str().as_bytes());
            notice.word(
                b" is no longer resident, and no loaded model or resource \
                 reservation of it remains on the device.",
            );
            reply(sender_task_id, verb, std::ai::STATUS_SUCCESS, notice.finish());
        }
        ModelRelease::NotHeld => {
            let mut notice = crate::Notice::new(&mut text);
            notice.word(
                b"The model was neither resident nor loaded on this device, \
                 so nothing was released.",
            );
            reply(sender_task_id, verb, std::ai::STATUS_UNAVAILABLE, notice.finish());
        }
        ModelRelease::BackendRefused => {
            let mut notice = crate::Notice::new(&mut text);
            notice.word(b"The model could not be released: the backend refused to unload ");
            notice.word(entry.id_str().as_bytes());
            notice.word(b".");
            reply(sender_task_id, verb, std::ai::STATUS_ERROR, notice.finish());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removal_requires_the_architectures_not_found_error() {
        #[cfg(target_arch = "x86_64")]
        assert!(model_file_absent(-8));
        #[cfg(not(target_arch = "x86_64"))]
        assert!(model_file_absent(-2));
        assert!(!model_file_absent(-13));
        assert!(!model_file_absent(-1));
        assert!(!model_file_absent(-12));
    }

    #[test]
    fn a_replacement_cannot_accept_the_generation_from_before_its_request() {
        let old = artifact_lifecycle::PublishedArtifact {
            generation: 7,
            size: 4096,
            payload_id: [9u8; 32],
        };
        let new = artifact_lifecycle::PublishedArtifact {
            generation: 8,
            ..old
        };
        assert!(!publication_satisfies(&old, Some(7)));
        assert!(publication_satisfies(&new, Some(7)));
        // An adoption has no replacement boundary, so the current generation
        // is the one the request names.
        assert!(publication_satisfies(&old, None));
    }

    #[test]
    fn the_model_verbs_are_the_ones_the_sdk_names() {
        assert!(is_model_verb(std::ai::MSG_TYPE_MODEL_LIST));
        assert!(is_model_verb(std::ai::MSG_TYPE_MODEL_INSTALL));
        assert!(is_model_verb(std::ai::MSG_TYPE_MODEL_UNINSTALL));
        assert!(is_model_verb(std::ai::MSG_TYPE_MODEL_LOAD));
        assert!(is_model_verb(std::ai::MSG_TYPE_MODEL_UNLOAD));
        assert!(!is_model_verb(std::ai::MSG_TYPE_EMBED));
        assert!(!is_model_verb(std::ai::MSG_TYPE_GENERATE));
    }

    #[test]
    fn the_local_model_slot_is_named_by_the_platform_and_not_by_the_catalogue() {
        // WHY this matters: the slot holds whatever the person imported, so
        // the catalogue does not publish it and a reader that looked for it
        // there would refuse a removal the platform can carry out.
        assert!(names_local_slot(std::ai::MODEL_LOCAL_SLOT_ID.as_bytes()));
        assert!(!names_local_slot(b"kokoro-82m"));
        assert!(!names_local_slot(b""));
        assert!(!names_local_slot(b"local-model-2"));
    }

    #[test]
    fn a_request_that_names_no_model_is_refused_rather_than_answered_about_one() {
        let mut text = [0u8; 320];
        let (status, message) = entry_or_refusal(b"", &mut text).err().expect("no model named");
        assert_eq!(status, std::ai::STATUS_UNAVAILABLE);
        assert!(core::str::from_utf8(message).unwrap_or("").contains("No model was named"));
    }

    #[test]
    fn a_request_that_names_a_model_the_catalogue_does_not_hold_is_refused() {
        let mut text = [0u8; 320];
        let (status, message) =
            entry_or_refusal(b"no-such-model", &mut text).err().expect("no such model");
        assert_eq!(status, std::ai::STATUS_UNAVAILABLE);
        let sentence = core::str::from_utf8(message).unwrap_or("");
        assert!(sentence.contains("names no model with that identifier"));
    }

    #[test]
    fn a_refused_model_carries_the_platform_s_own_reason() {
        let mut entry = catalogue::ModelEntry::EMPTY;
        entry.admission = catalogue::ADMISSION_REFUSED;
        catalogue::set_reason(&mut entry, "the graph is unwalkable");
        let mut text = [0u8; 320];
        let (status, message) = admission_refusal(&entry, &mut text).expect("refused");
        assert_eq!(status, std::ai::STATUS_UNAVAILABLE);
        let sentence = core::str::from_utf8(message).unwrap_or("");
        assert!(sentence.contains("The platform will not run this model"), "{sentence:?}");
        assert!(sentence.contains("the graph is unwalkable"));
    }

    /// The state a generation run leaves behind: the native backend holds a
    /// model loaded from `path` under `handle`, and the broker ledger charges
    /// the model's resident bytes to that handle and binds one session to it.
    ///
    /// WHY the record is placed directly: a real backend load walks a real
    /// GGUF file, and this case is about what an unload reclaims afterwards.
    /// The ledger side goes through the ledger's own admission calls, so the
    /// reservation is one the platform would really have charged.
    fn fabricate_loaded_model_with_reservation(
        path: &str,
        handle: u64,
        estimate: crate::backend::ResourceEstimate,
    ) -> u64 {
        {
            let mut backend = crate::NATIVE_GGUF_BACKEND.lock();
            let slot = backend
                .models
                .iter_mut()
                .find(|model| !model.active)
                .expect("a free backend model slot");
            *slot = crate::backend::LoadedModelRecord::default();
            slot.handle = handle;
            slot.source[..path.len()].copy_from_slice(path.as_bytes());
            slot.source_len = path.len();
            slot.active = true;
        }
        crate::with_broker_ledger(|ledger| {
            ledger
                .reserve_resident_for(handle, estimate)
                .expect("the resident reservation is admitted");
            ledger
                .create_session_for_model(42, 1, handle, estimate)
                .expect("the bound session is admitted")
        })
    }

    /// MODEL UNLOAD's reclaim releases the backend handle and the ledger's
    /// reservation, not just the caches.
    ///
    /// WHY this case exists: the unload verb once cleared the resident caches
    /// alone, so a model a run had loaded kept its backend handle and its
    /// ledger reservation after the device answered "Model released". The
    /// accounting layer still charged for bytes nobody held.
    #[test]
    fn the_unload_reclaim_releases_the_backend_handle_and_the_ledger_reservation() {
        let _lock = crate::tests::TEST_CANCEL_LOCK.lock().unwrap();
        // A ledger at its baseline: nothing charged before the run's state
        // is fabricated, so every byte after the release is measurable.
        crate::reset_broker_ledger(1 << 30, 0, 0);
        let path = "/storage/models/unload-reclaim-test.gguf";
        let estimate = crate::backend::ResourceEstimate {
            model_weights: 4096,
            tokenizer: 256,
            runtime_overhead: 128,
            kv_cache: 1024,
            ..crate::backend::ResourceEstimate::ZERO
        };
        let resident = estimate.resident_bytes().expect("the estimate sums");
        let session = estimate.session_bytes().expect("the estimate sums");
        assert!(resident > 0 && session > 0);
        let _session_id = fabricate_loaded_model_with_reservation(path, 77, estimate);
        assert_eq!(
            crate::with_broker_ledger(|ledger| ledger.model_resident_bytes(77)),
            Some(resident),
            "the fabricated reservation is not the one the ledger charged"
        );

        // The MODEL UNLOAD-equivalent call.
        assert!(
            matches!(release_model_hold(path), ModelRelease::Released),
            "the release did not report every hold reclaimed"
        );

        // (a) The ledger's reservation is gone and its counters are back to
        // the baseline they were at before the run.
        crate::with_broker_ledger(|ledger| {
            assert_eq!(
                ledger.model_resident_bytes(77),
                None,
                "the ledger still charges the unloaded model's handle"
            );
            assert_eq!(
                ledger.resident_bytes(),
                0,
                "the ledger's resident bytes did not return to baseline"
            );
            assert_eq!(
                ledger.session_bytes(),
                0,
                "the session bound to the handle was not reaped"
            );
            assert_eq!(
                ledger.active_sessions(),
                0,
                "a session bound to the unloaded model survived the release"
            );
        });

        // (b) The backend no longer holds the model: no active record for the
        // path, and no active record under the handle anywhere in the table.
        let backend = crate::NATIVE_GGUF_BACKEND.lock();
        assert!(
            backend.active_model_by_path(path).is_none(),
            "the backend still reports an active model at the unloaded path"
        );
        assert!(
            backend.models.iter().all(|model| !(model.active && model.handle == 77)),
            "the backend's model record for the unloaded handle survived"
        );
    }

    /// A release of a model the device does not hold fails by name and leaves
    /// the ledger's accounting untouched.
    ///
    /// WHY this case exists: "released" must never be answered for a model
    /// that was not held, and the failed release must not disturb another
    /// model's reservation -- the device holds one resident table at a time,
    /// so a blind reclaim could destroy a different model's hold.
    #[test]
    fn the_unload_reclaim_of_a_model_the_device_does_not_hold_changes_nothing() {
        let _lock = crate::tests::TEST_CANCEL_LOCK.lock().unwrap();
        crate::reset_broker_ledger(1 << 30, 0, 0);
        let estimate = crate::backend::ResourceEstimate {
            model_weights: 2048,
            tokenizer: 128,
            ..crate::backend::ResourceEstimate::ZERO
        };
        let resident = estimate.resident_bytes().expect("the estimate sums");
        // Another model's reservation that must survive the unheld release.
        crate::with_broker_ledger(|ledger| {
            ledger
                .reserve_resident_for(99, estimate)
                .expect("the other model's reservation is admitted");
        });
        let charged_before = crate::with_broker_ledger(|ledger| ledger.resident_bytes());
        assert_eq!(charged_before, resident);

        // A path the backend never loaded and no resident cache names.
        assert!(
            matches!(
                release_model_hold("/storage/models/never-loaded-here.gguf"),
                ModelRelease::NotHeld
            ),
            "releasing a model the device does not hold must report that fact"
        );

        crate::with_broker_ledger(|ledger| {
            assert_eq!(
                ledger.resident_bytes(),
                charged_before,
                "the unheld release disturbed the ledger's accounting"
            );
            assert_eq!(
                ledger.model_resident_bytes(99),
                Some(resident),
                "the other model's reservation did not survive the unheld release"
            );
        });
    }
}
