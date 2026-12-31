// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

#![no_std]

// WHY `alloc` is linked here and nowhere else in this crate's dependants: the
// inference engine's scratch and KV cache are cut from the service's own
// `CapType::MemoryHeap` mapping, so `inference` needs `Vec`.
extern crate alloc;

// WHY the allocator is declared in the library and not in `src/bin/aid.rs`:
// a `#[global_allocator]` has to be in scope for the binary that links an
// allocating library, so putting it in `aid.rs` leaves the other daemons of this
// crate without one and they fail to compile -- which is the guarantee that
// keeps them honest, and it is kept by the kernel rather than by the link step:
// the grant lives in `kernel/src/services.rs::service_capability_policy`, where
// two services may hold `MemoryHeap` -- `ServiceId::Inference`, whose engine's
// scratch and KV cache are cut from the service's own mapping, and
// `ServiceId::Search`, which embeds the device's own corpus with the same engine
// and so allocates the same tables. The daemons of this crate that serve neither
// of those ids (`displayd`, `inputd`, `storaged`, `netd`, `powerd`, `modemd`,
// `audiod`, `camerad`, `sensord`, `wasmd`, `acrd`, `acr-app-runtime`, `agentd`,
// `voiced`, `keystored` and `updated`) hold no heap capability at all, and a
// daemon that reached an allocating path would get `PermissionDenied` from
// `sys_mem_map`, a null block from `InterOsHeap`, and an aborted task; none of
// them has such a path.
//
// `#[cfg(not(test))]` because the host unit suite links std and takes std's
// allocator, so the same engine code runs there; on the device the same code
// runs against the mapping-backed heap. Nothing about the budget is asserted by
// the host that the device allocator does not also have to satisfy.
#[cfg(not(test))]
#[global_allocator]
static HEAP: interos_std::heap::InterOsHeap = interos_std::heap::InterOsHeap::new();

use interos_std as std;

pub mod artifact_lifecycle;
pub mod embedding;
pub mod backend;
pub mod catalogue;
pub mod litertlm;
pub mod gguf;
pub mod inference;
pub mod model_ops;
pub mod rag;
pub mod tokenizer;
pub mod voice;
pub mod weights;

/// The device's monotonic clock, in milliseconds, or `None` where there is no
/// device clock to read.
///
/// WHY the host answers `None` rather than a number: the host's own clock is
/// the host's, and a report that mixed the host's milliseconds with the
/// device's would read as a device measurement it never was. The host measures
/// its own timings in the case that asks for them; this helper is what the
/// device's notice quotes.
///
/// WHY the device's clock at all: a run's cost is not one number. The time to
/// open the file, the time to pass its metadata, the time spent reading
/// weights and the time spent multiplying them are four different problems
/// with four different fixes, and a report that quoted only the total could
/// not say which one it was.
pub(crate) fn monotonic_ms() -> Option<u64> {
    #[cfg(target_os = "none")]
    {
        let mut ts = std::Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        match std::clock_gettime(std::CLOCK_MONOTONIC, &mut ts) {
            Ok(()) => Some((ts.tv_sec as u64) * 1_000 + (ts.tv_nsec as u64) / 1_000_000),
            Err(_) => None,
        }
    }
    #[cfg(not(target_os = "none"))]
    {
        None
    }
}

/// Hands the CPU to whoever is ready, on the device.
///
/// WHY this exists: a task that goes from one syscall straight into the next
/// never returns to user mode, so the scheduler cannot preempt it and the whole
/// device stops running for as long as the work takes. A model pass reads a
/// hundred megabytes in bounded requests, and a device that stops running for
/// four seconds has a frozen screen and a registry that calls every service
/// dead while it happens. The host build has no scheduler to yield to, so the
/// call is empty there.
#[inline]
pub(crate) fn yield_to_the_device() {
    #[cfg(target_os = "none")]
    {
        std::yield_now();
    }
}

/// The service id this daemon speaks for when it reports that it is alive.
///
/// WHY it is a runtime value: the same engine computes embeddings for the
/// inference service, the search service and the agent service, and the kernel
/// refuses a heartbeat that arrives from a task other than the one that owns
/// the named service. A hardcoded id would make two of the three daemons
/// report themselves as somebody else.
static CURRENT_SERVICE_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The number of work units that pass between two liveness checks.
#[cfg(target_os = "none")]
const LIVENESS_CHECK_UNITS: u64 = 16;

/// The number of milliseconds that must pass between two liveness reports.
#[cfg(target_os = "none")]
const LIVENESS_REPORT_INTERVAL_MS: u64 = 100;

/// The number of work units this daemon has reported since it started.
#[cfg(target_os = "none")]
static LIVENESS_UNITS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The device time of the last liveness report.
#[cfg(target_os = "none")]
static LIVENESS_LAST_REPORT_MS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Names the service this daemon reports liveness for.
pub(crate) fn set_liveness_service_id(service_id: u8) {
    CURRENT_SERVICE_ID.store(service_id as u64, core::sync::atomic::Ordering::Relaxed);
}

/// Reports that this daemon is still working, from inside a long pass.
///
/// WHY the engine reports for itself: a model pass on the emulated device takes
/// minutes, and the kernel's supervisor declares a service failed once its
/// heartbeat goes stale. A service that was answering a request the whole time
/// was not dead, so the engine reports the work it is doing from inside the
/// work.
///
/// WHY a counter and a clock instead of a heartbeat per work unit: a heartbeat
/// is a syscall, and the innermost loop runs hundreds of thousands of times per
/// pass. The counter bounds how often the clock is read and the clock bounds
/// how often the kernel is called, so the report follows wall-clock time
/// instead of the machine's speed.
#[inline]
pub(crate) fn report_inference_liveness() {
    #[cfg(target_os = "none")]
    {
        let units = LIVENESS_UNITS.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
        if units % LIVENESS_CHECK_UNITS != 0 {
            return;
        }
        let service_id = CURRENT_SERVICE_ID.load(core::sync::atomic::Ordering::Relaxed) as u8;
        if service_id == 0 {
            return;
        }
        if let Some(now) = monotonic_ms() {
            let last = LIVENESS_LAST_REPORT_MS.load(core::sync::atomic::Ordering::Relaxed);
            if now.saturating_sub(last) < LIVENESS_REPORT_INTERVAL_MS {
                return;
            }
            LIVENESS_LAST_REPORT_MS.store(now, core::sync::atomic::Ordering::Relaxed);
        }
        let _ = std::service_heartbeat(service_id);
    }
}

/// Where the host keeps the published model artifacts, and how a test finds one.
///
/// WHY this is one place: eight cases in four modules each named the same file
/// through their own candidate list, and every list pointed only at the staging
/// directory the depot no longer keeps the bytes in. The files are real and the
/// cases are honest, so the fix is to let the cases find the bytes -- not to
/// relax what they assert, and not to turn a case that opens nothing into a
/// green one.
///
/// WHY the environment variable still comes first: an operator who names a file
/// means that file, and a case that quietly picked a different artifact would
/// stop being the check it was written as.
#[cfg(test)]
pub(crate) mod real_model_paths {
    extern crate std as host_std;

    /// The published embedding artifact the service's engine cases run against.
    pub(crate) fn embedding_artifact() -> Option<host_std::string::String> {
        resolve(&["embeddinggemma-300M-Q8_0.gguf"])
    }

    /// The published EmbeddingGemma 2 artifact: the family whose graph is a
    /// per-layer input family, a bidirectional attention and an `output.weight`
    /// projection, so it is a different file from the predecessor above.
    ///
    /// WHY its own resolver: the generic variable names whichever file the
    /// caller means, and this family's case has to run against its own bytes
    /// or it is not this family's case at all. The generic variable is
    /// deliberately not consulted here: an environment that names the
    /// predecessor's file would otherwise hand this family's case the
    /// predecessor's bytes, and the case would then measure a graph that is
    /// not the one it claims to walk.
    pub(crate) fn embedding_gemma_2_artifact() -> Option<host_std::string::String> {
        if let Ok(named) = host_std::env::var("INTEROS_REAL_GGUF_EG2_PATH") {
            if host_std::path::Path::new(&named).exists() {
                return Some(named);
            }
        }
        resolve_named(&[
            "embeddinggemma-2-UD-Q4_K_XL.gguf",
            "embeddinggemma-2-Q8_0.gguf",
        ])
    }

    /// Any published artifact the GGUF reader's geometry cases accept.
    pub(crate) fn any_artifact() -> Option<host_std::string::String> {
        resolve(&[
            "embeddinggemma-2-UD-Q4_K_XL.gguf",
            "embeddinggemma-300M-Q8_0.gguf",
            "gemma-4-e2b-it-qat-UD-Q2_K_XL.gguf",
        ])
    }

    /// The published generative artifact: the mobile model the device is meant
    /// to run, which is a different graph from the embedding files.
    pub(crate) fn generative_artifact() -> Option<host_std::string::String> {
        resolve(&["gemma-4-e2b-it-qat-UD-Q2_K_XL.gguf"])
    }

    /// The directories the depot keeps published artifacts in, relative to the
    /// package root a test binary runs in and to the repository root.
    const DIRECTORIES: [&str; 4] = [
        "../../models",
        "../../target/verify/models",
        "models",
        "target/verify/models",
    ];

    fn resolve(names: &[&str]) -> Option<host_std::string::String> {
        if let Ok(named) = host_std::env::var("INTEROS_REAL_GGUF_PATH") {
            if host_std::path::Path::new(&named).exists() {
                return Some(named);
            }
        }
        resolve_named(names)
    }

    /// The same search without the generic variable.
    ///
    /// WHY it is separate: the generic variable names whichever file the caller
    /// means, and a case that has to run against one *family's* bytes cannot
    /// accept the other family's file that the variable happens to name.
    fn resolve_named(names: &[&str]) -> Option<host_std::string::String> {
        for name in names {
            for directory in DIRECTORIES {
                let candidate = alloc::format!("{directory}/{name}");
                if host_std::path::Path::new(&candidate).exists() {
                    return Some(candidate);
                }
            }
        }
        None
    }
}

pub use backend::InferenceBackend;
pub use embedding::{
    compute_embedding_768, compute_text_embedding_dim_f32, compute_text_embedding_f32,
    compute_text_embedding_q7, f32_sqrt, EMBEDDING_DIM, MATRYOSHKA_DIMS,
};

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ResourceManifest {
    pub peak_scratch_bytes: u64,
    pub kv_cache_bytes: u64,
    pub peak_activations_bytes: u64,
    pub tensor_alignment: u32,
    pub quantization_format: u32,
}

pub fn verify_resource_manifest(manifest: &ResourceManifest) -> Result<(), InferenceError> {
    let total_needed = manifest.peak_scratch_bytes
        .checked_add(manifest.kv_cache_bytes)
        .and_then(|t| t.checked_add(manifest.peak_activations_bytes))
        .ok_or(InferenceError::ScratchTooLarge(0, SCRATCH_BYTE_BUDGET))?;
    
    if total_needed > SCRATCH_BYTE_BUDGET as u64 {
        return Err(InferenceError::ScratchTooLarge(total_needed as usize, SCRATCH_BYTE_BUDGET));
    }
    Ok(())
}
pub use gguf::{
    find_installable_model, find_metadata_string, find_tensor, find_tensor_stream, listed_size,
    parse_tensor_info, parse_tensor_info_stream, probe_all_models, probe_embedding_model,
    probe_generative_model, probe_gguf_header, read_gguf_header, read_model_info,
    read_tokenizer_info, scan_file_for_tensor, tensor_byte_size, BufferedSource, GgufError,
    GgufHeader, GgufStream, GgufTensorInfo, GgufTokenizerInfo, ProbedModels, StringReading,
    TemplateSource, VocabReading, DEFAULT_CHAT_TEMPLATE, GGUF_MAGIC, MAX_CHAT_TEMPLATE_LEN,
    MAX_STRING_ARRAY_ELEMENTS, METADATA_WINDOW_BYTES, MODEL_SOURCE_TREES, PATH_EMBEDDING_MODEL_DATA,
    PATH_EMBEDDING_MODEL_SYSTEM, PATH_GENERATIVE_MODEL_DATA, PATH_GENERATIVE_MODEL_SYSTEM,
    PATH_LOCAL_MODEL_DATA, PROMPT_MARKER,
};
pub use inference::{
    apply_rope, dequantize_q4_0, dequantize_q8_0, extract_embedding, forward_step, gemv, generate,
    rms_norm, sample_token, softmax, swiglu, DEFAULT_SEQ_LEN, InferenceError, KvCache,
    LayerWeights, ModelConfig, ModelWeights, Scratch, FLOAT_BYTES, SCRATCH_BYTE_BUDGET,
};
pub use rag::{
    compute_chunk_id, format_rag_prompt, RagChunk, RagIndex, RagMatch, MAX_CHUNK_TEXT_LEN,
    MAX_DOC_PATH_LEN, MAX_RAG_CHUNKS, PATH_SEARCH_INDEX_DATA, PATH_SEARCH_INDEX_STORAGE,
    RAG_INDEX_MAGIC, RAG_INDEX_VERSION, RAG_VECTOR_DIM, STORAGE_SEARCH_DIRS,
};
pub use voice::{
    handle_audio_capture_ipc, handle_voice_asr_ipc, handle_voice_ipc, handle_voice_tts_ipc,
    run_voice, KernelVoicePlatform, VoicePlatform, VoiceServiceState,
};
pub use tokenizer::{
    FileTokenizer, TOKEN_BOS, TOKEN_EOS, TOKEN_PAD, TOKEN_UNK,
};
pub use std::ai::{
    MSG_TYPE_AGENT_PLAN, MSG_TYPE_CANCEL, MSG_TYPE_COMPANION_QUERY, MSG_TYPE_EMBED,
    MSG_TYPE_EMBED_CHUNK, MSG_TYPE_GENERATE, MSG_TYPE_GENERATE_ALT, MSG_TYPE_GENERATE_CHUNK,
    MSG_TYPE_GGUF, MSG_TYPE_INSTALL, MSG_TYPE_INSTALL_CHUNK, MSG_TYPE_MODEL_INSTALL,
    MSG_TYPE_MODEL_LIST, MSG_TYPE_MODEL_LOAD, MSG_TYPE_MODEL_NOTICE, MSG_TYPE_MODEL_UNINSTALL,
    MSG_TYPE_MODEL_UNLOAD, MSG_TYPE_ROLE_RESOLVE, MSG_TYPE_SEARCH, MSG_TYPE_SEARCH_CHUNK,
    MSG_TYPE_TOOL_EXEC, STATUS_BASELINE_LEXICAL, STATUS_CANCELLED, STATUS_ERROR, STATUS_SUCCESS,
    STATUS_UNAVAILABLE, STATUS_UNSUPPORTED,
};

pub fn run(service_id: u8, name: &str) -> ! {
    let _ = std::log(name);
    let timer_slot = std::cap_lookup(std::cap_type::TIMER_TICK_READ, 0).ok();
    let has_epoll = std::cap_lookup(std::cap_type::EVENT_POLL, 0).is_ok();
    loop {
        let _ = std::service_heartbeat(service_id);
        #[cfg(feature = "ci-fault-injection")]
        if service_id == 8 {
            if let Some(_) = timer_slot {
                if let Ok(ticks) = std::get_ticks() {
                    if (150..=250).contains(&ticks) {
                        std::exit_with_code(42);
                    }
                }
            }
        }
        if has_epoll {
            let _ = std::event_poll(std::EVENT_IPC_MSG, 50);
        } else {
            std::yield_now();
        }
        if let Some(_) = timer_slot {
            let _ = std::get_ticks();
        }
    }
}

/// Display-service execution path. The only Ring-3 task holding the
/// FrameBufferDirect object-1 capability owns the hardware-facing display ABI.
pub fn run_display() -> ! {
    let _ = std::log("[displayd] userspace display manager online.");
    // WHY the service holds no surface: it used to create a 320x480 one, write
    // four pixels into it and flip, and leave the rest of it as the
    // allocator's fill. The compositor published that surface, and the
    // unfilled part of it went under the foreground application as a black
    // rectangle in the corner of every screen. A service that draws nothing
    // should hold nothing: the kernel's compositor owns the scanout, and
    // this service's job is to be alive and to say so.
    let timer_slot = std::cap_lookup(std::cap_type::TIMER_TICK_READ, 0).ok();
    let has_epoll = std::cap_lookup(std::cap_type::EVENT_POLL, 0).is_ok();
    let mut last_tick = 0u64;
    loop {
        let _ = std::service_heartbeat(1);
        let now = timer_slot.and_then(|_| std::get_ticks().ok()).unwrap_or(last_tick);
        if now.saturating_sub(last_tick) >= 100 || last_tick == 0 {
            last_tick = now;
        }
        if has_epoll {
            let _ = std::event_poll(std::EVENT_TIMER_TICK, 20);
        } else {
            std::yield_now();
        }
    }
}

/// Input-service execution path. Hardware gesture recognition is normalized
/// by the kernel into a bounded event ABI before reaching userspace.
pub fn run_input() -> ! {
    let _ = std::log("[inputd] userspace input manager online.");
    let has_epoll = std::cap_lookup(std::cap_type::EVENT_POLL, 0).is_ok();
    let mut event = std::InputEvent {
        kind: 0,
        x: 0,
        y: 0,
        dx: 0,
        dy: 0,
        scale_milli: 1000,
    };
    loop {
        let _ = std::service_heartbeat(2);
        if has_epoll {
            let _ = std::event_poll(std::EVENT_TOUCH_INPUT | std::EVENT_TIMER_TICK, 20);
        } else {
            std::yield_now();
        }
        while std::input_event_poll(&mut event).is_ok() {
            // Drain normalized service input events to prevent queue saturation
        }
    }
}

/// Network-service execution path. netd owns the userspace network data
/// plane: it drives device RX polling and exercises the capability-guarded
/// UDP socket ABI against the local endpoint.
pub fn run_network() -> ! {
    let _ = std::log("[netd] userspace network manager online.");
    let socket = match std::net_socket(4242) {
        Ok(id) => id,
        Err(_) => {
            let _ = std::log("[netd] socket creation rejected.");
            std::exit_with_code(1);
        }
    };
    let timer_slot = std::cap_lookup(std::cap_type::TIMER_TICK_READ, 0).ok();
    let has_epoll = std::cap_lookup(std::cap_type::EVENT_POLL, 0).is_ok();
    let mut last_tick = 0u64;
    let mut rx = [0u8; 512];

    loop {
        let _ = std::service_heartbeat(4);
        let _ = std::network_poll();

        let now = timer_slot.and_then(|_| std::get_ticks().ok()).unwrap_or(last_tick);
        if now.saturating_sub(last_tick) >= 100 || last_tick == 0 {
            let mut drained = 0usize;
            if let Ok(len) = std::net_recvfrom(socket, &mut rx) {
                drained += len;
            }
            if drained > 0 {
                let _ = std::log("[netd] loopback datapath drained; no network device is attached.");
            }
            last_tick = now;
        }

        if has_epoll {
            let _ = std::event_poll(
                std::EVENT_TIMER_TICK | std::EVENT_NETWORK_PACKET,
                20,
            );
        } else {
            std::yield_now();
        }
    }
}

pub fn run_power() -> ! {
    let _ = std::log("[powerd] userspace power manager online.");
    let has_epoll = std::cap_lookup(std::cap_type::EVENT_POLL, 0).is_ok();
    let mut telemetry = [0u8; 256];
    loop {
        let _ = std::service_heartbeat(5);
        let _ = std::battery_query(&mut telemetry);
        if has_epoll {
            let _ = std::event_poll(std::EVENT_TIMER_TICK, 20);
        } else {
            std::yield_now();
        }
    }
}

pub fn run_modem() -> ! {
    let _ = std::log("[modemd] userspace telephony manager online.");
    let has_epoll = std::cap_lookup(std::cap_type::EVENT_POLL, 0).is_ok();
    let mut status = [0u8; 256];
    loop {
        let _ = std::service_heartbeat(6);
        let _ = std::telephony_query(&mut status);
        if has_epoll {
            let _ = std::event_poll(
                std::EVENT_TIMER_TICK | std::EVENT_MODEM_URC,
                20,
            );
        } else {
            std::yield_now();
        }
    }
}

pub fn run_camera() -> ! {
    let _ = std::log("[camerad] userspace camera manager online.");
    let has_epoll = std::cap_lookup(std::cap_type::EVENT_POLL, 0).is_ok();
    loop {
        let _ = std::service_heartbeat(8);
        let _ = std::camera_autofocus_state();
        if has_epoll {
            let _ = std::event_poll(std::EVENT_TIMER_TICK, 20);
        } else {
            std::yield_now();
        }
    }
}

pub fn run_audio() -> ! {
    let _ = std::log("[audiod] userspace audio manager online.");
    let has_epoll = std::cap_lookup(std::cap_type::EVENT_POLL, 0).is_ok();
    loop {
        let _ = std::service_heartbeat(7);
        let _ = std::audio_query_volume();
        if has_epoll {
            let _ = std::event_poll(std::EVENT_TIMER_TICK, 20);
        } else {
            std::yield_now();
        }
    }
}

pub fn run_sensor() -> ! {
    let _ = std::log("[sensord] userspace sensor manager online.");
    let has_epoll = std::cap_lookup(std::cap_type::EVENT_POLL, 0).is_ok();
    let mut status = [0u8; 128];
    loop {
        let _ = std::service_heartbeat(11);
        let _ = std::sensor_read(&mut status);
        if has_epoll {
            let _ = std::event_poll(std::EVENT_TIMER_TICK, 20);
        } else {
            std::yield_now();
        }
    }
}

/// Registered OTA update service entrypoint (`updated` / `update-agent`).
///
/// WHY THE SERVICE BODY IS NOT HERE: this daemon used to carry its own copy of
/// the OTA logic -- read the staged package, stage it, confirm the trial,
/// roll back. That copy had no device-admission step, so the daemon that
/// actually ran in a device reported and applied updates without ever asking
/// the device whether the device's own signature policy admitted the package.
/// The service now runs the `update-agent` crate, which asks the device before
/// it reports an update as available, so the daemon in the image and the
/// crate's own cases are the same code.
///
/// The crate keeps the same guarantees this function documented: explicit
/// `cap_lookup` handles (zero ambient authority), and kernel-enforced
/// `CapabilityType::OtaManagement` for every mutating verb, with no raw block
/// or general filesystem-write authority.
pub fn run_update_agent() -> ! {
    update_agent::run_service()
}

/// Publishes the model file the device already holds as a document into the
/// platform's local model slot.
///
/// WHY this service does the copy: `aid` is the service a model's words reach
/// and it is given the filesystem read-only, so an install that widened that
/// authority would put a write door in front of everything the model is fed.
/// The storage service is the one service the platform grants filesystem write
/// and model-artifact lifecycle authority to, and it holds no IPC send
/// authority, so it can neither be told an arbitrary path nor answer anyone.
///
/// WHY the copy goes through staging: a direct write to the final path would
/// leave ordinary mutable bytes at a name the platform later treats as an
/// immutable publication. Staging first lets the kernel hash the complete
/// candidate and publish it in one durable transaction.
pub fn install_local_model() -> Option<u64> {
    let mut source = [0u8; 96];
    if let Some((path_len, stated_size)) = gguf::find_installable_model(&mut source) {
        let path = core::str::from_utf8(&source[..path_len]).ok()?;
        return match artifact_lifecycle::publish_source(
            path,
            gguf::PATH_LOCAL_MODEL_DATA,
            if stated_size == 0 { None } else { Some(stated_size) },
            None,
        ) {
            Ok(published) => Some(published.size),
            Err(_) => None,
        };
    }

    // There is no document in the import trees. The local slot may still hold
    // a legacy ordinary file from an older device; publishing that file is the
    // only honest adoption available. An already-published slot needs no new
    // generation, but it still needs the registry refresh the caller performs.
    if let Some(current) = artifact_lifecycle::observe_published(gguf::PATH_LOCAL_MODEL_DATA) {
        return Some(current.size);
    }
    match artifact_lifecycle::publish_source(
        gguf::PATH_LOCAL_MODEL_DATA,
        gguf::PATH_LOCAL_MODEL_DATA,
        None,
        None,
    ) {
        Ok(published) => Some(published.size),
        Err(_) => None,
    }
}

/// Publishes one candidate only when its measured bytes are the catalogue's.
///
/// The candidate is hashed while it is copied into private staging. The
/// publication syscall is reached only after that digest and length match, so
/// a wrong import is discarded without ever becoming a public generation.
fn publish_catalogue_candidate(entry: &catalogue::ModelEntry, source: &str) -> bool {
    artifact_lifecycle::publish_source(
        source,
        entry.device_path_str(),
        Some(entry.size_bytes),
        Some(entry.digest),
    )
    .is_ok()
}

/// Publishes the catalogue's named model from bytes already on the device.
///
/// WHY the catalogue digest and size are mandatory: the request names a model,
/// not a path, and the only bytes that may become that model's publication are
/// the bytes the catalogue measured and described.
///
/// WHY the fixed import trees are searched: an imported model can arrive in
/// the person's download or incoming directory before it occupies the
/// catalogue's final path. Every candidate is hashed while it is staged;
/// matching a length alone never publishes bytes.
pub fn install_catalogue_model(model_id: &[u8]) -> bool {
    let id = match core::str::from_utf8(model_id) {
        Ok(id) if !id.is_empty() => id,
        _ => return false,
    };
    let mut entries = [catalogue::ModelEntry::EMPTY; catalogue::MAX_MODELS];
    let count = catalogue::load(&mut entries);
    let Some(entry) = entries[..count].iter().find(|entry| entry.id_str() == id) else {
        let _ = std::log("[storaged] the install named a model the catalogue does not hold.");
        return false;
    };
    let path = entry.device_path_str();
    if !artifact_lifecycle::is_model_artifact_target(path) {
        let _ = std::log("[storaged] the catalogue named a path outside the model trees; the install was refused.");
        return false;
    }
    if let Some(current) = artifact_lifecycle::observe_published(path) {
        if current.size == entry.size_bytes && current.payload_id == entry.digest {
            return true;
        }
    } else if publish_catalogue_candidate(entry, path) {
        // The final path is one candidate when it is still an ordinary legacy
        // file. A published mismatch already has a measured digest and is not
        // hashed a second time; only an import can replace it.
        return true;
    }

    let mut listing = [0u8; 512];
    for tree in gguf::MODEL_SOURCE_TREES {
        let Ok(read) = std::fs_list(tree, &mut listing) else {
            continue;
        };
        for line in listing[..read.min(listing.len())].split(|byte| *byte == b'\n') {
            let mut fields = line.split(|byte| *byte == b'|');
            let Some(name) = fields.next() else { continue };
            let Some(size) = fields.next() else { continue };
            if name.len() < 5
                || name.contains(&b'/')
                || name.contains(&b'\\')
                || name.contains(&b'\0')
                || !(name.ends_with(b".gguf") || name.ends_with(b".bin"))
            {
                continue;
            }
            let listed = core::str::from_utf8(size)
                .ok()
                .and_then(|text| text.parse::<u64>().ok());
            if listed != Some(entry.size_bytes) {
                continue;
            }
            let mut path_bytes = [0u8; 128];
            let path_len = tree.len() + 1 + name.len();
            if path_len > path_bytes.len() {
                continue;
            }
            path_bytes[..tree.len()].copy_from_slice(tree.as_bytes());
            path_bytes[tree.len()] = b'/';
            path_bytes[tree.len() + 1..path_len].copy_from_slice(name);
            let Ok(candidate) = core::str::from_utf8(&path_bytes[..path_len]) else {
                continue;
            };
            if publish_catalogue_candidate(entry, candidate) {
                return true;
            }
        }
    }

    let _ = std::log("[storaged] no imported bytes matched the catalogue; no publication was made.");
    false
}

/// Removes the platform's own local model slot.
///
/// WHY the slot is removed through the lifecycle ABI: the kernel refuses an
/// ordinary unlink of a model artifact path, because a published model's name
/// is removed by revoking its publication rather than by deleting a file under
/// it. A slot holding a legacy ordinary file is removed as the ordinary file
/// it is, and a slot holding a publication is removed by revoking that
/// publication and every generation it retains.
pub fn remove_local_model() -> bool {
    match artifact_lifecycle::remove_target(gguf::PATH_LOCAL_MODEL_DATA) {
        Ok(()) => {
            let _ = std::log("[storaged] revoked the local model slot's publication.");
            // WHY the durable trust record goes with the publication: the
            // decision named a publication the kernel has just revoked, so a
            // record that survived the revocation would state a decision about
            // bytes the device no longer holds. The next boot re-validates
            // every record; withdrawing it here is what keeps the ledger from
            // carrying a line the restore path could only refuse.
            forget_model_trust_record(gguf::PATH_LOCAL_MODEL_DATA);
            true
        }
        Err(artifact_lifecycle::ArtifactError::NotPublished) => {
            // WHY this is a removal that completed: the slot holds nothing, so
            // the device does not hold the model the request named.
            let _ = std::log("[storaged] the local model slot held nothing to remove.");
            true
        }
        Err(_) => {
            let _ = std::log("[storaged] the local model slot could not be removed.");
            false
        }
    }
}

/// Removes the file the catalogue gave one named model.
///
/// WHY the path comes from the catalogue and not from the request: the request
/// names a model, and the catalogue says where that model belongs on the
/// device. A request that could name a path could ask the storage service to
/// remove any file it can write.
///
/// WHY the removal is a lifecycle operation: an ordinary unlink would leave
/// retired generations readable and would not revoke the public publication.
pub fn remove_catalogue_model(model_id: &[u8]) -> bool {
    let id = match core::str::from_utf8(model_id) {
        Ok(id) if !id.is_empty() => id,
        _ => return false,
    };
    let mut entries = [catalogue::ModelEntry::EMPTY; catalogue::MAX_MODELS];
    let count = catalogue::load(&mut entries);
    let path = match entries[..count].iter().find(|entry| entry.id_str() == id) {
        Some(entry) => entry.device_path_str(),
        None => {
            let _ = std::log("[storaged] the removal named a model the catalogue does not hold.");
            return false;
        }
    };
    if !artifact_lifecycle::is_model_artifact_target(path) {
        let _ = std::log("[storaged] the catalogue named a path outside the model trees; the removal was refused.");
        return false;
    }
    match artifact_lifecycle::remove_target(path) {
        Ok(()) => {
            let _ = std::log("[storaged] revoked the model publication the catalogue named.");
            // WHY the durable trust record goes with the publication: see
            // `remove_local_model`. The decision named a generation the kernel
            // has just revoked, and the ledger must not outlive it.
            forget_model_trust_record(path);
            true
        }
        Err(artifact_lifecycle::ArtifactError::NotPublished) => true,
        Err(_) => {
            let _ = std::log("[storaged] the model publication could not be revoked.");
            false
        }
    }
}

/// Evaluates whether parsed GGUF metadata describes a valid, streamed-executable
/// Gemma 4 generative model under the given address-space and scratch budgets.
fn is_streamed_gemma4_executable_against(
    info: &gguf::GgufModelInfo,
    address_budget: usize,
    scratch_budget: usize,
) -> bool {
    if info.architecture() != Some("gemma4") {
        return false;
    }
    match inference::ModelConfig::streamed_from_gguf_against(
        info,
        address_budget,
        scratch_budget,
    ) {
        Ok(cfg) => cfg.is_streamed_generative_ready() && cfg.tied_output_head,
        Err(_) => false,
    }
}

/// Evaluates whether parsed GGUF metadata describes a valid, streamed-executable
/// Gemma 4 generative model against the device's dynamic budgets.
fn is_streamed_gemma4_executable(info: &gguf::GgufModelInfo) -> bool {
    is_streamed_gemma4_executable_against(
        info,
        inference::dynamic_user_address_space_budget(),
        inference::dynamic_scratch_byte_budget(),
    )
}

/// Validates a GGUF artifact at `path` for streamed Gemma 4 generative execution
/// without heap allocation (safe in `storaged` as well as `aid`).
fn verify_streamed_gguf_artifact_at(path: &str) -> bool {
    let Ok(fd) = std::fs_open(path, std::FS_READ) else {
        return false;
    };
    let hdr_ok = {
        let mut stream = gguf::GgufStream::buffered_from_file(fd);
        matches!(
            gguf::GgufHeader::parse_stream(&mut stream),
            Ok(hdr) if hdr.version <= 3 && hdr.tensor_count > 0
        )
    };
    if !hdr_ok {
        let _ = std::fs_close(fd);
        return false;
    }
    let mut info = {
        let mut stream = gguf::GgufStream::buffered_from_file(fd);
        match gguf::read_model_info_stream(&mut stream) {
            Ok(info) => info,
            Err(_) => {
                let _ = std::fs_close(fd);
                return false;
            }
        }
    };
    if info.file_type.is_none() {
        let mut stream = gguf::GgufStream::buffered_from_file(fd);
        if let Ok(identity) = gguf::read_model_identity_stream(&mut stream) {
            info.merge_identity(&identity);
        }
    }
    let _ = std::fs_close(fd);
    is_streamed_gemma4_executable(&info)
}

/// The architecture the streamed generative engine on this device runs.
///
/// WHY the comparison is exact and not a family match: the streamed generative
/// path is Gemma 4's own graph, and the promotion below is the only route by
/// which a catalogued model becomes an `admitted` generative model. A family
/// prefix would also take `gemma-embedding*`, which are pooling models with no
/// vocabulary projection at all, and `gemma4-assistant`, which is a drafter's
/// own header and not a model that answers. The file-level gate that reads a
/// file's own header is `is_streamed_gemma4_executable_against`, and it holds
/// the same exact test for the same reason.
const STREAMED_GENERATIVE_ARCHITECTURE: &str = "gemma4";

/// Whether an architecture names an auxiliary module rather than a model that
/// answers on its own.
///
/// WHY the drafter is named here instead of being left to a string comparison:
/// the published Gemma 4 E2B checkpoint ships a multi-token-prediction drafter
/// beside it whose own header declares `gemma4-assistant`. A drafter proposes
/// tokens for the target to verify; it is not a model that answers a prompt.
/// This platform has no speculative-decoding path -- there is no drafter, no
/// propose/verify pair and no multi-token-prediction head anywhere in this
/// service -- so there is no route by which such a module could ever be run as
/// a generative model here. Its catalogue entry is `artifact-only` with that
/// as its refusal reason.
///
/// WHY the engine does not refuse these bytes, and why that matters: every
/// dtype the drafter file declares is decodable, and
/// `inference::architecture_ties_output_head` answers `true` for any
/// architecture whose name starts with `gemma`, which is what
/// `gemma4-assistant` starts with. What keeps it out is therefore this test,
/// the catalogue's own admission, and the catalogue's own role -- never the
/// loader.
///
/// WHY this is a separate test rather than a tidy duplicate of the one above:
/// `gemma4-assistant` != `gemma4`, so the test is never reached for any entry
/// this gate promotes. It exists so that the exclusion is written down and
/// tested rather than resting on the shape of a string comparison -- widen
/// `!= STREAMED_GENERATIVE_ARCHITECTURE` below into a family match and the
/// role check would be the only thing left holding a drafter out of the
/// generative slot, because a catalogue that relabelled the module would
/// satisfy the role check.
fn is_auxiliary_drafter_architecture(architecture: &str) -> bool {
    architecture == "gemma4-assistant"
}

/// Promotes catalogued `gemma4` generative entries marked `artifact-only` in the
/// static catalogue to `ADMISSION_ADMITTED` when the on-device artifact is
/// present/installed and passes streamed execution admission.
///
/// WHY the four refusals above the probe are in this order, and what each one
/// is for: the catalogue's own `admission` says the platform will not run the
/// model at all, the catalogue's own `role` says which job it is bound to, the
/// entry's own architecture says which graph the file's bytes are, and the
/// device's own observation says the bytes are actually here. The probe is the
/// only measurement among them. None of them is a guard the engine can
/// substitute for: the engine reads every dtype the drafter declares and would
/// tie an auxiliary module to the target model's own output head, because
/// `architecture_ties_output_head` matches the `gemma` family prefix.
///
/// WHY the drafter case is named in the condition and not only here:
/// `gemma-4-e2b-mtp-drafter` is an auxiliary module, and this platform has no
/// speculative-decoding path that would ever use it as one. The role check
/// above already excludes it as catalogued, and `is_auxiliary_drafter_architecture`
/// keeps the exclusion true if the architecture test is ever widened into a
/// family match.
fn reconcile_streamed_registry_admissions_with<F>(
    entries: &mut [catalogue::ModelEntry],
    count: usize,
    mut probe_streamed: F,
) -> bool
where
    F: FnMut(&str) -> bool,
{
    let mut promoted = false;
    for entry in entries.iter_mut().take(count) {
        if entry.admission != catalogue::ADMISSION_ARTIFACT_ONLY
            || entry.role != catalogue::ROLE_GENERATIVE_TEXT
            || entry.architecture_str() != STREAMED_GENERATIVE_ARCHITECTURE
            || is_auxiliary_drafter_architecture(entry.architecture_str())
            || (entry.state != catalogue::STATE_INSTALLED
                && entry.state != catalogue::STATE_PRESENT)
        {
            continue;
        }
        let path = entry.device_path_str();
        if path.is_empty() {
            continue;
        }
        if probe_streamed(path) {
            entry.admission = catalogue::ADMISSION_ADMITTED;
            if entry.state == catalogue::STATE_INSTALLED {
                entry.refusal_reason_len = 0;
            }
            promoted = true;
        }
    }
    promoted
}

/// Writes the device's model registry record and says what it found.
///
/// WHY the record names every catalogue entry and not only the installed
/// ones: a list that showed only what the device held would be silent about
/// the models it does not have, and silence is read as "there are none".
pub fn publish_model_registry() {
    let mut entries = [catalogue::ModelEntry::EMPTY; catalogue::MAX_MODELS];
    let (count, dropped) = catalogue::publish_state(&mut entries);
    if count == 0 {
        let _ = std::log("[storaged] the model registry could not be written; the catalogue was not read.");
        return;
    }
    if reconcile_streamed_registry_admissions_with(
        &mut entries,
        count,
        verify_streamed_gguf_artifact_at,
    ) {
        let mut buf = [0u8; catalogue::MAX_STATE_BYTES];
        let len = catalogue::render_state(&entries, count, dropped, &mut buf);
        if len > 0 {
            if let Ok(fd) = std::fs_open(catalogue::PATH_REGISTRY_STATE, std::FS_WRITE) {
                let written = std::fs_write(fd, &buf[..len]).unwrap_or(0);
                let _ = std::fs_fsync(fd);
                let _ = std::fs_close(fd);
                if written == len {
                    let _ = std::log(
                        "[storaged] promoted streamed-executable gemma4 model entry to admitted.",
                    );
                }
            }
        }
    }
    // WHY ordinary bytes are not hashed here: a current kernel publication
    // already carries the digest the kernel measured in its durable commit,
    // so the registry can compare that identity without another full read. An
    // ordinary device-held file has no publication identity, and hashing every
    // such file at startup would make the storage service unavailable for
    // minutes. The install route stages such a file and lets the kernel hash
    // it in the publication transaction.
    let mut installed = 0usize;
    let mut refused = 0usize;
    let mut present = 0usize;
    for entry in entries[..count].iter() {
        match entry.state {
            catalogue::STATE_INSTALLED => installed += 1,
            catalogue::STATE_REFUSED => refused += 1,
            catalogue::STATE_PRESENT => present += 1,
            _ => {}
        }
    }
    let _ = std::log("[storaged] model registry written: ");
    log_number("", count as u64, " model(s) described, ");
    log_number("", installed as u64, " published with the catalogue's digest, ");
    log_number("", refused as u64, " refused by the platform, ");
    log_number("", present as u64, " present without a current publication.");
    // WHY the unread count is said out loud: a catalogue entry this device
    // could not read is a model the registry does not list, and a model that
    // is not on the list is a model the screen cannot say is absent.
    if dropped > 0 {
        let _ = std::log("[storaged] the catalogue had entries this device could not read: ");
        log_number("", dropped as u64, ".");
    }
}

/// Writes a count to the service console.
///
/// WHY a number is rendered here rather than logged as one: the console takes
/// text, and a number formatted into a stack buffer is the only way this
/// service can say how many models it found without an allocator.
fn log_number(prefix: &str, value: u64, suffix: &str) {
    let mut buf = [0u8; 192];
    let mut at = 0usize;
    let prefix_len = prefix.len().min(buf.len());
    buf[..prefix_len].copy_from_slice(&prefix.as_bytes()[..prefix_len]);
    at += prefix_len;

    let mut digits = [0u8; 24];
    let mut digit_count = 0usize;
    let mut remaining = value;
    if remaining == 0 {
        digits[0] = b'0';
        digit_count = 1;
    }
    while remaining > 0 && digit_count < digits.len() {
        digits[digit_count] = b'0' + (remaining % 10) as u8;
        remaining /= 10;
        digit_count += 1;
    }
    while digit_count > 0 {
        digit_count -= 1;
        if at < buf.len() {
            buf[at] = digits[digit_count];
            at += 1;
        }
    }

    let suffix_len = suffix.len().min(buf.len().saturating_sub(at));
    buf[at..at + suffix_len].copy_from_slice(&suffix.as_bytes()[..suffix_len]);
    at += suffix_len;

    if let Ok(text) = core::str::from_utf8(&buf[..at]) {
        let _ = std::log(text);
    }
}

pub fn run_storage() -> ! {
    let _ = std::log("[storaged] userspace storage manager online.");
    let timer_slot = std::cap_lookup(std::cap_type::TIMER_TICK_READ, 0).ok();
    let write_slot = std::cap_lookup(std::cap_type::FILE_SYSTEM_WRITE, 0).ok();
    let ipc_slot = std::cap_lookup(std::cap_type::IPC_RECEIVE, 0).ok();
    let has_epoll = std::cap_lookup(std::cap_type::EVENT_POLL, 0).is_ok();
    let mut last_tick = 0u64;
    let mut health = [0u8; 48];
    let mut request = [0u8; 64];

    // WHY stale staging is swept before the registry is written: a power loss
    // can leave a partial import candidate below `.staging`, but publication
    // itself is one durable kernel transaction and leaves no partial final
    // path. Releasing those candidates now keeps an interrupted import from
    // becoming permanent device state.
    artifact_lifecycle::cleanup_staging();

    // WHY the registry is written at startup: the record is what the host and
    // the apps read to learn which models this device holds, and a device that
    // only publishes it after the next install would have nothing to show for
    // the models it was given at build time.
    publish_model_registry();
    // WHY the startup work reports again: the registry publication may include
    // reading model headers and device-held metadata. If that work outlives one
    // heartbeat interval, the kernel marks this worker failed while it is still
    // running. The report after the completed work is the worker's direct
    // evidence of life and revives the record.
    let _ = std::service_heartbeat(3);

    loop {
        let _ = std::service_heartbeat(3);
        // WHY an install is taken and not answered: this service holds the
        // filesystem write the request needs and no send authority, so it has
        // no way to reply. The requester reads the result off the model
        // directory, which is the one measurement that says whether the bytes
        // are on the device.
        if ipc_slot.is_some() {
            while let Ok((sender, msg_type, len)) = std::ipc::receive_any(&mut request) {
                if msg_type == std::ai::MSG_TYPE_INSTALL
                    && &request[..len] == b"INSL"
                    && std::service_peer_matches(std::ai::SERVICE_INFERENCE, sender)
                {
                    let _ = install_local_model();
                    // WHY the registry is written again after a copy: the copy
                    // changed what the device holds, and a record that still
                    // describes the device as it was before the copy is a
                    // record about a device that no longer exists.
                    publish_model_registry();
                }
                if msg_type == std::ai::MSG_TYPE_MODEL_INSTALL
                    && std::service_peer_matches(std::ai::SERVICE_INFERENCE, sender)
                {
                    let _ = install_catalogue_model(&request[..len]);
                    // WHY the registry is written again after a publication:
                    // the kernel has changed which bytes are current, and the
                    // record must describe the device that now exists.
                    publish_model_registry();
                }
                if msg_type == std::ai::MSG_TYPE_MODEL_UNINSTALL
                    && std::service_peer_matches(std::ai::SERVICE_INFERENCE, sender)
                {
                    // WHY the request's own name decides what is removed: the
                    // catalogue names the models it publishes, and the
                    // platform's local slot is named by the platform. A
                    // request that carried a path would let the caller choose
                    // which file this service removes.
                    if &request[..len] == std::ai::MODEL_LOCAL_SLOT_ID.as_bytes() {
                        let _ = remove_local_model();
                    } else {
                        remove_catalogue_model(&request[..len]);
                        // WHY the registry is written again after a removal: the
                        // device no longer holds what it held a moment ago, and a
                        // record that says otherwise is a record about a device
                        // that no longer exists.
                        publish_model_registry();
                    }
                }
                if msg_type == MSG_TYPE_MODEL_TRUST_RECORD
                    && std::service_peer_matches(std::ai::SERVICE_INFERENCE, sender)
                {
                    // WHY this service records the decision and not the one
                    // that made it: the inference service holds no filesystem
                    // write, and the ledger is written against the kernel's own
                    // measured identity for the generation the decision named.
                    // The sender is authenticated like every sibling arm: only
                    // the inference service may ask for a decision to be
                    // recorded, and a request that cannot be read states no
                    // decision.
                    record_model_trust_request(&request[..len]);
                }
            }
        }
        let now = timer_slot.and_then(|_| std::get_ticks().ok()).unwrap_or(last_tick);
        if now.saturating_sub(last_tick) >= 1000 || last_tick == 0 {
            let msg = b"storaged: userspace storage service heartbeat\n";
            health[..msg.len()].copy_from_slice(msg);
            if let Some(_) = write_slot {
                if let Ok(fd) = std::fs_open("/data/audit.log", std::FS_WRITE) {
                    let _ = std::fs_write(fd, &health[..msg.len()]);
                    let _ = std::fs_close(fd);
                } else {
                    let _ = std::log("[storaged] filesystem request rejected.");
                }
            } else {
                let _ = std::log("[storaged] filesystem write capability missing.");
            }
            // WHY the interval is stamped after the burst rather than before it: the
            // gate is measured in the same ticks the burst consumes, and every one of
            // fs_open/fs_write/fs_close persists the whole filesystem, so a burst can
            // cost far more than the interval it is checked against. Stamping the tick
            // read before the work let such a burst re-satisfy `>= 100` on the very
            // next iteration, which kept the gate permanently open: storaged then ran
            // a full snapshot commit every pass and held ~98% of all scheduler ticks,
            // so an app task only saw the taps that landed in the gaps.
            last_tick = timer_slot.and_then(|_| std::get_ticks().ok()).unwrap_or(now + 1);
            if last_tick == 0 {
                last_tick = 1;
            }
        }
        if has_epoll {
            let _ = std::event_poll(std::EVENT_TIMER_TICK | std::EVENT_IPC_MSG, 20);
        } else {
            std::yield_now();
        }
    }
}

/// WebAssembly runner daemon execution path.
///
/// Designated by Ring 0 kernel as the authoritative execution domain for untrusted
/// `.rapp` bytecode in unprivileged Ring 3 User Mode, completely isolating untrusted execution from Ring 0.
pub fn run_wasm() -> ! {
    let _ = std::log("[wasmd] userspace WebAssembly runner daemon online (Ring 3 isolation).");
    let timer_slot = std::cap_lookup(std::cap_type::TIMER_TICK_READ, 0).ok();
    let ipc_slot = std::cap_lookup(std::cap_type::IPC_RECEIVE, 0).ok();
    let has_epoll = std::cap_lookup(std::cap_type::EVENT_POLL, 0).is_ok();
    let mut last_tick = 0u64;

    // Stack-allocated scratch buffer for non-allocating IPC reception (zero heap allocation)
    let mut rx_buf = [0u8; 1024];

    loop {
        // Non-allocating IPC listener and execution scaffolding for userspace .rapp WASM tasks
        if let Some(_) = ipc_slot {
            if let Ok(len) = std::ipc_recv(&mut rx_buf) {
                if len >= 4 {
                    let msg_magic = u32::from_le_bytes([rx_buf[0], rx_buf[1], rx_buf[2], rx_buf[3]]);
                    match msg_magic {
                        // "WASM" (0x5741_534D) task invocation request
                        0x5741_534D => {
                            let _ = std::log("[wasmd] dispatching userspace WASM task request");
                        }
                        _ => {}
                    }
                }
            }
        }

        let now = timer_slot.and_then(|_| std::get_ticks().ok()).unwrap_or(last_tick);
        if now.saturating_sub(last_tick) >= 100 || last_tick == 0 {
            last_tick = now;
        }

        if has_epoll {
            let _ = std::event_poll(std::EVENT_IPC_MSG, 50);
        } else {
            std::yield_now();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AcrComponentRouteKind {
    ServiceStart = 1,
    ServiceStop = 2,
    ServiceBind = 3,
    ServiceUnbind = 4,
    Broadcast = 5,
    ProviderQuery = 6,
}

impl AcrComponentRouteKind {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::ServiceStart),
            2 => Some(Self::ServiceStop),
            3 => Some(Self::ServiceBind),
            4 => Some(Self::ServiceUnbind),
            5 => Some(Self::Broadcast),
            6 => Some(Self::ProviderQuery),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AcrComponentRouteStatus {
    Routed = 0,
    PermissionDenied = 1,
    NotExported = 2,
    NotFound = 3,
    Disabled = 4,
    UnauthorizedCaller = 5,
    Malformed = 6,
}

#[derive(Debug, Clone)]
pub struct AcrSpawnedApp {
    pub task_id: u64,
    pub app_uid: u32,
    pub declared_components: interos_android_format::manifest::DeclaredComponents,
    /// The permissions the platform's audit GRANTED this package, by name.
    ///
    /// WHY grants and not declarations: the manifest says what an application
    /// asked for; the audit says what it was given. The registry that
    /// answers "may this caller use this component's permission" must hold
    /// the granted set, or a declared-but-denied permission would route as
    /// if it had been approved. The registration site derives this from the
    /// same `audit_and_create_container` the child runtime's attested audit
    /// mirrors, so both ends of one launch agree on every grant.
    pub granted_permissions: alloc::vec::Vec<alloc::string::String>,
}

/// Coordinates component IPC routing (`SVCE` / `BRCS` / `PROV`) from `acrd`
/// to isolated `acr-app-runtime` child tasks, enforcing `enabled`, `exported`,
/// and cross-application manifest permission checks before forwarding.
#[derive(Debug, Default)]
pub struct AcrComponentCoordinator {
    pub apps: alloc::collections::BTreeMap<alloc::string::String, AcrSpawnedApp>,
}

impl AcrComponentCoordinator {
    pub fn new() -> Self {
        Self {
            apps: alloc::collections::BTreeMap::new(),
        }
    }

    pub fn register_app(
        &mut self,
        package_name: &str,
        task_id: u64,
        app_uid: u32,
        declared_components: interos_android_format::manifest::DeclaredComponents,
        granted_permissions: alloc::vec::Vec<alloc::string::String>,
    ) {
        self.apps.insert(
            alloc::string::String::from(package_name),
            AcrSpawnedApp {
                task_id,
                app_uid,
                declared_components,
                granted_permissions,
            },
        );
    }

    /// Resolves the full registered package name for a kernel-attested task id.
    ///
    /// WHY this exists: `TaskIdentityInfo.package_id` is a fixed 32-byte field,
    /// while the platform accepts APK package names up to 128 bytes. Stamping
    /// the identity directly would truncate a long caller name and authorize or
    /// route it under a different identity than the one the registry granted.
    /// The coordinator already learned the full name when it registered the
    /// app, so it maps the kernel-attested task id back to that name before it
    /// authorizes a route or stamps a child frame. The task id, not the name,
    /// is the kernel-attested key; the name is the registry's own value.
    pub fn registered_package_for_task(&self, task_id: u64) -> Option<&str> {
        self.apps
            .iter()
            .find(|(_, app)| app.task_id == task_id)
            .map(|(package_name, _)| package_name.as_str())
    }

    fn caller_authorized(
        &self,
        caller_package: Option<&str>,
        caller_is_system: bool,
        target_package: &str,
        is_exported: bool,
        required_permission: Option<&str>,
    ) -> Result<(), AcrComponentRouteStatus> {
        if caller_is_system {
            return Ok(());
        }
        let Some(caller_pkg) = caller_package else {
            return Err(AcrComponentRouteStatus::UnauthorizedCaller);
        };
        if caller_pkg == target_package {
            return Ok(());
        }
        if !is_exported {
            return Err(AcrComponentRouteStatus::NotExported);
        }
        if let Some(perm) = required_permission {
            let Some(caller_app) = self.apps.get(caller_pkg) else {
                return Err(AcrComponentRouteStatus::UnauthorizedCaller);
            };
            // ACR-03: the check consults what the audit GRANTED, never what
            // the manifest declared. A caller whose declaration the audit
            // denied holds nothing here and is refused.
            if !caller_app.granted_permissions.iter().any(|p| p == perm) {
                return Err(AcrComponentRouteStatus::PermissionDenied);
            }
        }
        Ok(())
    }

    pub fn authorize_route(
        &self,
        caller_package: Option<&str>,
        caller_is_system: bool,
        kind: AcrComponentRouteKind,
        target_package: &str,
        component_or_authority: &str,
    ) -> Result<u64, AcrComponentRouteStatus> {
        let Some(target) = self.apps.get(target_package) else {
            return Err(AcrComponentRouteStatus::NotFound);
        };
        match kind {
            AcrComponentRouteKind::ServiceStart
            | AcrComponentRouteKind::ServiceStop
            | AcrComponentRouteKind::ServiceBind
            | AcrComponentRouteKind::ServiceUnbind => {
                let Some(svc) = target
                    .declared_components
                    .services
                    .iter()
                    .find(|s| s.matches(component_or_authority))
                else {
                    return Err(AcrComponentRouteStatus::NotFound);
                };
                if !svc.is_enabled() {
                    return Err(AcrComponentRouteStatus::Disabled);
                }
                self.caller_authorized(
                    caller_package,
                    caller_is_system,
                    target_package,
                    svc.is_exported(),
                    svc.permission.as_deref(),
                )?;
                Ok(target.task_id)
            }
            AcrComponentRouteKind::Broadcast => {
                let Some(rcv) = target.declared_components.receivers.iter().find(|r| {
                    r.matches(component_or_authority)
                        || r.intent_filters
                            .iter()
                            .any(|f| f.actions.iter().any(|a| a == component_or_authority))
                }) else {
                    return Err(AcrComponentRouteStatus::NotFound);
                };
                if !rcv.is_enabled() {
                    return Err(AcrComponentRouteStatus::Disabled);
                }
                self.caller_authorized(
                    caller_package,
                    caller_is_system,
                    target_package,
                    rcv.is_exported(),
                    rcv.permission.as_deref(),
                )?;
                Ok(target.task_id)
            }
            AcrComponentRouteKind::ProviderQuery => {
                let Some(prov) = target.declared_components.providers.iter().find(|p| {
                    p.authorities.iter().any(|a| a == component_or_authority)
                        || p.matches(component_or_authority)
                }) else {
                    return Err(AcrComponentRouteStatus::NotFound);
                };
                if !prov.is_enabled() {
                    return Err(AcrComponentRouteStatus::Disabled);
                }
                self.caller_authorized(
                    caller_package,
                    caller_is_system,
                    target_package,
                    prov.is_exported(),
                    prov.read_permission.as_deref(),
                )?;
                Ok(target.task_id)
            }
        }
    }
}

/// The wire version of a child component frame.
///
/// WHY a version byte: the frame carries the real caller's identity (ACR-04),
/// and a future format that carries more must not be misread by a target that
/// only knows this layout. A target refuses any version it does not speak.
const ACR_CHILD_FRAME_VERSION: u8 = 1;

/// Builds the component frame `acrd` forwards to the target child, carrying
/// the kernel-attested caller identity beside the command.
///
/// WHY the caller travels in the frame: the sender check at the target
/// authenticates `acrd` as the messenger -- the real caller's identity would
/// otherwise be lost, and the target would have to guess it. The coordinator
/// stamps the frame from `task_identity_query` on the routing request's
/// sender, an identity the kernel attests and userspace cannot forge, so the
/// target receives "who asked for this component" as a fact, not a claim.
///
/// Layout: `[magic(4)][version(1)][caller_pkg_len(1)][caller_pkg_utf8]
/// [caller_task_id(8 LE)][command body..]`, where the body keeps the
/// per-magic shape it always had (SVCE: `[op(1)][name]`; BRCS/PROV: the
/// action / authority).
///
/// WHY the length byte is safe here: the stamped package is the
/// coordinator's full registered name (resolved from the kernel-attested task
/// id, because `TaskIdentityInfo.package_id` itself is a 32-byte field and
/// would truncate longer APK names), and the platform's package rule
/// (`is_valid_package_name`) caps names at 128 bytes, so the `u8` length
/// cannot overflow. The target re-validates every field strictly regardless
/// (see `parse_acr_child_component_frame`); a frame is a fact to be checked,
/// never trusted for its shape alone.
pub fn build_acr_child_component_frame(
    kind: AcrComponentRouteKind,
    component_or_authority: &str,
    caller_package: &str,
    caller_task_id: u64,
) -> Result<alloc::vec::Vec<u8>, &'static str> {
    // WHY the length is checked here and not only asserted: the frame carries a
    // `u8` package length. A caller that bypasses the coordinator's valid-name
    // filter and passes a >255-byte package must not silently truncate it into
    // a different, valid identity in a release build. The coordinator stamps
    // names bounded by `is_valid_package_name` (<=128), but this public helper
    // is a fact-building API and must refuse rather than mis-frame.
    if caller_package.len() > u8::MAX as usize {
        return Err("caller_package_too_long");
    }
    let mut frame = alloc::vec::Vec::new();
    let magic: &[u8; 4] = match kind {
        AcrComponentRouteKind::ServiceStart
        | AcrComponentRouteKind::ServiceStop
        | AcrComponentRouteKind::ServiceBind
        | AcrComponentRouteKind::ServiceUnbind => b"SVCE",
        AcrComponentRouteKind::Broadcast => b"BRCS",
        AcrComponentRouteKind::ProviderQuery => b"PROV",
    };
    frame.extend_from_slice(magic);
    frame.push(ACR_CHILD_FRAME_VERSION);
    frame.push(caller_package.len() as u8);
    frame.extend_from_slice(caller_package.as_bytes());
    frame.extend_from_slice(&caller_task_id.to_le_bytes());
    match kind {
        AcrComponentRouteKind::ServiceStart => {
            frame.push(1);
            frame.extend_from_slice(component_or_authority.as_bytes());
        }
        AcrComponentRouteKind::ServiceStop => {
            frame.push(2);
            frame.extend_from_slice(component_or_authority.as_bytes());
        }
        AcrComponentRouteKind::ServiceBind => {
            frame.push(3);
            frame.extend_from_slice(component_or_authority.as_bytes());
        }
        AcrComponentRouteKind::ServiceUnbind => {
            frame.push(4);
            frame.extend_from_slice(component_or_authority.as_bytes());
        }
        AcrComponentRouteKind::Broadcast => {
            frame.extend_from_slice(component_or_authority.as_bytes());
        }
        AcrComponentRouteKind::ProviderQuery => {
            frame.extend_from_slice(component_or_authority.as_bytes());
        }
    }
    Ok(frame)
}

/// Largest child component frame the kernel's microkernel IPC transport
/// accepts. WHY a local constant: the frame is sent with the platform's IPC
/// send, which refuses payloads above the kernel's `IPC_MAX_PAYLOAD` (64);
/// the coordinator must refuse with an honest status before that send instead
/// of surfacing the transport's generic not-found.
const ACR_CHILD_FRAME_IPC_LIMIT: usize = 64;

/// WHY the frame is checked before the send: an authorized route whose frame
/// exceeds the transport limit is a delivery failure, not a missing target or
/// a bad caller identity. Refusing with `Malformed` and a log keeps the two
/// distinguishable for the caller and the log.
fn child_frame_fits_ipc(frame: &[u8]) -> bool {
    frame.len() <= ACR_CHILD_FRAME_IPC_LIMIT
}

/// The caller identity and command body a validated child frame carries.
struct AcrChildComponentFrame<'a> {
    /// The caller's kernel-attested package name.
    package: alloc::string::String,
    /// The caller's kernel-attested task id. Never 0: task 0 is the
    /// primordial kernel thread, which is not an application caller.
    task_id: u64,
    /// The command body after the caller block (SVCE op+name, or the
    /// broadcast action / provider authority).
    body: &'a [u8],
}

/// Parses and strictly validates a child component frame's caller block.
///
/// WHY validation is strict and total: the frame arrives from `acrd`, but a
/// frame is checked, not trusted -- a buggy coordinator, a corrupted hop or a
/// forged message must not be able to drive the target's component machinery.
/// The target enforces: the version it speaks, bounded lengths that fit the
/// payload, the platform's own package-name rule (`is_valid_package_name`:
/// non-empty, dot-separated segments, at most 128 bytes), UTF-8, and a
/// non-zero caller task id. Anything else is refused with an honest status;
/// the caller performs no side effect on refusal.
/// Parses a child component frame, checking its magic against itself.
    ///
    /// WHY a separate expected-magic entry point: the dispatcher knows which
    /// command the platform asked for. A frame whose magic does not match that
    /// request must be refused before its body is interpreted, so a body from a
    /// different component kind cannot be read as a service operation. Tests
    /// use the self-checking wrapper; production uses the expected-magic entry
    /// point.
    fn parse_acr_child_component_frame(payload: &[u8]) -> Result<AcrChildComponentFrame<'_>, &'static str> {
        if payload.len() < 4 {
            return Err("malformed_caller_frame");
        }
        let magic = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
        parse_acr_child_component_frame_expected(magic, payload)
    }

    fn parse_acr_child_component_frame_expected(
        magic: u32,
        payload: &[u8],
    ) -> Result<AcrChildComponentFrame<'_>, &'static str> {
        // [magic(4)][version(1)][pkg_len(1)][pkg][task_id(8 LE)], then body.
        const CALLER_BLOCK_MIN: usize = 1 + 1 + 8;
        if payload.len() < 4 + CALLER_BLOCK_MIN {
            return Err("malformed_caller_frame");
        }
        let actual_magic = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
        if actual_magic != magic {
            return Err("magic_mismatch");
        }
        if payload[4] != ACR_CHILD_FRAME_VERSION {
        return Err("unsupported_frame_version");
    }
    let pkg_len = payload[5] as usize;
    let body_start = 4 + 1 + 1 + pkg_len + 8;
    if body_start > payload.len() {
        // Truncated frame, or a length byte that claims more than the payload
        // carries -- both are malformed; neither may read past the buffer.
        return Err("malformed_caller_frame");
    }
    let package_bytes = &payload[6..6 + pkg_len];
    let package = core::str::from_utf8(package_bytes).map_err(|_| "invalid_caller_package")?;
    if !interos_android_format::apk::is_valid_package_name(package) {
        return Err("invalid_caller_package");
    }
    let task_id = u64::from_le_bytes([
        payload[6 + pkg_len],
        payload[7 + pkg_len],
        payload[8 + pkg_len],
        payload[9 + pkg_len],
        payload[10 + pkg_len],
        payload[11 + pkg_len],
        payload[12 + pkg_len],
        payload[13 + pkg_len],
    ]);
    if task_id == 0 {
        // Task 0 is the primordial kernel thread; no application caller is
        // it, so a frame naming it is not a caller identity at all.
        return Err("malformed_caller_frame");
    }
    Ok(AcrChildComponentFrame {
        package: alloc::string::String::from(package),
        task_id,
        body: &payload[body_start..],
    })
}

/// Admission decision for the out-of-band "INST" install arm's IPC sender.
///
/// WHY only the kernel-direct sender class is admitted: the arm mutates
/// device state -- it reads the kernel candidate store, digest-verifies the
/// staged artifact, and registers the package with the kernel registry -- so
/// it must authenticate its sender like every sibling arm. Its only
/// legitimate sender is the kernel's serial APK_STAGE_COMMIT flow, which
/// stages, digest-binds and claims the candidate for acrd, then delivers the
/// message kernel-direct under TaskId(0) (`send_direct(TaskId(0), ...)` in
/// kernel/src/serial.rs). A hostile APK child holds an object-scoped IpcSend
/// capability to its parent acrd (kernel/src/task/user.rs,
/// spawn_android_app_process), so without this check any task that can reach
/// acrd's mailbox can drive the arm with a claimed candidate handle.
///
/// WHY the check is the raw sender id and not `task_identity_query` like the
/// sibling arms: the identity syscall maps a target of 0 to the *caller*
/// (kernel/src/syscall/mod.rs, sys_task_identity_query), so no userspace task
/// can query TaskId(0)'s identity -- the kernel class is only expressible as
/// the sender id itself. TaskId(0) is unforgeable from userspace: the send
/// syscall stamps the sender from the scheduler's current task
/// (kernel/src/syscall/mod.rs, sys_ipc_send), and spawned tasks draw ids from
/// 1 up (kernel/src/task/mod.rs, TaskId::new); only the primordial kernel
/// main thread runs as Task 0. The same kernel-sender convention already
/// guards `receive_any` loops in this crate (keystored's `sender != 0` gate
/// and aid's `sender_is_authorized`).
pub(crate) fn inst_install_sender_admitted(sender: u64) -> bool {
    sender == 0
}

// ---------------------------------------------------------------------------
// §5.1 ACR resource-budget production wiring (acrd + guest child).
//
// WHY the wiring lives here and not only in the acr crate: the budgets are
// per-process contracts. `acrd` and each `acr-app-runtime` child are separate
// tasks in separate address spaces, so each side holds its own
// `AcrResourceBudget` and enforces the one contract against the scopes it can
// actually observe. The pure decision logic below is extracted from the daemon
// loops so the host suite can drive it directly (the `run_acr` /
// `run_acr_app_runtime` loops themselves cannot run on the host -- the same
// ceiling the ACR-09 pins document); the pins at the end of this file pin the
// daemon loops' consultation of it.
// ---------------------------------------------------------------------------

use interos_acr::budget::{
    AcrResourceBudget, BudgetCategory, BudgetFormatter, BudgetRefusal, Reservation,
};
#[cfg(test)]
use interos_acr::budget::{PerAppLimits, SystemLimits};
use interos_acr::manager::RuntimeResourceReservations;

/// The ACR budget decision for one committed artifact registration (§5.1,
/// `acrd` side).
///
/// WHY the charge follows the commit: the kernel assigns the stable app uid
/// INSIDE `package_register_apk_ext` (kernel/src/package/registry.rs,
/// `allocate_android_uid`; an update reuses the previous entry's uid), so
/// before the commit there is no scope to charge -- and the budget contract
/// forbids inventing app identities ("the key is the scope label the caller
/// owns; this module does not invent app identities"). The kernel's own
/// blob-store quota is the pre-commit admission (it accounts the replacement
/// net: the stored blob replaces the package's previous one); this charge is
/// the ACR contract's accounting of what was committed, and it gates the
/// launch: a refusal blocks the launch (fail-closed) and is logged with the
/// refusal's category and reason (the exact figures stay in the budget's own
/// counters, per the aggregate-only diagnostics convention), while the
/// registration the kernel already committed stays committed and the log
/// says exactly that.
///
/// WHY the previous charge is released on a replacement: the kernel blob
/// store keys one blob per package and `put_verified` replaces it (the old
/// backing file is reclaimed when unreferenced), so the resource the old
/// charge accounted for is actually gone by the time the commit answers --
/// releasing it is the "release ONLY when the resource is actually gone"
/// rule applied to real ownership, and the hardened API makes the release
/// exact and flags any mismatch instead of absorbing it.
pub(crate) fn acrd_charge_committed_storage(
    budget: &mut AcrResourceBudget,
    committed: &mut alloc::collections::BTreeMap<u32, Reservation>,
    app_uid: u32,
    artifact_bytes: usize,
) -> Result<(), BudgetRefusal> {
    // The replacement made the previous artifact gone: release its charge
    // before admitting the new one.
    if let Some(previous) = committed.remove(&app_uid) {
        let _ = budget.release_reservation(previous);
    }
    let token = budget.reserve_tracked(
        u64::from(app_uid),
        BudgetCategory::PackageStorage,
        artifact_bytes,
    )?;
    committed.insert(app_uid, token);
    Ok(())
}

/// The budget-tracked reservations one guest-child launch attempt holds.
///
/// WHY the handles are kept per attempt: the §5.1 rules are "roll back on
/// failure", "release ONLY when the resource is actually gone", and "never
/// double-release". Each handle is consumed exactly once by the release at
/// the point its resource drops, and a hardened-API diagnostic (rather than
/// a silent absorb) reports any handle that was already consumed.
#[derive(Debug, Default)]
pub(crate) struct ChildLaunchReservations {
    /// `ApkBytes` for the artifact buffer while it is alive in this task.
    apk_bytes: Option<Reservation>,
    /// `DexClassMetadata` for the DEX files this launch parsed.
    dex_class_metadata: Option<Reservation>,
    /// The retained-resource extraction handles (bytes + file count).
    resources: Option<RuntimeResourceReservations>,
}

impl ChildLaunchReservations {
    /// Releases exactly what was taken. Every handle is consumed; an empty
    /// set is a no-op and can never flag a mismatch.
    fn release_all(&mut self, budget: &mut AcrResourceBudget) {
        if let Some(token) = self.apk_bytes.take() {
            let _ = budget.release_reservation(token);
        }
        if let Some(token) = self.dex_class_metadata.take() {
            let _ = budget.release_reservation(token);
        }
        if let Some(res) = self.resources.take() {
            let _ = res.release(budget);
        }
    }
}

/// One guest child's ACR resource budget and its launch-accounting state.
///
/// WHY two reservation sets (`attempt` and `live`): a re-launch reserves the
/// new instance's resources while the old instance is still running, so both
/// are genuinely alive at once and both must be accounted -- releasing the
/// old one earlier would under-report live memory, and never releasing it
/// would leak the accounting. The previous instance's accounting is released
/// exactly when the old instance value is replaced (its resources drop
/// there); the finished attempt is adopted then. A failed launch rolls its
/// own attempt back and never touches the live instance's accounting.
///
/// WHY instance replacement releases instead of reaping: the scope (this
/// child's uid) survives a re-launch, and [`AcrResourceBudget::reap_scope`]
/// drops the WHOLE scope -- it would take the new instance's admission with
/// it. `reap_scope` is reserved for the point the scope itself is gone
/// ([`Self::reap_scope`]), which for a child is process death (the budget
/// dies with the task; nothing observes the accounting afterwards).
#[derive(Debug)]
pub(crate) struct AcrChildBudget {
    budget: AcrResourceBudget,
    scope: u64,
    attempt: ChildLaunchReservations,
    live: ChildLaunchReservations,
}

impl AcrChildBudget {
    /// Builds the child's own budget with canonical limits, scoped to the
    /// child's own kernel-attested uid ("scope = self").
    pub(crate) fn new(scope: u64) -> Self {
        Self {
            budget: AcrResourceBudget::new(),
            scope,
            attempt: ChildLaunchReservations::default(),
            live: ChildLaunchReservations::default(),
        }
    }

    /// Builds the child's budget with explicit limits (test seam for
    /// refusal cases the canonical limits cannot reach on host sizes).
    ///
    /// WHY `cfg(test)`: the daemon path constructs with canonical limits;
    /// explicit limits exist so the host suite can drive the refusals the
    /// canonical ceilings cannot reach at host sizes.
    #[cfg(test)]
    pub(crate) fn with_limits(scope: u64, per_app: PerAppLimits, system: SystemLimits) -> Self {
        Self {
            budget: AcrResourceBudget::with_limits(per_app, system),
            scope,
            attempt: ChildLaunchReservations::default(),
            live: ChildLaunchReservations::default(),
        }
    }

    // WHY the accessors and the scope reap are `cfg(test)`: the daemon path
    // drives the budget exclusively through the charge / rollback / install
    // methods below (each at the point its rule demands); these seams exist
    // for the host suite to observe the counters and to exercise the scope
    // teardown the budget API owns. The production scope-death point for a
    // child is process death -- the budget dies with the task and nothing
    // observes the accounting afterwards -- so the daemon never reaps; see
    // the type-level comment on [`Self::reap_scope`] for why instance
    // replacement releases instead.
    /// The one budget contract this child's launch path is admitted by.
    #[cfg(test)]
    pub(crate) fn budget(&self) -> &AcrResourceBudget {
        &self.budget
    }

    /// Mutable access for tests that mint stand-in handles; the daemon's
    /// real extraction goes through [`Self::extract_runtime_resources_tracked`].
    #[cfg(test)]
    pub(crate) fn budget_mut(&mut self) -> &mut AcrResourceBudget {
        &mut self.budget
    }

    /// This child's scope: its own kernel-attested uid.
    #[cfg(test)]
    pub(crate) fn scope(&self) -> u64 {
        self.scope
    }

    /// §5.1 rule -- reserve BEFORE the allocation: charges the MEASURED
    /// artifact size for the read stage before the artifact buffer is
    /// allocated. A refusal commits nothing, so the caller allocates nothing
    /// and fails closed.
    pub(crate) fn reserve_artifact(&mut self, bytes: usize) -> Result<(), BudgetRefusal> {
        debug_assert!(
            self.attempt.apk_bytes.is_none(),
            "an attempt charges its artifact once"
        );
        let token = self
            .budget
            .reserve_tracked(self.scope, BudgetCategory::ApkBytes, bytes)?;
        self.attempt.apk_bytes = Some(token);
        Ok(())
    }

    /// The artifact buffer is gone (dropped at the end of the read stage, or
    /// the launch failed): release its charge at exactly this point. In the
    /// bare-DEX path the buffer IS the DEX payload and moves into the
    /// attempt instead, so this is not called there.
    pub(crate) fn release_artifact_charge(&mut self) {
        if let Some(token) = self.attempt.apk_bytes.take() {
            let _ = self.budget.release_reservation(token);
        }
    }

    /// §5.1 charge point (child DEX stage): the DEX-file cardinality
    /// measured from the parsed container, admitted BEFORE any DEX is
    /// parsed. A refusal commits nothing and refuses the launch.
    pub(crate) fn charge_dex_files(&mut self, count: usize) -> Result<(), BudgetRefusal> {
        debug_assert!(
            self.attempt.dex_class_metadata.is_none(),
            "an attempt charges its DEX count once"
        );
        let token = self
            .budget
            .reserve_tracked(self.scope, BudgetCategory::DexClassMetadata, count)?;
        self.attempt.dex_class_metadata = Some(token);
        Ok(())
    }

    /// The transient per-parse parser working set for one DEX member: the
    /// parse's working buffer, charged for the parse's duration. The parsed
    /// DEX's retained raw bytes stay bounded by the launch's memory-quota
    /// read bound (the pre-existing ad-hoc limit for that resource); this
    /// increment routes the parse-stage working set through the one contract
    /// without forking a second DEX-byte limit the platform never had.
    pub(crate) fn reserve_dex_parse_working_set(
        &mut self,
        bytes: usize,
    ) -> Result<Reservation, BudgetRefusal> {
        self.budget
            .reserve_tracked(self.scope, BudgetCategory::ParserWorkingSet, bytes)
    }

    /// Releases one transient parse working-set reservation (both exits).
    pub(crate) fn release_transient_reservation(&mut self, token: Reservation) {
        let _ = self.budget.release_reservation(token);
    }

    /// Adopts a set of lifetime reservation handles into this attempt.
    pub(crate) fn attach_resource_reservations(
        &mut self,
        reservations: RuntimeResourceReservations,
    ) {
        debug_assert!(
            self.attempt.resources.is_none(),
            "an attempt extracts its resources once"
        );
        self.attempt.resources = Some(reservations);
    }

    /// §5.1 charge point (child resource stage): runs the REAL extraction
    /// (`extract_apk_runtime_resources_for_memory_quota_tracked`) through
    /// this child's budget and adopts its lifetime handles. The extraction
    /// itself reserves the measured declared set before inflating anything,
    /// charges the per-member working sets, and rolls its own transient
    /// tokens back on every failure exit; a refusal commits nothing.
    pub(crate) fn extract_runtime_resources_tracked(
        &mut self,
        apk_bytes: &[u8],
        memory_quota_bytes: usize,
    ) -> Result<interos_acr::manager::AcrRuntimeResources, interos_acr::manager::AcrError> {
        let (resources, reservations) =
            interos_acr::manager::extract_apk_runtime_resources_for_memory_quota_tracked(
                &mut self.budget,
                self.scope,
                apk_bytes,
                memory_quota_bytes,
            )?;
        self.attach_resource_reservations(reservations);
        Ok(resources)
    }

    /// Rolls back the current attempt: releases exactly the tokens it took.
    /// Called at EVERY failure exit after the first admission.
    pub(crate) fn rollback_attempt(&mut self) {
        self.attempt.release_all(&mut self.budget);
    }

    /// Instance replacement / teardown (§5.1): the previous live instance's
    /// resources are gone at this point (the old instance value was just
    /// dropped by the caller), so its accounting is released with it, and
    /// the finished attempt becomes the live accounting.
    pub(crate) fn install_live(&mut self) {
        self.live.release_all(&mut self.budget);
        self.live = core::mem::take(&mut self.attempt);
    }

    /// Scope teardown: drops the scope's whole accounting AND consumes its
    /// live handles. WHY the local sets are dropped un-released: the budget
    /// consumes this scope's handles with the reap, so releasing them
    /// afterwards would be a flagged double release. This is the operation
    /// for the point the SCOPE is gone -- instance replacement uses
    /// [`Self::install_live`] instead, because the scope survives a
    /// re-launch and reaping would drop the new instance's admission too.
    #[cfg(test)]
    pub(crate) fn reap_scope(&mut self) -> bool {
        self.attempt = ChildLaunchReservations::default();
        self.live = ChildLaunchReservations::default();
        self.budget.reap_scope(self.scope)
    }

    /// Aggregate-only diagnostics (never per-app identities): the
    /// deterministic budget snapshot for the serial path.
    pub(crate) fn diagnostics(&self) -> alloc::string::String {
        BudgetFormatter::format(&self.budget.snapshot())
    }
}

/// Android Compatibility Runtime daemon execution path (`acrd`).
///
/// Designated as userspace compatibility service coordinator.
/// Coordinates Ring-3 Android app domains, package verification, process lifecycle,
/// and surface binding outside Ring 0.
pub fn run_acr() -> ! {
    let _ = std::log("[acrd] userspace Android Compatibility Runtime daemon online (Ring 3 isolation).");
    let timer_slot = std::cap_lookup(std::cap_type::TIMER_TICK_READ, 0).ok();
    let ipc_slot = std::cap_lookup(std::cap_type::IPC_RECEIVE, 0).ok();
    let has_epoll = std::cap_lookup(std::cap_type::EVENT_POLL, 0).is_ok();
    let mut last_tick = 0u64;
    let mut coordinator = AcrComponentCoordinator::new();

    // §5.1 production wiring (acrd side): ONE budget contract for every
    // installed-app scope, rather than one budget per app. WHY: the
    // system-wide slice of the limits is only enforceable as a single
    // aggregate counter across all scopes -- N independent per-app budgets
    // cannot enforce a system limit at all (each one's "system" total would
    // be its own app's usage) -- and the budget type already owns the
    // per-app slice (`scope` = the kernel-assigned app uid), so every
    // installed app gets its own admission boundary inside one contract
    // whose invariant (`system_used == sum(per_app_used)`) the system limit
    // is trusted by.
    let mut resource_budget = AcrResourceBudget::new();
    // The committed-artifact storage reservations by app uid. WHY they
    // outlive the INST arm: the committed blobs stay in the kernel store
    // until replaced, so their handles must survive the arm to be released
    // exactly when a replacement makes them gone (see
    // `acrd_charge_committed_storage`).
    let mut committed_storage: alloc::collections::BTreeMap<u32, Reservation> =
        alloc::collections::BTreeMap::new();

    let mut rx_buf = [0u8; 1024];

    loop {
        if let Some(_) = ipc_slot {
            while let Ok((sender, msg_type, len)) = std::ipc::receive_any(&mut rx_buf) {
                if len >= 4 {
                    let msg_magic = u32::from_le_bytes([rx_buf[0], rx_buf[1], rx_buf[2], rx_buf[3]]);
                    match msg_magic {
                        // "INST" (0x5453_4E49) Out-of-band candidate artifact installation request
                        0x5453_4E49 => {
                            // Sender authentication (ACR-09 follow-up): this arm mutates
                            // device state, so it authenticates its sender before any
                            // candidate-store access, like every sibling arm. Only the
                            // kernel's serial APK_STAGE_COMMIT provisioning flow is a
                            // legitimate sender; it delivers kernel-direct under
                            // TaskId(0). Everything else -- including a hostile APK
                            // child, whose only IpcSend capability targets its parent
                            // acrd -- is refused here, before the claimed candidate
                            // handle is ever read. See
                            // inst_install_sender_admitted for the identity model.
                            if !inst_install_sender_admitted(sender) {
                                let _ = std::log("[acrd] REJECT INST from unauthorized sender (kernel-direct provisioning only)");
                                continue;
                            }
                            let _ = std::log("[acrd] processing out-of-band candidate artifact installation request");
                            if len >= 48 {
                                let candidate_handle = u32::from_le_bytes([rx_buf[4], rx_buf[5], rx_buf[6], rx_buf[7]]);
                                let surface_id = u32::from_le_bytes([rx_buf[8], rx_buf[9], rx_buf[10], rx_buf[11]]);
                                let _flags = u32::from_le_bytes([rx_buf[12], rx_buf[13], rx_buf[14], rx_buf[15]]);
                                let mut expected_candidate_digest = [0u8; 32];
                                expected_candidate_digest.copy_from_slice(&rx_buf[16..48]);

                                let _ = std::log(&alloc::format!("[acrd] candidate handle={}, reading bytes...", candidate_handle));

                                // 1. Read candidate unverified artifact in chunks from kernel candidate store
                                let mut candidate_bytes = alloc::vec::Vec::new();
                                let mut chunk = [0u8; 4096];
                                let mut offset = 0u32;
                                let mut read_failed = false;
                                loop {
                                    match std::candidate_artifact_read(candidate_handle, offset, &mut chunk) {
                                        Ok(0) => {
                                            let _ = std::log(&alloc::format!("[acrd] candidate read done, bytes={}", candidate_bytes.len()));
                                            break;
                                        }
                                        Ok(n) => {
                                            candidate_bytes.extend_from_slice(&chunk[..n]);
                                            offset += n as u32;
                                        }
                                        Err(e) => {
                                            let _ = std::log(&alloc::format!("[acrd] candidate_artifact_read err={}", e));
                                            read_failed = true;
                                            break;
                                        }
                                    }
                                }

                                if read_failed || candidate_bytes.is_empty() {
                                    let _ = std::log("[acrd] REJECT candidate artifact read failed or empty");
                                    continue;
                                }

                                // 2. Verify candidate artifact digest against expected digest
                                let computed_candidate_digest = std::crypto::Sha256::digest(&candidate_bytes);
                                if computed_candidate_digest != expected_candidate_digest {
                                    let _ = std::log("[acrd] REJECT candidate artifact digest mismatch");
                                    continue;
                                }

                                let _ = std::log("[acrd] parsing APK package...");

                                // 3. Parse and cryptographically verify APK package for registration
                                // (defers full DEX decompression and resources.arsc parsing to app runtime)
                                let apk = match interos_android_format::apk::ApkPackage::parse_for_registration(&candidate_bytes) {
                                    Ok(a) => a,
                                    Err(_) => {
                                        let _ = std::log("[acrd] REJECT candidate APK format parse error");
                                        continue;
                                    }
                                };

                                if !apk.is_signed {
                                    let _ = std::log("[acrd] REJECT candidate APK is unsigned");
                                    continue;
                                }

                                let Some(ref signing_details) = apk.signing_details else {
                                    let _ = std::log("[acrd] REJECT candidate APK lacks verified signing details");
                                    continue;
                                };
                                let signer_identity = signing_details.primary_cert_fingerprint;
                                if signer_identity == [0u8; 32] {
                                    let _ = std::log("[acrd] REJECT candidate APK has zero-valued signer certificate fingerprint");
                                    continue;
                                }

                                // ACR-03: the registry this coordinator keeps -- and
                                // the grants the child runtime mirrors through the
                                // attested audit -- must be what the platform's audit
                                // GRANTED, never what the manifest DECLARED. This arm
                                // parsed with the full signing-block verification, so
                                // the ordinary audit runs here unmodified. A
                                // non-Approved status is a refusal point at
                                // registration: nothing is committed to the kernel
                                // registry, nothing is launched, and the reason is
                                // logged. (The audit runs before the kernel commit so
                                // a refused candidate leaves no registration behind.)
                                // WHY 0 for the base cap id: the audit ignores
                                // it (the grants come from the manifest's own
                                // declarations), and no capability id exists
                                // yet at registration time.
                                let permission_profile =
                                    apk.audit_and_create_container(0);
                                if permission_profile.status
                                    != interos_android_format::apk::AcrAuditStatus::Approved
                                {
                                    let _ = std::log(&alloc::format!(
                                        "[acrd] REJECT candidate APK permission audit (status={:?})",
                                        permission_profile.status
                                    ));
                                    continue;
                                }

                                let version_code = apk.manifest.version_code as u64;
                                let min_sdk = 21u32;
                                let target_sdk = apk.manifest.target_sdk;

                                let major = (version_code >> 32) as u16;
                                let minor = (version_code >> 16) as u16;
                                let patch = version_code as u16;

                                // 4. Atomically commit candidate artifact and register verified package in kernel registry
                                if let Ok(app_uid) = std::package_register_apk_ext(
                                    &apk.manifest.package_name,
                                    (major, minor, patch),
                                    version_code,
                                    min_sdk,
                                    target_sdk,
                                    &computed_candidate_digest,
                                    &signer_identity,
                                    candidate_handle,
                                ) {
                                    let _ = std::log("[acrd] verified and registered Android package with stable UID");
                                    // §5.1 production wiring (acrd side): account
                                    // the MEASURED committed artifact under the
                                    // kernel-assigned scope and gate the launch on
                                    // it. A refusal commits nothing to the budget,
                                    // blocks the launch (fail-closed), and is
                                    // logged with the refusal's category and
                                    // reason -- the exact figures stay in the
                                    // budget's own counters, per the aggregate-only
                                    // diagnostics convention; the registration the
                                    // kernel already committed stays committed and
                                    // the log says so. See
                                    // `acrd_charge_committed_storage` for why the
                                    // charge follows the commit (the uid scope is
                                    // assigned inside it).
                                    match acrd_charge_committed_storage(
                                        &mut resource_budget,
                                        &mut committed_storage,
                                        app_uid,
                                        candidate_bytes.len(),
                                    ) {
                                        Ok(()) => {
                                            let _ = std::log(&alloc::format!(
                                                "[acrd] committed storage admitted for the registered app scope; budget snapshot (aggregate only):\n{}",
                                                BudgetFormatter::format(&resource_budget.snapshot())
                                            ));
                                        }
                                        Err(refusal) => {
                                            // WHY category + reason and not the
                                            // refusal's full Display: the refusal
                                            // carries the refused scope's actual
                                            // and requested byte figures, and the
                                            // diagnostics convention here is
                                            // aggregate-only -- no per-app bytes
                                            // in the log. The exact numbers live
                                            // in the budget's own counters
                                            // (`refusals_by`) and the aggregate
                                            // snapshot below.
                                            let _ = std::log(&alloc::format!(
                                                "[acrd] REJECT package storage budget (uid={}, category={}, reason={:?}): the kernel-committed artifact stays registered under the store quota; launch blocked, accounting refused",
                                                app_uid,
                                                refusal.category.name(),
                                                refusal.reason
                                            ));
                                            let _ = std::log(&alloc::format!(
                                                "[acrd] budget snapshot after refused storage admission (aggregate only):\n{}",
                                                BudgetFormatter::format(&resource_budget.snapshot())
                                            ));
                                            continue;
                                        }
                                    }
                                    if let Ok(task_id) = std::app_launch(&apk.manifest.package_name) {
                                        let _ = std::log("[acrd] spawned isolated Android child task");
                                        // ACR-03: the registry holds the audit's
                                        // grants -- the same `granted_permissions`
                                        // the child derives for its own instance
                                        // from the same manifest bytes through the
                                        // attested audit.
                                        coordinator.register_app(
                                            &apk.manifest.package_name,
                                            task_id,
                                            app_uid,
                                            interos_acr::manager::report_package_components(&apk),
                                            permission_profile.granted_permissions,
                                        );
                                        // Construct compact bounded 54-byte LNCH descriptor:
                                        // magic "LNCH" (4) + version (2) + surface_id (4) + memory_quota (4) + target_sdk (4) + app_uid (4) + code_digest (32) = 54 bytes
                                        let mut lnch = [0u8; 54];
                                        lnch[0..4].copy_from_slice(b"LNCH");
                                        lnch[4..6].copy_from_slice(&1u16.to_le_bytes());
                                        lnch[6..10].copy_from_slice(&surface_id.to_le_bytes());
                                        lnch[10..14].copy_from_slice(&(128 * 1024 * 1024u32).to_le_bytes());
                                        lnch[14..18].copy_from_slice(&target_sdk.to_le_bytes());
                                        lnch[18..22].copy_from_slice(&app_uid.to_le_bytes());
                                        lnch[22..54].copy_from_slice(&computed_candidate_digest);

                                        let _ = std::ipc_send(task_id, 0x0052_4341, &lnch);

                                        let mut resp = [0u8; 16];
                                        resp[0..4].copy_from_slice(&0x5453_4E49u32.to_le_bytes());
                                        resp[4..8].copy_from_slice(&app_uid.to_le_bytes());
                                        resp[8..16].copy_from_slice(&task_id.to_le_bytes());
                                        let _ = std::ipc_send(sender, msg_type, &resp);
                                    } else {
                                        let _ = std::log("[acrd] REJECT app_launch failed");
                                    }
                                } else {
                                    let _ = std::log("[acrd] REJECT package registration failed");
                                }
                            }
                        }
                        // ACR-09 remediation (harsh ACR audit): the inline
                        // "ACR\0" (0x0052_4341) APK install/launch arm was
                        // REMOVED from this dispatch.
                        //
                        // WHY removed rather than sender-authenticated: it was
                        // the one acrd arm that parsed, stored, and registered
                        // an inline APK with no task_identity_query sender
                        // check, while every sibling path authenticates. This
                        // dispatch keys on the payload magic, so any task that
                        // can deliver an IPC message to acrd -- including a
                        // hostile APK child, whose only IpcSend capability
                        // targets its parent acrd (kernel/src/task/user.rs,
                        // spawn_android_app_process) -- could make acrd spend
                        // its PackageInstall capability (syscalls 170/171
                        // authorize the calling task) to store and register an
                        // attacker-supplied artifact: a confused deputy. A
                        // sender check would have guarded an interface with no
                        // caller: nothing in this tree (kernel, apps, tools,
                        // tests, host crates) sends the "ACR\0" payload magic
                        // to acrd, and the git history shows the arm was born
                        // receiver-only.
                        //
                        // The verified install path lives elsewhere and is
                        // unchanged:
                        //   - the out-of-band "INST" arm above (0x5453_4E49),
                        //     fed only by the kernel serial APK_STAGE_COMMIT
                        //     flow (kernel/src/serial.rs), which stages the
                        //     candidate artifact, binds its SHA-256 digest,
                        //     and claims it for acrd before the message is
                        //     sent;
                        //   - the host-side AcrManager::install_and_launch API
                        //     (crates/interos-acr/src/manager.rs) used by host
                        //     verification;
                        //   - the "LNCH" launch descriptor acrd sends to a
                        //     spawned child after kernel-verified
                        //     registration, which the child authenticates
                        //     against parent-acrd identity, uid, and code
                        //     digest in run_acr_app_runtime.
                        // "COMP" (0x504D_4F43) Cross-app component IPC routing:
                        // [magic(4)][kind(1)][pkg_len(1)][comp_len(2 LE)][pkg_utf8][comp_utf8]
                        0x504D_4F43 => {
                            let mut resp = [0u8; 16];
                            resp[0..4].copy_from_slice(b"COMP");
                            let kind_byte = if len >= 5 { rx_buf[4] } else { 0 };
                            resp[4] = kind_byte;
                            let status = if len < 8 {
                                AcrComponentRouteStatus::Malformed
                            } else if let Some(kind) = AcrComponentRouteKind::from_u8(kind_byte) {
                                let pkg_len = rx_buf[5] as usize;
                                let comp_len = u16::from_le_bytes([rx_buf[6], rx_buf[7]]) as usize;
                                if 8 + pkg_len + comp_len > len {
                                    AcrComponentRouteStatus::Malformed
                                } else if let (Ok(target_pkg), Ok(comp)) = (
                                    core::str::from_utf8(&rx_buf[8..8 + pkg_len]),
                                    core::str::from_utf8(&rx_buf[8 + pkg_len..8 + pkg_len + comp_len]),
                                ) {
                                    match std::task_identity_query(sender) {
                                        Ok(caller_id) => {
                                            // The kernel's identity struct carries the
                                            // package in a fixed 32-byte field, while the
                                            // platform accepts APK names up to 128 bytes.
                                            // Stamping the identity directly would truncate a
                                            // long caller name and authorize/route it under a
                                            // different identity than the registry granted.
                                            // Resolve the full registered name from the
                                            // kernel-attested task id; an application caller
                                            // that is not registered is refused rather than
                                            // stamped with a truncated name. A system caller
                                            // with no registration uses its identity only when
                                            // it is a valid package name.
                                            let caller_pkg = if caller_id.is_application != 0 {
                                                coordinator.registered_package_for_task(caller_id.task_id)
                                            } else if caller_id.is_system != 0 {
                                                let pkg = caller_id.package_name();
                                                if interos_android_format::apk::is_valid_package_name(pkg) {
                                                    Some(pkg)
                                                } else {
                                                    None
                                                }
                                            } else {
                                                None
                                            };
                                            let caller_pkg = caller_pkg
                                                .filter(|pkg| interos_android_format::apk::is_valid_package_name(pkg));
                                            match coordinator.authorize_route(
                                                caller_pkg,
                                                caller_id.is_system != 0,
                                                kind,
                                                target_pkg,
                                                comp,
                                            ) {
                                                Ok(target_task_id) => {
                                                    // ACR-04: the child frame carries
                                                    // the real caller. The sender check
                                                    // at the target authenticates acrd as
                                                    // the messenger; without this stamp
                                                    // the target could not tell an
                                                    // application caller from any other,
                                                    // and the route would run on a
                                                    // fabricated system identity. The
                                                    // stamp is the kernel-attested
                                                    // identity of the routing sender --
                                                    // unforgeable from userspace.
                                                    //
                                                    // WHY a sender with no package
                                                    // identity is refused here rather
                                                    // than stamped with an empty name:
                                                    // the frame contract requires a real
                                                    // caller package, the target's strict
                                                    // validation would refuse an empty
                                                    // one, and fabricating a name would
                                                    // be the platform inventing an
                                                    // identity. Refusing with an honest
                                                    // status tells the sender the truth:
                                                    // this route cannot be stamped.
                                                    if let Some(caller_pkg) = caller_pkg {
                                                        match build_acr_child_component_frame(
                                                            kind,
                                                            comp,
                                                            caller_pkg,
                                                            caller_id.task_id,
                                                        ) {
                                                            Ok(child_frame) => {
                                                                if !child_frame_fits_ipc(&child_frame) {
                                                                    let _ = std::log(&alloc::format!(
                                                                        "[acrd] REJECT component frame: {} bytes exceeds the {}-byte IPC limit",
                                                                        child_frame.len(),
                                                                        ACR_CHILD_FRAME_IPC_LIMIT
                                                                    ));
                                                                    AcrComponentRouteStatus::Malformed
                                                                } else if std::ipc_send(target_task_id, 0x0052_4341, &child_frame).is_ok() {
                                                                    resp[8..16].copy_from_slice(&target_task_id.to_le_bytes());
                                                                    AcrComponentRouteStatus::Routed
                                                                } else {
                                                                    AcrComponentRouteStatus::NotFound
                                                                }
                                                            }
                                                            Err(err) => {
                                                                // WHY this is a refusal, not a
                                                                // fallback: a frame that cannot be
                                                                // built would be a truncated or
                                                                // mis-framed identity if it were
                                                                // sent anyway. Refuse honestly.
                                                                let _ = std::log(&alloc::format!(
                                                                    "[acrd] REJECT component frame: {err}"
                                                                ));
                                                                AcrComponentRouteStatus::Malformed
                                                            }
                                                        }
                                                    } else {
                                                        let _ = std::log("[acrd] REJECT component route: kernel-attested sender carries no package identity to stamp into the child frame");
                                                        AcrComponentRouteStatus::UnauthorizedCaller
                                                    }
                                                }
                                                Err(err_status) => {
                                                    let _ = std::log("[acrd] component IPC route denied");
                                                    err_status
                                                }
                                            }
                                        }
                                        Err(_) => AcrComponentRouteStatus::UnauthorizedCaller,
                                    }
                                } else {
                                    AcrComponentRouteStatus::Malformed
                                }
                            } else {
                                AcrComponentRouteStatus::Malformed
                            };
                            resp[5] = status as u8;
                            let _ = std::ipc_send(sender, msg_type, &resp);
                        }
                        _ => {}
                    }
                }
            }
        }

        let now = timer_slot.and_then(|_| std::get_ticks().ok()).unwrap_or(last_tick);
        if now.saturating_sub(last_tick) >= 100 || last_tick == 0 {
            last_tick = now;
        }

        if has_epoll {
            let _ = std::event_poll(std::EVENT_IPC_MSG, 50);
        } else {
            std::yield_now();
        }
    }
}

/// The named refusal of one shipped DEX at the child admission seam.
///
/// WHY a named enum and not a bare `Result<(), ()>`: the child launch log
/// must say WHY a DEX was refused. A malformed file (structure, magic, or
/// Adler-32 checksum) and a file that parses but fails the bytecode audit
/// are different failures with different remedies, and the platform-truth
/// contract forbids collapsing them into one unnamed failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildDexAdmissionError {
    /// `DexPackage::parse` refused the bytes: the DEX is malformed.
    ParseFailed,
    /// The DEX parses, but the bytecode audit refused its instruction
    /// stream (illegal opcode, out-of-range branch, smuggled payload, or a
    /// register/array budget).
    AuditFailed,
}

/// The child path's DEX admission seam: parse one shipped DEX and run the
/// SAME bytecode audit the host launch path runs, before the DEX can be
/// attached to the VM.
///
/// WHY this exists: the production child loop (`run_acr_app_runtime`) and
/// the host manager path (`AcrManager::install_and_launch`) must refuse the
/// same bytecode. The host path audits every parsed DEX through
/// `interos_acr::manager::audit_dex_package`; this seam is the child path's
/// single point where that audit runs, so a crafted DEX with out-of-range
/// branches or illegal opcodes is refused at launch on device (fail-closed,
/// named error) exactly as the host path refuses it -- not merely caught
/// later by the interpreter's runtime checks. The audit is NOT reimplemented
/// here: both paths call the same `audit_dex_package`, and the child path
/// never attaches a DEX this function refused.
///
/// The cost is one instruction walk per DEX, bounded by the DEX's own
/// instruction counts -- the same bounded cost the host path already pays.
pub fn admit_child_dex(
    bytes: &[u8],
) -> Result<interos_android_format::dex::DexPackage, ChildDexAdmissionError> {
    match interos_android_format::dex::DexPackage::parse(bytes) {
        Ok(dex) => match interos_acr::manager::audit_dex_package(&dex) {
            Ok(_) => Ok(dex),
            Err(_) => Err(ChildDexAdmissionError::AuditFailed),
        },
        Err(_) => Err(ChildDexAdmissionError::ParseFailed),
    }
}

/// Unprivileged Android Application Runtime (`acr-app-runtime`).
///
/// Executes inside an isolated per-APK Ring-3 child task/address space.
/// Owns local DalvikVmState, Looper, Choreographer, Activity lifecycle,
/// and View hierarchy.
/// Authenticates the parent coordinator daemon (`acrd`), receives the launch descriptor,
/// reads the verified artifact from the kernel repository, verifies cryptographic integrity,
/// resolves the launcher activity from the application's own manifest, runs that
/// activity's lifecycle, handles UI/frame pacing, and provides fault containment.
pub fn run_acr_app_runtime() -> ! {
    let _ = std::log("[acr-app-runtime] unprivileged Android app runtime started in child task.");
    let timer_slot = std::cap_lookup(std::cap_type::TIMER_TICK_READ, 0).ok();
    let ipc_slot = std::cap_lookup(std::cap_type::IPC_RECEIVE, 0).ok();
    let has_epoll = std::cap_lookup(std::cap_type::EVENT_POLL, 0).is_ok();
    let mut last_tick = 0u64;

    let self_id = match std::task_identity_query(0) {
        Ok(id) if !id.package_name().is_empty() => id,
        _ => {
            let _ = std::log("[acr-app-runtime] FATAL: missing authenticated package identity; aborting.");
            std::exit_with_code(1);
        }
    };

    // §5.1 production wiring (child side): ONE budget per guest child,
    // scoped to the child's own kernel-attested uid ("scope = self").
    // WHY here and not only in acrd: this child is a separate task in a
    // separate address space -- only this process can observe its own
    // extractions, and the budget it holds is the one contract its launch
    // path is admitted by. The child cannot see other children's usage and
    // does not claim to; the system-wide slice of the limits is enforced
    // where scopes converge (acrd's committed-storage contract above, and
    // the host-side manager). The scope dies with this process; instance
    // replacement releases the old instance's handles exactly (see
    // `AcrChildBudget::install_live`).
    let mut child_budget = AcrChildBudget::new(u64::from(self_id.user_id));

    let mut instance: Option<interos_acr::manager::AcrAppInstance> = None;
    let mut shared_render_buf: Option<alloc::vec::Vec<u32>> = None;
    let mut rx_buf = [0u8; 1024];

    loop {
        if ipc_slot.is_some() {
            while let Ok((sender, _msg_type, len)) = std::ipc::receive_any(&mut rx_buf) {
                if len >= 4 {
                    let magic = u32::from_le_bytes([rx_buf[0], rx_buf[1], rx_buf[2], rx_buf[3]]);
                    match magic {
                        // "LNCH" (0x4843_4E4C) Launch descriptor from acrd
                        0x4843_4E4C => {
                            let _ = std::log("[acr-app-runtime] STATE: LaunchReceived from sender");
                            // Authenticate sender: must strictly be the parent acrd coordinator daemon
                            let sender_info = match std::task_identity_query(sender) {
                                Ok(info) => info,
                                Err(_) => {
                                    let _ = std::log("[acr-app-runtime] STATE: Failed - sender identity check failed");
                                    continue;
                                }
                            };
                            if sender != self_id.parent_id || (sender_info.task_name() != "acrd" && sender_info.package_name() != "org.interos.acrd") {
                                let _ = std::log("[acr-app-runtime] STATE: Failed - unauthorized sender (not parent acrd coordinator)");
                                continue;
                            }

                            if len >= 54 {
                                let surface_id = u32::from_le_bytes([rx_buf[6], rx_buf[7], rx_buf[8], rx_buf[9]]);
                                let memory_quota = u32::from_le_bytes([rx_buf[10], rx_buf[11], rx_buf[12], rx_buf[13]]) as usize;
                                let target_sdk = u32::from_le_bytes([rx_buf[14], rx_buf[15], rx_buf[16], rx_buf[17]]);
                                let app_uid = u32::from_le_bytes([rx_buf[18], rx_buf[19], rx_buf[20], rx_buf[21]]);
                                let mut desc_digest = [0u8; 32];
                                desc_digest.copy_from_slice(&rx_buf[22..54]);

                                // Bind launch to kernel security identity
                                if app_uid != self_id.user_id || desc_digest != self_id.code_digest {
                                    let _ = std::log("[acr-app-runtime] STATE: Failed - security identity mismatch between descriptor and kernel");
                                    continue;
                                }

                                // Bounded two-pass reader: measure exact artifact size first so we
                                // allocate once (`Vec::with_capacity(total_bytes)`) instead of
                                // 2x-doubling up to 16+8+4 MiB in `InterOsHeap`.
                                let mut chunk_buf = [0u8; 4096];
                                let mut total_bytes = 0usize;
                                let mut read_failed = false;
                                loop {
                                    match std::package_artifact_read(total_bytes as u32, &mut chunk_buf) {
                                        Ok(0) => break,
                                        Ok(n) => {
                                            if total_bytes.saturating_add(n) > memory_quota {
                                                let _ = std::log("[acr-app-runtime] STATE: Failed - package artifact exceeds memory quota");
                                                read_failed = true;
                                                break;
                                            }
                                            total_bytes += n;
                                        }
                                        Err(_) => {
                                            read_failed = true;
                                            break;
                                        }
                                    }
                                }
                                if read_failed || total_bytes == 0 {
                                    let _ = std::log("[acr-app-runtime] STATE: Failed - unable to read complete package artifact");
                                    continue;
                                }
                                // §5.1 rule: reserve BEFORE the allocation. The
                                // MEASURED artifact size is charged to this child's
                                // scope for the buffer's lifetime; a refusal commits
                                // nothing, so nothing is allocated and the launch
                                // fails closed.
                                if let Err(refusal) = child_budget.reserve_artifact(total_bytes) {
                                    let _ = std::log(&alloc::format!(
                                        "[acr-app-runtime] STATE: Failed(BudgetRefused) - artifact read refused by the resource budget (category={}, reason={:?}); the aggregate snapshot follows",
                                        refusal.category.name(),
                                        refusal.reason
                                    ));
                                    let _ = std::log(&alloc::format!(
                                        "[acr-app-runtime] STATE: BudgetSnapshot\n{}",
                                        child_budget.diagnostics()
                                    ));
                                    continue;
                                }
                                let mut full_artifact = alloc::vec::Vec::with_capacity(total_bytes);
                                let mut offset = 0u32;
                                while (offset as usize) < total_bytes {
                                    match std::package_artifact_read(offset, &mut chunk_buf) {
                                        Ok(0) => break,
                                        Ok(n) => {
                                            let take = n.min(total_bytes - offset as usize);
                                            full_artifact.extend_from_slice(&chunk_buf[..take]);
                                            offset += take as u32;
                                        }
                                        Err(_) => {
                                            read_failed = true;
                                            break;
                                        }
                                    }
                                }
                                if read_failed || full_artifact.len() != total_bytes {
                                    let _ = std::log("[acr-app-runtime] STATE: Failed - unable to read complete package artifact");
                                    // The partial buffer drops with this arm: the
                                    // artifact resource is gone, so the charge is
                                    // released at exactly this point.
                                    child_budget.rollback_attempt();
                                    continue;
                                }
                                let _ = std::log("[acr-app-runtime] STATE: ArtifactOpened");

                                // Verify full artifact SHA-256 against kernel-authenticated code digest
                                let computed_digest = std::crypto::Sha256::digest(&full_artifact);
                                if computed_digest != self_id.code_digest {
                                    let _ = std::log("[acr-app-runtime] STATE: Failed - artifact digest mismatch");
                                    child_budget.rollback_attempt();
                                    continue;
                                }
                                let _ = std::log("[acr-app-runtime] STATE: ArtifactDigestVerified");

                                // Extract DEX bytes and parse, dropping the raw APK archive buffer as soon
                                // as extraction completes so multi-MB APKs do not overlap in userspace heap.
                                let pkg_name = self_id.package_name();
                                let mut primary_dex_bytes = alloc::vec::Vec::new();
                                let mut parsed_apk: Option<interos_android_format::apk::ApkPackage> = None;
                                let mut runtime_resources: Option<interos_acr::manager::AcrRuntimeResources> = None;
                                let mut audit_granted_permissions: alloc::vec::Vec<alloc::string::String> =
                                    alloc::vec::Vec::new();
                                // §5.1 charge point (child DEX stage): the
                                // DEX-file cardinality, measured from the parsed
                                // container before any DEX is parsed. A bare DEX
                                // artifact carries exactly one.
                                let mut dex_file_count = 1usize;
                                if let Ok(mut apk) = interos_android_format::apk::ApkPackage::parse_for_runtime(&full_artifact) {
                                    let _ = std::log("[acr-app-runtime] STATE: ApkParsed");
                                    // ACR-03: the permissions this instance runs with
                                    // are derived HERE from the manifest of the bytes
                                    // that were just digest-verified against the
                                    // kernel-bound code digest. The audit takes the
                                    // artifact and recomputes its SHA-256, so the
                                    // attestation cannot be satisfied by a digest for
                                    // different bytes; a mismatch refuses before any
                                    // grant exists. The same audit core the
                                    // coordinator used at registration decides the
                                    // grants. A bare DEX artifact carries no
                                    // manifest, declares nothing, and is audited as
                                    // an app that asked for nothing: zero grants.
                                    let audit = match apk.audit_permissions_with_attestation(
                                        &full_artifact,
                                        &self_id.code_digest,
                                    ) {
                                        Ok(audit) => audit,
                                        Err(err) => {
                                            let _ = std::log(&alloc::format!(
                                                "[acr-app-runtime] STATE: Failed(AuditRejected) - attested artifact digest check failed ({err:?})"
                                            ));
                                            // The artifact buffer drops with this
                                            // arm: roll back exactly what the
                                            // attempt took.
                                            child_budget.rollback_attempt();
                                            continue;
                                        }
                                    };
                                    if audit.profile.status
                                        != interos_android_format::apk::AcrAuditStatus::Approved
                                    {
                                        let _ = std::log(&alloc::format!(
                                            "[acr-app-runtime] STATE: Failed(AuditRejected) - permission audit refused the kernel-verified artifact (status={:?})",
                                            audit.profile.status
                                        ));
                                        child_budget.rollback_attempt();
                                        continue;
                                    }
                                    audit_granted_permissions = audit.profile.granted_permissions;

                                    // The runtime resource set is part of the
                                    // same digest-verified artifact as the DEX.
                                    // It is attached before the activity
                                    // lifecycle so setContentView(resource)
                                    // can inflate the application's own layout
                                    // instead of presenting an empty screen.
                                    let _ = std::log("[acr-app-runtime] STATE: ResourcesPreparing");
                                    // §5.1 charge point (child resource stage): the
                                    // REAL extraction runs through this child's
                                    // budget -- the measured declared set is
                                    // reserved before any member is inflated, the
                                    // per-member working sets are charged and
                                    // released at their checkpoints, and every
                                    // failure exit inside the extraction releases
                                    // exactly the tokens it took. A refusal commits
                                    // nothing and fails closed.
                                    match child_budget.extract_runtime_resources_tracked(
                                        &full_artifact,
                                        memory_quota,
                                    ) {
                                        Ok(resources) => {
                                            let _ = std::log("[acr-app-runtime] STATE: ResourcesReady");
                                            runtime_resources = Some(resources);
                                        }
                                        Err(_) => {
                                            let _ = std::log("[acr-app-runtime] STATE: Failed - APK runtime resource budget exceeded");
                                            child_budget.rollback_attempt();
                                            continue;
                                        }
                                    }
                                    drop(full_artifact);
                                    // The artifact buffer is gone: release its
                                    // ApkBytes charge at exactly this point. The
                                    // DEX member bytes extracted from it are
                                    // accounted by the DEX stage below.
                                    child_budget.release_artifact_charge();
                                    // §5.1 charge point (child DEX stage): the
                                    // cardinality is measured from the parsed
                                    // container here, before the members are
                                    // taken and parsed.
                                    dex_file_count = 1usize.saturating_add(apk.secondary_dex.len());
                                    primary_dex_bytes = core::mem::take(&mut apk.classes_dex);
                                    parsed_apk = Some(apk);
                                } else if interos_android_format::dex::DexPackage::parse(&full_artifact).is_ok() {
                                    // The artifact IS the DEX payload: the buffer
                                    // is not gone, so its ApkBytes charge stays
                                    // with the attempt until the instance is
                                    // installed (or the launch rolls back).
                                    primary_dex_bytes = full_artifact;
                                } else {
                                    drop(full_artifact);
                                    // The buffer is gone: release its charge.
                                    child_budget.release_artifact_charge();
                                }

                                if primary_dex_bytes.is_empty() {
                                    let _ = std::log("[acr-app-runtime] STATE: Failed(NoDex) - no valid DEX payload found in artifact");
                                    // The arm aborts with whatever the attempt
                                    // took (e.g. resources extracted for an APK
                                    // whose DEX set is empty): roll back exactly
                                    // those tokens. The artifact charge is
                                    // already released at its drop point above.
                                    child_budget.rollback_attempt();
                                    continue;
                                }

                                // WHY every DEX file is parsed: an application may
                                // ship more than one DEX file, and the class its
                                // manifest names as the launcher activity may live
                                // in any of them. A runtime that read only
                                // `classes.dex` refuses an application whose entry
                                // activity was compiled into a later file.
                                let mut parsed_dexes: alloc::vec::Vec<interos_android_format::dex::DexPackage> = alloc::vec::Vec::new();
                                let _ = std::log("[acr-app-runtime] STATE: DexParsing");
                                // §5.1 charge point (child DEX stage): the
                                // DEX-file cardinality is admitted BEFORE any DEX
                                // is parsed. A refusal commits nothing, so the
                                // attempt rolls back and the launch fails closed.
                                if let Err(refusal) = child_budget.charge_dex_files(dex_file_count) {
                                    let _ = std::log(&alloc::format!(
                                        "[acr-app-runtime] STATE: Failed(BudgetRefused) - DEX admission refused by the resource budget (category={}, reason={:?}); the aggregate snapshot follows",
                                        refusal.category.name(),
                                        refusal.reason
                                    ));
                                    let _ = std::log(&alloc::format!(
                                        "[acr-app-runtime] STATE: BudgetSnapshot\n{}",
                                        child_budget.diagnostics()
                                    ));
                                    child_budget.rollback_attempt();
                                    continue;
                                }
                                // Each parse's working set is charged for the
                                // parse's duration and released on BOTH exits;
                                // the parsed DEX's retained raw bytes stay
                                // bounded by the launch's memory-quota read bound
                                // (see `AcrChildBudget::reserve_dex_parse_working_set`).
                                match child_budget.reserve_dex_parse_working_set(primary_dex_bytes.len()) {
                                    Ok(working_set) => {
                                        // WHY the seam and not a bare parse: the
                                        // seam runs the bytecode audit the host
                                        // launch path runs, so a DEX that parses
                                        // but fails the audit is refused here --
                                        // before the VM attach below -- with a
                                        // named error (fail-closed).
                                        match admit_child_dex(&primary_dex_bytes) {
                                            Ok(d) => {
                                                child_budget.release_transient_reservation(working_set);
                                                let _ = std::log("[acr-app-runtime] STATE: DexVerified");
                                                parsed_dexes.push(d);
                                            }
                                            Err(ChildDexAdmissionError::ParseFailed) => {
                                                child_budget.release_transient_reservation(working_set);
                                                let _ = std::log("[acr-app-runtime] STATE: Failed(DexParseError) - malformed DEX header or bytecode");
                                                child_budget.rollback_attempt();
                                                continue;
                                            }
                                            Err(ChildDexAdmissionError::AuditFailed) => {
                                                child_budget.release_transient_reservation(working_set);
                                                let _ = std::log("[acr-app-runtime] STATE: Failed(DexAuditFailed) - bytecode audit refused the DEX before VM attach");
                                                child_budget.rollback_attempt();
                                                continue;
                                            }
                                        }
                                    }
                                    Err(refusal) => {
                                        let _ = std::log(&alloc::format!(
                                            "[acr-app-runtime] STATE: Failed(BudgetRefused) - DEX parse working set refused (category={}, reason={:?})",
                                            refusal.category.name(),
                                            refusal.reason
                                        ));
                                        child_budget.rollback_attempt();
                                        continue;
                                    }
                                }
                                let secondary_dexes: Result<alloc::vec::Vec<interos_android_format::dex::DexPackage>, &'static str> =
                                    match parsed_apk.as_mut() {
                                        Some(apk) => {
                                            let secondaries = core::mem::take(&mut apk.secondary_dex);
                                            let mut parsed_secondary: alloc::vec::Vec<interos_android_format::dex::DexPackage> = alloc::vec::Vec::new();
                                            // WHY a named refusal string: the failure
                                            // log must name the reason -- a malformed
                                            // file and a bytecode-audit refusal are
                                            // different failures. The parse/budget
                                            // lines are the strings this path logged
                                            // before the audit seam existed; the
                                            // audit line is new.
                                            let mut refusal: Option<&'static str> = None;
                                            for bytes in &secondaries {
                                                match child_budget.reserve_dex_parse_working_set(bytes.len()) {
                                                    Ok(working_set) => {
                                                        // The same parse + bytecode-audit
                                                        // seam as the primary DEX: a
                                                        // secondary that parses but
                                                        // fails the audit is refused
                                                        // before the set can reach the
                                                        // VM (fail-closed).
                                                        match admit_child_dex(bytes) {
                                                            Ok(d) => {
                                                                child_budget.release_transient_reservation(working_set);
                                                                parsed_secondary.push(d);
                                                            }
                                                            Err(ChildDexAdmissionError::ParseFailed) => {
                                                                child_budget.release_transient_reservation(working_set);
                                                                refusal = Some("Failed(DexParseError) - malformed DEX header or bytecode");
                                                                break;
                                                            }
                                                            Err(ChildDexAdmissionError::AuditFailed) => {
                                                                child_budget.release_transient_reservation(working_set);
                                                                refusal = Some("Failed(DexAuditFailed) - bytecode audit refused a shipped DEX before VM attach");
                                                                break;
                                                            }
                                                        }
                                                    }
                                                    Err(_) => {
                                                        refusal = Some("Failed(DexParseError) - malformed DEX header or bytecode");
                                                        break;
                                                    }
                                                }
                                            }
                                            match refusal {
                                                Some(reason) => Err(reason),
                                                None => Ok(parsed_secondary),
                                            }
                                        }
                                        None => Ok(alloc::vec::Vec::new()),
                                    };
                                match secondary_dexes {
                                    Ok(secondary) => parsed_dexes.extend(secondary),
                                    Err(reason) => {
                                        let _ = std::log(&alloc::format!("[acr-app-runtime] STATE: {reason}"));
                                        child_budget.rollback_attempt();
                                        continue;
                                    }
                                }
                                let _ = std::log(&alloc::format!(
                                    "[acr-app-runtime] STATE: DexFiles(count={})",
                                    parsed_dexes.len()
                                ));

                                // The entry activity is the one the application's
                                // own manifest declares for the launcher. A
                                // bare DEX artifact carries no manifest, so the
                                // entry class is resolved from the bytecode's
                                // own class list instead.
                                let entry_activity = match parsed_apk.as_ref() {
                                    Some(apk) => match interos_acr::manager::resolve_manifest_activity_reporting(
                                        apk,
                                        &parsed_dexes,
                                        pkg_name,
                                        None,
                                    ) {
                                        Ok(entry) => entry.class_name,
                                        Err(error) => {
                                            let _ = std::log("[acr-app-runtime] STATE: Failed(ClassNotFound) - no launcher activity the application declares and defines");
                                            let _ = std::log("[acr-app-runtime] entry activity resolution refused");
                                            let _ = error;
                                            // The launch aborts before any instance
                                            // exists: roll back exactly what the
                                            // attempt took (resources, DEX count,
                                            // and the bare-path artifact charge).
                                            child_budget.rollback_attempt();
                                            continue;
                                        }
                                    },
                                    None => match interos_acr::manager::resolve_entry_activity_for_artifact(
                                        &primary_dex_bytes,
                                        &parsed_dexes,
                                        pkg_name,
                                    ) {
                                        Ok(class) => class,
                                        Err(error) => {
                                            let _ = std::log("[acr-app-runtime] STATE: Failed(ClassNotFound) - no launcher activity the application declares and defines");
                                            let _ = std::log("[acr-app-runtime] entry activity resolution refused");
                                            let _ = error;
                                            child_budget.rollback_attempt();
                                            continue;
                                        }
                                    },
                                };
                                let _ = std::log("[acr-app-runtime] STATE: ClassResolved");
                                let _ = std::log("[acr-app-runtime] STATE: ApplicationCreated");

                                let mut inst = interos_acr::manager::AcrAppInstance::new_with_uid(
                                    app_uid,
                                    self_id.task_id,
                                    self_id.user_id,
                                    pkg_name,
                                    target_sdk,
                                    surface_id,
                                    memory_quota,
                                    primary_dex_bytes,
                                );
                                if let Some(resources) = runtime_resources {
                                    inst.attach_runtime_resources(resources);
                                }

                                // WHY the parse moves instead of repeating:
                                // the DexParsing state above already parsed
                                // and audited every DEX file, and that parse
                                // IS the validated one the VM must run.
                                // Re-parsing the same bytes here would
                                // double the launch cost -- minutes of a
                                // translated guest for a multi-megabyte DEX
                                // -- for data already in hand. Ownership
                                // moves into the VM, which then answers
                                // lifecycle, cross-DEX, touch and callback
                                // resolution from these arcs.
                                if !parsed_dexes.is_empty() {
                                    let primary = parsed_dexes.remove(0);
                                    inst.vm.set_primary_dex(primary);
                                }
                                if !parsed_dexes.is_empty() {
                                    inst.vm.set_secondary_dexes(parsed_dexes);
                                }
                                if let Some(mut apk) = parsed_apk {
                                    if let Some(table) = apk.resource_table.take() {
                                        inst.vm.set_resource_table(table.clone());
                                        inst.resource_table = Some(table);
                                    }
                                    inst.declared_activities = core::mem::take(&mut apk.manifest.activities);
                                    inst.declared_components = apk.manifest.declared_components();
                                    let _ = std::log(&alloc::format!(
                                        "[acr-app-runtime] STATE: ComponentsDeclared(services={}, receivers={}, providers={})",
                                        inst.declared_components.services.len(),
                                        inst.declared_components.receivers.len(),
                                        inst.declared_components.providers.len()
                                    ));
                                }

                                // The application's own lifecycle steps run in
                                // the order Android runs them, and the state
                                // reported is the state the application's
                                // bytecode actually reached.
                                // The local host may resolve this APK's components only.
                                // Cross-process dispatch remains coordinator-owned.
                                // WHY the instance's own parsed tables stay
                                // empty on this path: the VM's attached DEX
                                // (moved in above) is the one validated parse
                                // of this launch, and the manager resolves
                                // lifecycle, touch and callback bytecode from
                                // the VM's DEX arcs first. A second owned
                                // copy would mean a second parse of the same
                                // bytes.
                                // ACR-03: the audit's grants are bound BEFORE
                                // the storage context, so the sandboxed
                                // identity the bytecode observes from
                                // instruction 0 already carries exactly what
                                // the platform's audit granted -- no permission
                                // gate and no storage capability can observe
                                // an instance whose grants are not yet final.
                                // (The host launch path binds grants and
                                // caller context in the same order; this is
                                // the child path's equivalent. The instance
                                // setter is manager-only: nothing reachable
                                // from DEX bytecode calls it.)
                                inst.grant_permissions(audit_granted_permissions);
                                inst.bind_storage_context();
                                let pid = inst.pid;
                                let mut manager = interos_acr::manager::AcrManager::new();
                                manager.apps.insert(pid, inst);
                                // WHY this line exists: the lifecycle runs
                                // the application's own bytecode and can take
                                // a long time on a translated guest. Naming
                                // the window keeps a slow launch
                                // distinguishable from a stuck one, and any
                                // refusal below reports the exact API and
                                // call site -- a launch never ends in
                                // silence.
                                let _ = std::log("[acr-app-runtime] STATE: ActivityLifecycleStarting");
                                let lifecycle = manager.run_managed_activity_lifecycle(pid, &entry_activity);
                                let Some(mut inst) = manager.apps.remove(&pid) else {
                                    let _ = std::log("[acr-app-runtime] STATE: Failed - lifecycle instance lost");
                                    continue;
                                };
                                match lifecycle {
                                    Ok(outcome) => {
                                        inst.activity_state = outcome.state;
                                        let _ = std::log("[acr-app-runtime] STATE: ActivityCreated");
                                        let _ = std::log("[acr-app-runtime] STATE: ActivityStarted");
                                        let _ = std::log("[acr-app-runtime] STATE: ActivityResumed");
                                    }
                                    Err(err) => {
                                        let unsupported = inst.vm.last_unsupported_api().map(|u| {
                                            alloc::format!(
                                                " unsupported={}.{}({}) from {}.{}@{}",
                                                u.api_class, u.api_method, u.api_proto,
                                                u.caller_class, u.caller_method, u.instruction_offset
                                            )
                                        }).unwrap_or_default();
                                        let trace = inst.vm.last_exception_trace().first()
                                            .map(|t| alloc::format!(" trace={}", t))
                                            .unwrap_or_default();
                                        let _ = std::log(&alloc::format!(
                                            "[acr-app-runtime] STATE: Failed(OnCreateFailed) - {:?}{}{}",
                                            err,
                                            unsupported,
                                            trace
                                        ));
                                        // The failed instance drops at the end of
                                        // this arm: its retained resources are
                                        // gone, so the attempt's accounting is
                                        // released with it -- exact, never before.
                                        child_budget.rollback_attempt();
                                        continue;
                                    }
                                }

                                // Prefer the Activity's OWN content view built by
                                // DEX onCreate (TextView/Button/ViewGroup via the VM
                                // view model). Only when the app set no content do we
                                // show a truthful placeholder -- never presented as
                                // app-generated UI.
                                let mut root_view = match inst.vm.content_view() {
                                    Some(view) => {
                                        let _ = std::log("[acr-app-runtime] STATE: AppContentView(dex)");
                                        view
                                    }
                                    None => {
                                        let _ = std::log("[acr-app-runtime] STATE: NoContentView");
                                        let mut v = interos_acr::view::View::linear_layout(1, true);
                                        v.padding = interos_acr::view::EdgeOffsets::all(20);
                                        v.background_color = Some(0xFF181818);
                                        let app_title = pkg_name.rsplit('.').next().unwrap_or(pkg_name);
                                        v.add_child(interos_acr::view::View::text_view(2, app_title, 20, 0xFFFFFFFF));
                                        v.add_child(interos_acr::view::View::text_view(3, pkg_name, 13, 0xFF9E9E9E));
                                        v
                                    }
                                };

                                root_view.measure(
                                    interos_acr::view::MeasureSpec::exactly(720),
                                    interos_acr::view::MeasureSpec::exactly(1440),
                                );
                                root_view.layout(0, 0, 720, 1440);

                                // Scoped graphics: release any prior live surface on re-launch, then
                                // create app-owned surface and check every write + flip result.
                                if let Some(prev) = instance.as_mut() {
                                    if prev.surface_id > 0 {
                                        let _ = std::surface_destroy(prev.surface_id);
                                        prev.surface_id = 0;
                                    }
                                }
                                let create_surface_fn = interos_std::surface_create;
                                let write_surface_fn = interos_std::surface_write;
                                match create_surface_fn(720, 1440, 200) {
                                    Ok(app_surface_id) => {
                                        inst.surface_id = app_surface_id;
                                        let _ = std::log("[acr-app-runtime] created app-owned surface via SurfaceCreate capability");

                                        let buf = shared_render_buf.get_or_insert_with(|| alloc::vec![0u32; 720 * 1440]);
                                        buf.fill(0xFF12_1212);
                                        let mut dl = interos_acr::draw::DrawList::new();
                                        root_view.draw(&mut dl);
                                        interos_acr::draw::render_draw_list_to_buffer(&dl, buf, 720, 1440);
                                        let mut write_ok = true;
                                        for (chunk_idx, chunk) in buf.chunks(4096).enumerate() {
                                            match write_surface_fn(app_surface_id, chunk_idx * 4096, chunk) {
                                                Ok(n) if n == chunk.len() => {}
                                                _ => {
                                                    write_ok = false;
                                                    let _ = std::log("[acr-app-runtime] surface_write failed; frame not presented");
                                                    break;
                                                }
                                            }
                                        }
                                        if write_ok {
                                            match std::surface_flip() {
                                                Ok(_) => {
                                                    let _ = std::log("[acr-app-runtime] rendered View hierarchy and presented pixels to compositor");
                                                }
                                                Err(_) => {
                                                    let _ = std::log("[acr-app-runtime] surface_flip failed; frame not presented");
                                                }
                                            }
                                        }
                                    }
                                    Err(_) => {
                                        let _ = std::log("[acr-app-runtime] surface_create failed; frame not presented");
                                    }
                                }

                                inst.root_view = Some(root_view);
                                let _ = std::log("[acr-app-runtime] STATE: DexCached");
                                instance = Some(inst);
                                // §5.1 instance replacement/teardown: the previous
                                // instance (and its retained resources) dropped at
                                // the assignment above, so its accounting is
                                // released at exactly this point, and this launch's
                                // attempt accounting becomes the live accounting.
                                child_budget.install_live();
                                let _ = std::log(&alloc::format!(
                                    "[acr-app-runtime] STATE: BudgetAccounted (aggregate only)\n{}",
                                    child_budget.diagnostics()
                                ));
                            }
                        }
                        // "CRSH" (0x4853_5243) Deliberate fault injection to prove crash containment
                        0x4853_5243 => {
                            let sender_info = match std::task_identity_query(sender) {
                                Ok(info) => info,
                                Err(_) => continue,
                            };
                            if sender != self_id.parent_id || (sender_info.task_name() != "acrd" && sender_info.package_name() != "org.interos.acrd") {
                                let _ = std::log("[acr-app-runtime] STATE: Failed - unauthorized sender for CRSH");
                                continue;
                            }
                            let sub_mode = if len >= 8 {
                                &rx_buf[4..8]
                            } else {
                                b"PAGE"
                            };

                            if sub_mode == b"#UD " || sub_mode == b"UD2 " || sub_mode == b"UD  " {
                                let _ = std::log("[acr-app-runtime] FAULT INJECTION: triggering deliberate Ring-3 #UD (Invalid Opcode) via ud2");
                                #[cfg(target_arch = "x86_64")]
                                unsafe {
                                    core::arch::asm!("ud2", options(noreturn));
                                }
                                #[cfg(target_arch = "aarch64")]
                                unsafe {
                                    core::arch::asm!("udf #0", options(noreturn));
                                }
                                #[cfg(target_arch = "riscv64")]
                                unsafe {
                                    core::arch::asm!("unimp", options(noreturn));
                                }
                            } else if sub_mode == b"#DE " || sub_mode == b"DIV0" || sub_mode == b"DE  " {
                                let _ = std::log("[acr-app-runtime] FAULT INJECTION: triggering deliberate Ring-3 #DE (Divide Error)");
                                #[cfg(target_arch = "x86_64")]
                                unsafe {
                                    core::arch::asm!(
                                        "mov eax, 1",
                                        "xor ecx, ecx",
                                        "div ecx",
                                        options(noreturn)
                                    );
                                }
                                #[cfg(not(target_arch = "x86_64"))]
                                unsafe {
                                    core::ptr::write_volatile(0xDEAD_BEEF as *mut u8, 0x42);
                                }
                            } else if sub_mode == b"PANI" || sub_mode == b"PANIC" {
                                let _ = std::log("[acr-app-runtime] FAULT INJECTION: triggering deliberate userspace panic in Ring-3 child process");
                                panic!("deliberate userspace panic for crash containment test");
                            } else {
                                let _ = std::log("[acr-app-runtime] FAULT INJECTION: triggering deliberate memory fault in child process");
                                unsafe {
                                    core::ptr::write_volatile(0xDEAD_BEEF as *mut u8, 0x42);
                                }
                            }
                        }
                        // "SVCE" (0x4543_5653), "BRCS" (0x5343_5242), "PROV" (0x564F_5250) component lifecycle IPC from acrd
                        0x4543_5653 | 0x5343_5242 | 0x564F_5250 => {
                            let sender_info = match std::task_identity_query(sender) {
                                Ok(info) => info,
                                Err(_) => continue,
                            };
                            if sender != self_id.parent_id
                                || (sender_info.task_name() != "acrd"
                                    && sender_info.package_name() != "org.interos.acrd")
                            {
                                let _ = std::log("[acr-app-runtime] STATE: Failed - unauthorized sender for component IPC");
                                continue;
                            }
                            match dispatch_acr_component_command(&mut instance, magic, &rx_buf[..len]) {
                                Ok(tag) => {
                                    let _ = std::log(&alloc::format!("[acr-app-runtime] COMPONENT: {}", tag));
                                }
                                Err(err) => {
                                    let _ = std::log(&alloc::format!("[acr-app-runtime] COMPONENT_ERR: {}", err));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        let now = timer_slot.and_then(|_| std::get_ticks().ok()).unwrap_or(last_tick);
        if now.saturating_sub(last_tick) >= 16 || last_tick == 0 {
            last_tick = now;
            if let Some(ref mut inst) = instance {
                let now_nanos = now.saturating_mul(1_000_000);
                let _ = inst.looper.loop_once(now);
                let _ = inst.choreographer.do_frame(now_nanos);
                // WHY the DEX-executing scheduler: `step_scheduler_slice` only
                // swaps thread contexts and never advances the program counter.
                // The runnable threads must interpret their DEX instructions,
                // block on monitors and resume; that is
                // `step_scheduler_slice_with_dex`, driven with the owned DEX
                // parsed and validated once at load. An executable instance
                // without a validated DEX must NOT fall back to a
                // context-only loop that cannot advance bytecode -- it does
                // not run. The child launch path keeps its single validated
                // parse in the VM (`dex_arcs`); the host path keeps it in
                // `inst.parsed_dex`. Either source is the same validated DEX.
                let mut vm_dex_arc: Option<alloc::sync::Arc<interos_android_format::dex::DexPackage>> =
                    None;
                if inst.parsed_dex.is_none() {
                    vm_dex_arc = inst.vm.dex_arcs().into_iter().next();
                }
                let frame_dex: Option<&interos_android_format::dex::DexPackage> =
                    match vm_dex_arc.as_deref() {
                        Some(arc_dex) => Some(arc_dex),
                        None => inst.parsed_dex.as_ref(),
                    };
                if let Some(dex) = frame_dex {
                    let _ = inst.vm.step_scheduler_slice_with_dex(dex, 4, now);
                    // WHY the VM's own Looper is pumped here as well: a guest
                    // `Handler.post` / `postDelayed` / `sendEmptyMessage`
                    // enqueues into `vm.main_looper`, which is a different
                    // queue from the manager-owned `inst.looper` drained just
                    // above -- `Looper::loop_once` polls the manager's queue
                    // and invokes nothing, so without this call the guest's
                    // posted work is never dispatched and `Handler.post`
                    // answers `true` for a Runnable that never runs.
                    //
                    // WHY it runs AFTER the scheduler slice: the slice stamps
                    // the tick the queue's deadlines are measured against
                    // (`wake_timed_waiters`), so a pump before it would poll
                    // with the previous frame's tick and report a message
                    // that came due this frame as not yet due.
                    //
                    // WHY a failure is logged and not swallowed: the callback is
                    // the application's own bytecode, and a guest whose work
                    // was refused has to be distinguishable from a guest that
                    // had none.
                    match inst.vm.pump_looper(dex) {
                        Ok(dispatched) => {
                            if dispatched > 0 {
                                let _ = std::log(&alloc::format!(
                                    "[acr-app-runtime] dispatched {} guest looper callback(s) on frame tick {}",
                                    dispatched,
                                    now
                                ));
                            }
                        }
                        Err(error) => {
                            let _ = std::log(&alloc::format!(
                                "[acr-app-runtime] a guest looper callback was refused: {:?}",
                                error
                            ));
                        }
                    }
                }
            }

            if instance.is_some() {
                let mut input_event = std::InputEvent { kind: 0, x: 0, y: 0, dx: 0, dy: 0, scale_milli: 1000 };
                while std::input_event_poll(&mut input_event).is_ok() {
                    let changed = match route_acr_input_event(&mut instance, &input_event, now) {
                        Ok(changed) => changed,
                        Err(error) => {
                            let _ = std::log(&alloc::format!("[acr-app-runtime] input dispatch failed: {:?}", error));
                            continue;
                        }
                    };
                    let Some(inst) = instance.as_ref() else { break; };
                    let Some(root) = inst.root_view.as_ref() else { continue; };
                    if changed || (1..=3).contains(&input_event.kind) {
                        if inst.surface_id > 0 {
                            let write_surface_fn = interos_std::surface_write;
                            let buf = shared_render_buf.get_or_insert_with(|| alloc::vec![0u32; 720 * 1440]);
                            buf.fill(0xFF12_1212);
                            let mut dl = interos_acr::draw::DrawList::new();
                            root.draw(&mut dl);
                            interos_acr::draw::render_draw_list_to_buffer(&dl, buf, 720, 1440);
                            let mut write_ok = true;
                            for (chunk_idx, chunk) in buf.chunks(4096).enumerate() {
                                match write_surface_fn(inst.surface_id, chunk_idx * 4096, chunk) {
                                    Ok(n) if n == chunk.len() => {}
                                    _ => {
                                        write_ok = false;
                                        let _ = std::log("[acr-app-runtime] touch repaint surface_write failed; frame not presented");
                                        break;
                                    }
                                }
                            }
                            if write_ok {
                                match std::surface_flip() {
                                    Ok(_) => {
                                        if input_event.kind <= 3 {
                                            let _ = std::log(&alloc::format!(
                                                "[acr-app-runtime] MotionEvent dispatched: touch at ({}, {}) -> UI updated and frame presented",
                                                input_event.x, input_event.y
                                            ));
                                        } else {
                                            let _ = std::log(&alloc::format!(
                                                "[acr-app-runtime] MotionEvent dispatched: InputEvent(kind={}) at ({}, {}) -> UI updated and frame presented",
                                                input_event.kind, input_event.x, input_event.y
                                            ));
                                        }
                                    }
                                    Err(_) => {
                                        let _ = std::log("[acr-app-runtime] touch repaint surface_flip failed; frame not presented");
                                    }
                                }
                            }
                        } else {
                            let _ = std::log("[acr-app-runtime] input received without an active surface; frame not presented");
                        }
                    }
                }
            }
        }

        if has_epoll {
            if std::event_poll(std::EVENT_IPC_MSG, 16).is_err() {
                std::yield_now();
            }
        } else {
            std::yield_now();
        }
    }
}

/// Routes a normalized kernel `InputEvent` into an active ACR `View` tree and
/// `AcrAppInstance`:
/// - `Tap` (1), `DoubleTap` (2), `LongPress` (3): dispatches `Down` + `Up`,
///   transfers focus exclusively, and invokes any application-defined click callback.
/// - `Pan` (4) / `Fling` (10): dispatches `MotionAction::Move` (no synthetic
///   `Down`/`Up`) and vertical scroll to `ScrollView`.
/// - `Cancel` (9): dispatches `MotionAction::Cancel` (no synthetic `Down`/`Up`).
/// - `Key` (11): dispatches Unicode / backspace key events to the focused
///   `EditText` and synchronizes edited text back into `DalvikVmState`.
pub fn route_acr_input_event(
    instance: &mut Option<interos_acr::manager::AcrAppInstance>,
    input_event: &std::InputEvent,
    now: u64,
) -> Result<bool, interos_acr::manager::AcrError> {
    use interos_acr::manager::{AcrError, AcrManager};
    use interos_acr::view::{MotionAction, MotionEvent};

    let x = input_event.x as i32;
    let y = input_event.y as i32;
    if (1..=3).contains(&input_event.kind) {
        let inst = instance.take().ok_or(AcrError::AppNotFound)?;
        let pid = inst.pid;
        let mut manager = AcrManager::new();
        manager.apps.insert(pid, inst);
        let result = (|| {
            let down = manager.dispatch_touch_checked(pid, &MotionEvent {
                action: MotionAction::Down, x, y, timestamp_ms: now,
            })?;
            let up = manager.dispatch_touch_checked(pid, &MotionEvent {
                action: MotionAction::Up, x, y, timestamp_ms: now.saturating_add(16),
            })?;
            Ok(down || up)
        })();
        *instance = manager.apps.remove(&pid);
        return result;
    }

    let inst = instance.as_mut().ok_or(AcrError::AppNotFound)?;
    let Some(root) = inst.root_view.as_mut() else { return Ok(false); };
    match input_event.kind {
        4 | 10 => {
            let moved = root.dispatch_touch_event(&MotionEvent {
                action: MotionAction::Move, x, y, timestamp_ms: now,
            });
            let scrolled = root.dispatch_scroll(x, y, input_event.dy.saturating_neg());
            // WHY drain: the direct path records the target but bypasses the
            // manager, which is what drains it; without this the recorded target
            // would be stale for the next event (a Tap would resolve against the
            // Pan's view). Dropping it here keeps the next dispatch's target
            // correct. Override delivery on Move/Cancel is a separate gap.
            let _ = root.take_pending_touch_target();
            Ok(moved || scrolled)
        }
        9 => {
            let consumed = root.dispatch_touch_event(&MotionEvent {
                action: MotionAction::Cancel, x, y, timestamp_ms: now,
            });
            // WHY drain: same stale-target reason as the Move arm; Cancel also
            // records a target that would otherwise leak to the next event.
            let _ = root.take_pending_touch_target();
            Ok(consumed)
        }
        std::INPUT_EVENT_KIND_KEY => {
            let Some(ch) = char::from_u32(input_event.x) else { return Ok(false); };
            let consumed = root.dispatch_key_event(ch);
            if consumed {
                if let Some((view_id, text)) = root.focused_edit_text() {
                    if inst.vm.content_view_id().is_some() && !inst.vm.sync_view_text_by_id(view_id, text) {
                        return Err(AcrError::MethodExecutionFailed);
                    }
                }
            }
            Ok(consumed)
        }
        _ => Ok(false),
    }
}

/// Dispatches an authenticated component lifecycle command (`SVCE`, `BRCS`, or `PROV`)
/// against the running `AcrAppInstance` via `AcrManager`.
///
/// ACR-04: the payload is a versioned child frame whose caller block carries
/// the kernel-attested identity of the task that asked for this component
/// (stamped by `acrd` from `task_identity_query` on the routing sender). The
/// frame is parsed and strictly validated BEFORE the instance is touched, so
/// a malformed or hostile frame refuses with an honest status and performs no
/// side effect. The caller is then either this instance's own task
/// (`ComponentCaller::App`, selected by kernel-attested task id equality) or
/// an `ExternalPackage` -- whose `exported` component check Layer 2 re-runs
/// from this process's own parsed manifest. `ComponentCaller::System` is
/// deliberately never constructed here: system authority is something the
/// platform claims about itself on platform-originated routes, never
/// something a frame can assert.
pub fn dispatch_acr_component_command(
    instance: &mut Option<interos_acr::manager::AcrAppInstance>,
    magic: u32,
    payload: &[u8],
) -> Result<&'static str, &'static str> {
    let frame = parse_acr_child_component_frame_expected(magic, payload)?;
    let Some(inst) = instance.take() else {
        return Err("no_instance");
    };
    let runtime_pid = inst.pid;
    let runtime_task_id = inst.task_id;
    let caller = if frame.task_id == runtime_task_id {
        interos_acr::manager::ComponentCaller::App(runtime_pid)
    } else {
        interos_acr::manager::ComponentCaller::ExternalPackage {
            package: frame.package.clone(),
            task_id: frame.task_id,
        }
    };
    let mut mgr = interos_acr::manager::AcrManager::new();
    mgr.apps.insert(runtime_pid, inst);

    let outcome = match magic {
        // "SVCE" body: [op(1): 1=start,2=stop,3=bind,4=unbind][name_utf8..]
        0x4543_5653 => {
            if frame.body.len() < 2 {
                Err("invalid_service_payload")
            } else {
                let op = frame.body[0];
                match core::str::from_utf8(&frame.body[1..]) {
                    Ok(name) if !name.is_empty() => {
                        match op {
                            1 => mgr.start_service(caller, runtime_pid, name).map(|_| "service_started").map_err(|_| "service_start_failed"),
                            2 => mgr.stop_service(caller, runtime_pid, name).map(|_| "service_stopped").map_err(|_| "service_stop_failed"),
                            3 => mgr.bind_service(caller, runtime_pid, name).map(|_| "service_bound").map_err(|_| "service_bind_failed"),
                            4 => mgr.unbind_service(caller, runtime_pid, name).map(|_| "service_unbound").map_err(|_| "service_unbind_failed"),
                            _ => Err("unknown_service_op"),
                        }
                    }
                    _ => Err("invalid_service_name"),
                }
            }
        }
        // "BRCS" body: [action_utf8..]
        0x5343_5242 => {
            if frame.body.is_empty() {
                Err("invalid_broadcast_payload")
            } else {
                match core::str::from_utf8(frame.body) {
                    Ok(action) if !action.is_empty() => mgr
                        .send_broadcast(caller, runtime_pid, action, None)
                        .map(|_| "broadcast_delivered")
                        .map_err(|_| "broadcast_failed"),
                    _ => Err("invalid_broadcast_action"),
                }
            }
        }
        // "PROV" body: [authority_utf8..]
        0x564F_5250 => {
            if frame.body.is_empty() {
                Err("invalid_provider_payload")
            } else {
                match core::str::from_utf8(frame.body) {
                    Ok(authority) if !authority.is_empty() => mgr
                        .query_provider(caller, runtime_pid, authority)
                        .map(|_| "provider_queried")
                        .map_err(|_| "provider_query_failed"),
                    _ => Err("invalid_provider_authority"),
                }
            }
        }
        _ => Err("unknown_component_magic"),
    };

    *instance = mgr.apps.remove(&runtime_pid);
    if outcome.is_ok() {
        if let Some(inst) = instance.as_mut() {
            inst.refresh_content_view();
        }
        // ACR-04 attribution record: "who started my service" becomes a real
        // answer -- the target logs the kernel-attested caller the frame
        // carried beside the outcome. Device-only: the host has no serial
        // console, and the same cfg pattern as `monotonic_ms` keeps host
        // runs from issuing device syscalls for a log line.
        #[cfg(target_os = "none")]
        {
            if let Ok(tag) = outcome {
                let _ = std::log(&alloc::format!(
                    "[acr-app-runtime] component attribution: {} invoked by {} (kernel task {})",
                    tag, frame.package, frame.task_id
                ));
            }
        }
    }
    outcome
}

/// Semantic Search & RAG daemon execution path (`searchd`).
///
/// Designated as service id 13 (`SERVICE_SEARCH`) in the system service ABI.
/// Manages vector index, storage ingestion, semantic retrieval queries, and
/// storage budgets.
pub fn run_search() -> ! {
    let _ = std::log("[searchd] userspace Search & RAG daemon online.");
    set_liveness_service_id(std::ai::SERVICE_SEARCH);
    let timer_slot = std::cap_lookup(std::cap_type::TIMER_TICK_READ, 0).ok();
    let ipc_slot = std::cap_lookup(std::cap_type::IPC_RECEIVE, 0).ok();
    let has_epoll = std::cap_lookup(std::cap_type::EVENT_POLL, 0).is_ok();
    let mut last_tick = 0u64;

    let uid = std::user_get_current();
    // Sole custody of master secret root belongs to keystored. Ordinary services query keystored.
    //
    // WHY the refusal is kept instead of dropped into `.ok()`: the daemon's
    // only honest report about its index is the reason the key is missing, and
    // "unavailable" without a cause cannot be acted on by the person who
    // owns the device.
    let derive = if uid > 0 {
        std::keystore::keystore_derive_key(
            std::ai::SERVICE_KEYSTORE_TASK_ID,
            std::keystore::DOMAIN_SEMANTIC_SEARCH,
            std::keystore::RIGHT_ENCRYPT | std::keystore::RIGHT_DECRYPT,
            b"rag_index",
        )
    } else {
        Err(std::keystore::KeystoreError::PermissionDenied)
    };
    let search_handle = derive.ok();
    let mut index = rag::RagIndex::new(false);
    // Section 40: Zero Plaintext Fallback. If a valid user search key cannot be obtained,
    // the daemon MUST run in-memory only. It MUST NOT fall back to writing or reading unencrypted vector indices.
    let loaded = if let Some(handle) = search_handle {
        index.load_from_disk_with_handle(rag::PATH_SEARCH_INDEX_DATA, handle, std::ai::SERVICE_KEYSTORE_TASK_ID).is_ok()
            || index.load_from_disk_with_handle(rag::PATH_SEARCH_INDEX_STORAGE, handle, std::ai::SERVICE_KEYSTORE_TASK_ID).is_ok()
    } else {
        false
    };

    if !loaded {
        // Section 39: Blanket directory crawling is eliminated in favor of explicit ContentIndex registration.
        if let Some(handle) = search_handle {
            let _ = index.save_to_disk_with_handle(rag::PATH_SEARCH_INDEX_STORAGE, handle, std::ai::SERVICE_KEYSTORE_TASK_ID);
            let _ = std::log("[searchd] initialized encrypted vector index.");
        } else {
            let _ = std::log("[searchd] search key unavailable: running in-memory index only (zero plaintext disk fallback).");
            let _ = std::log(keystore_failure_line(
                derive.err().unwrap_or(std::keystore::KeystoreError::CryptoFailure),
            ));
        }    } else {
        let _ = std::log("[searchd] loaded existing encrypted vector index from persistent storage.");
    }

    let mut rx_buf = [0u8; 1024];
    let mut tx_buf = [0u8; 1024];

    loop {
        let _ = std::service_heartbeat(std::ai::SERVICE_SEARCH);

        // The index and its key were opened for this service's startup user.
        // Never keep that user's indexed plaintext available while locked or
        // after a foreground account change.
        if !bound_user_unlocked(uid)
            && (index.count != 0 || index.vector_space != rag::VectorSpace::LexicalQ7)
        {
            index.reset_user_session();
            tx_buf.fill(0);
            rx_buf.fill(0);
        }

        if let Some(_) = ipc_slot {
            while let Ok((sender_task_id, msg_type, len)) = std::ipc::receive_any(&mut rx_buf) {
                if len > 0 && sender_task_id != 0 {
                    handle_search_ipc(
                        sender_task_id,
                        msg_type,
                        &rx_buf[..len],
                        &mut index,
                        &mut tx_buf,
                        search_handle,
                        uid,
                    );
                }
            }
        }

        if let Some(_) = timer_slot {
            if let Ok(ticks) = std::get_ticks() {
                if ticks.saturating_sub(last_tick) >= 60_000 {
                    last_tick = ticks;
                    // Periodic blanket storage crawl removed per Section 39!
                }
            }
        }

        if has_epoll {
            let _ = std::event_poll(std::EVENT_IPC_MSG | std::EVENT_TIMER_TICK, 50);
        } else {
            std::yield_now();
        }
    }
}

/// The log line that names why the keystore did not issue a key.
///
/// WHY a sentence and not a code: a service log is read by whoever owns the
/// device, and "0x20" tells them nothing they can act on. The sentence says
/// which of the platform's own reasons applied, and names no secret material.
fn keystore_failure_line(error: std::keystore::KeystoreError) -> &'static str {
    match error {
        std::keystore::KeystoreError::PermissionDenied => {
            "[keystore] the request was refused: this caller is not permitted to use this domain."
        }
        std::keystore::KeystoreError::UnauthorizedDomain => {
            "[keystore] the request was refused: this caller is not the service that owns this domain."
        }
        std::keystore::KeystoreError::InvalidRights => {
            "[keystore] the request was refused: the requested key rights are not allowed here."
        }
        std::keystore::KeystoreError::SlotNotFound => {
            "[keystore] the request was refused: the key handle names no slot this service holds."
        }
        std::keystore::KeystoreError::GenerationMismatch => {
            "[keystore] the request was refused: the key handle is from an older generation."
        }
        std::keystore::KeystoreError::AuthenticationFailed => {
            "[keystore] the request was refused: the authenticated exchange did not verify."
        }
        std::keystore::KeystoreError::TableFull => {
            "[keystore] the request was refused: the key table has no free slot."
        }
        std::keystore::KeystoreError::InvalidArguments => {
            "[keystore] the request was refused: the request shape was not accepted."
        }
        std::keystore::KeystoreError::Unavailable => {
            "[keystore] no key was issued: the device secret root is not available yet."
        }
        std::keystore::KeystoreError::CryptoFailure => {
            "[keystore] no key was issued: the exchange did not complete."
        }
    }
}

/// How many chunks the search service embeds in one corpus build.
///
/// WHY the bound is small: every chunk is embedded by running the device's own
/// file-backed engine over it, and one such run reads the whole model file
/// again. The service has no address space to keep the weights resident in, so
/// a corpus of many chunks would cost many model passes before the first query
/// could be answered. The bound is stated in the service's own log line rather
/// than hidden, because a corpus of eight chunks is a smaller corpus than a
/// person might expect.
const SEARCH_CORPUS_CHUNK_BUDGET: usize = 8;

/// How many bytes of a document the corpus builder reads.
const SEARCH_CORPUS_DOCUMENT_BYTES: usize = 2048;

/// How many chunks each document may contribute to the corpus.
///
/// WHY the corpus is shared out instead of filled in order: the budget is the
/// corpus's, and one document that hands over more chunks than the budget
/// holds takes that budget for itself -- the documents after it are then
/// published but invisible to the search, and a person cannot tell that from
/// the answer. Every text document gets an equal share of the budget, and
/// every one of them gets a chunk while the budget has room for a chunk.
///
/// WHY a document with no text is not counted: only text is embedded, so a
/// media file in the index takes no share of the corpus.
fn corpus_share_per_document(text_documents: usize) -> usize {
    if text_documents == 0 {
        return 0;
    }
    (SEARCH_CORPUS_CHUNK_BUDGET / text_documents).max(1)
}

/// A fixed-size line for the service's own reports.
///
/// WHY a buffer and not `format!`: the search service's answer path reports
/// refusals, and a refusal must not be able to fail for a second reason -- a
/// heap that cannot hand out the string would turn "the model did not answer"
/// into a panic with no explanation. Every line the service prints about a
/// retrieval is written into one of these, so the answer path allocates
/// nothing.
struct LogLine<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> LogLine<N> {
    const fn new() -> Self {
        LogLine { buf: [0u8; N], len: 0 }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> core::fmt::Write for LogLine<N> {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        for byte in text.bytes() {
            if self.len >= N {
                return Err(core::fmt::Error);
            }
            self.buf[self.len] = byte;
            self.len += 1;
        }
        Ok(())
    }
}

/// The embedding model the search service embeds with, if the device holds one.
///
/// WHY the probe and not a hard-coded path: the install flow writes any offered
/// file into the platform's own model slot, and a path this service named
/// itself would answer "no weights" about a file that is there.
fn installed_embedding_model_path() -> Option<&'static str> {
    gguf::probe_all_models().embedding.map(|(_header, path)| path)
}

/// What the device can say about the model file without hashing it again.
///
/// WHY this is separate from the digest: a kernel publication replaces the
/// inode, so the inode already detects that the corpus belongs to an earlier
/// generation. The length and modification time remain useful for an ordinary
/// legacy file, which has no publication identity yet. Together they are the
/// cheap detector that says "this corpus may have been built from another
/// model".
#[derive(Clone, Copy)]
struct ModelFileObservation {
    inode: u64,
    size: u64,
    mtime: u64,
}

fn installed_embedding_model_observation(model_path: &str) -> Option<ModelFileObservation> {
    let mut stat_buf = [0u8; std::FILE_STAT_BYTES];
    let written = std::fs_stat(model_path, &mut stat_buf).ok()?;
    if written < std::FILE_STAT_BYTES {
        return None;
    }
    let record = std::FileStatRecord::parse(&stat_buf)?;
    Some(ModelFileObservation {
        inode: record.inode,
        size: record.size,
        mtime: record.mtime,
    })
}

/// The window the model file is hashed through.
///
/// WHY this size: the kernel answers a positioned read of at most 64 KiB
/// (`MAX_FS_IO_BYTES`), and the service's own stack is 256 KiB, so a window
/// under both bounds is the one that is legal everywhere. The hash is over
/// the bytes, not over the windows, so the window size changes the number of
/// reads and nothing else.
const MODEL_DIGEST_WINDOW_BYTES: usize = 64 * 1024;

fn stat_model_path(path: &str) -> Option<std::FileStatRecord> {
    let mut buf = [0; std::FILE_STAT_BYTES];
    if std::fs_stat(path, &mut buf).ok()? != std::FILE_STAT_BYTES {
        return None;
    }
    std::FileStatRecord::parse(&buf)
}

/// The digest of the embedding model file's bytes, hashed by this service.
///
/// WHY the file's own digest and not a label: two model files produce two
/// vector spaces under the same name, and an index that does not say which
/// one it holds cannot be compared with a query embedded by the other. The
/// digest is what makes the two tellable apart.
///
/// WHY a current publication is read first: the kernel already measured that
/// generation's digest in its durable publication transaction. An ordinary
/// legacy file has no such identity, so its bytes are hashed directly.
///
/// WHY the fallback is expensive and only called when it has to be: hashing
/// the installed 333 MB model costs one full pass over the file, which is a
/// price a corpus rebuild can pay and a query cannot.
fn installed_embedding_model_digest(model_path: &str) -> Option<[u8; 32]> {
    if let Some(published) = artifact_lifecycle::observe_published(model_path) {
        return Some(published.payload_id);
    }
    measure_model_file(model_path).map(|(_, digest)| digest)
}

/// Hash exactly the recorded artifact length, refusing short reads, impossible
/// read counts and extra bytes. The caller supplies the file transport.
fn hash_exact_model_bytes(
    size: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> Option<usize>,
) -> Option<[u8; 32]> {
    if size == 0 { return None; }
    let mut hasher = std::crypto::Sha256::new();
    let mut window = alloc::vec![0u8; MODEL_DIGEST_WINDOW_BYTES];
    let mut offset = 0u64;
    while offset < size {
        let want = (size - offset).min(window.len() as u64) as usize;
        let n = read(offset, &mut window[..want])?;
        if n == 0 || n > want { return None; }
        hasher.update(&window[..n]);
        offset = offset.checked_add(n as u64)?;
    }
    if read(size, &mut window[..1])? != 0 { return None; }
    Some(hasher.finalize())
}

fn measure_model_file(path: &str) -> Option<(u64, [u8; 32])> {
    let fd = std::fs_open(path, std::FS_READ).ok()?;
    let measured = measure_open_model_file(path, fd);
    if std::fs_close(fd).is_err() { return None; }
    measured
}

fn measure_open_model_file(path: &str, fd: u32) -> Option<(u64, [u8; 32])> {
    fn stat(path: &str) -> Option<std::FileStatRecord> {
        let mut buf = [0; std::FILE_STAT_BYTES];
        if std::fs_stat(path, &mut buf).ok()? != std::FILE_STAT_BYTES { return None; }
        std::FileStatRecord::parse(&buf)
    }
    let before = stat(path)?;
    if before.file_type != 0 && before.file_type != 2 { return None; }
    let digest = hash_exact_model_bytes(before.size, |offset, buf| {
        std::fs_read_at(fd, offset, buf).ok()
    })?;
    let after = stat(path)?;
    if before.inode != after.inode || before.size != after.size
        || before.mtime != after.mtime || before.ctime != after.ctime
        || before.file_type != after.file_type {
        return None;
    }
    if after.sha256 != [0; 32] && after.sha256 != digest { return None; }
    Some((before.size, digest))
}

/// Rechecks the opened descriptor against the explicit install decision.
///
/// WHY the kernel identity is checked first: a published generation is
/// immutable and the kernel measured its digest in the same durable commit
/// that published it. The trust record names that exact generation, so a later
/// publication cannot inherit the earlier decision merely because its bytes
/// happen to match.
///
/// WHY the legacy hash path remains: a signed manifest may provision a model
/// outside the lifecycle namespaces. Such a record carries generation zero and
/// is still checked against the bytes read through this descriptor.
fn verified_open_model(path: &str, fd: u32) -> Option<(u64, [u8; 32], u64)> {
    let expected = {
        let registry = PROVISIONED_MODELS.lock();
        if !registry.is_trusted(path) {
            return None;
        }
        registry.expected_identity_for(path)?
    };
    let observed = open_descriptor_matches_expected(path, fd, expected)?;
    // WHY the registry is consulted again after the device check: the check
    // reads the device, and a revocation landing between the lookup above and
    // the end of the check must not leave the run admitted on a decision that
    // was withdrawn mid-check.
    let registry = PROVISIONED_MODELS.lock();
    if !registry.is_trusted(path) || registry.expected_identity_for(path) != Some(expected) {
        return None;
    }
    drop(registry);
    Some(observed)
}

/// Checks that the opened descriptor names exactly `expected`, with no
/// reference to the trust registry.
///
/// WHY this is separate from [`verified_open_model`]: the run gate and the
/// restart-restore path verify against the same device facts -- generation
/// binding, digest and size re-measure, and the write-bit refusal -- but they
/// hold their expected identity in different places (the registry for a fresh
/// decision, the durable ledger's record for a restored one). Splitting the
/// device check from the registry lookup is what lets a restored record pass
/// the *same* verification a fresh one does, instead of a weaker copy of it.
///
/// WHY the kernel identity is checked first: a published generation is
/// immutable and the kernel measured its digest in the same durable commit
/// that published it. The expected identity names that exact generation, so a
/// later publication cannot inherit the earlier decision merely because its
/// bytes happen to match.
///
/// WHY the legacy hash path remains: a record may name generation zero (a
/// signed manifest provisioning a model outside the lifecycle namespaces).
/// Such a record is still checked against the bytes read through this
/// descriptor.
fn open_descriptor_matches_expected(
    path: &str,
    fd: u32,
    expected: ([u8; 32], u64, u64),
) -> Option<(u64, [u8; 32], u64)> {
    let (expected_digest, expected_size, expected_generation) = expected;

    match std::fs_artifact_identity(fd) {
        Ok(identity) => {
            if identity.status != std::ARTIFACT_STATUS_PUBLISHED
                || identity.generation != expected_generation
                || identity.generation == 0
                || identity.size != expected_size
                || identity.payload_id != expected_digest
            {
                return None;
            }
            if let Some(stat) = stat_model_path(path) {
                if stat.inode != identity.inode
                    || stat.size != identity.size
                    || (stat.mode & 0o222) != 0
                    || (stat.sha256 != [0; 32] && stat.sha256 != identity.payload_id)
                {
                    return None;
                }
            } else {
                return None;
            }
            Some((identity.size, identity.payload_id, identity.generation))
        }
        Err(_) if expected_generation == 0 => {
            let observed = measure_open_model_file(path, fd)?;
            if observed != (expected_size, expected_digest) {
                return None;
            }
            Some((observed.0, observed.1, 0))
        }
        Err(_) => None,
    }
}

/// Embeds a text with the device's own file-backed engine, and returns the
/// first 256 components as the Q7 vector this index stores.
///
/// WHY 256 and not the file's own width: the index stores 256 components per
/// chunk, and the Matryoshka convention a prefix embedding model is trained
/// for says that a prefix of the vector is itself a vector. Both sides of
/// every comparison are cut the same way, so the two are comparable.
fn embed_text_for_search(path: &str, text: &[u8]) -> Option<[i8; rag::RAG_VECTOR_DIM]> {
    if path.is_empty() || text.is_empty() {
        return None;
    }
    let table = match get_or_build_resident_tokenizer(path) {
        Ok(table) => table,
        Err(error) => {
            report_embedding_refusal(tokenizer_refusal_word(error));
            return None;
        }
    };
    let mut ids = [0u32; EMBED_TOKEN_IDS_MAX];
    let len = match table.encode(text, &mut ids) {
        Ok(len) => len,
        Err(_) => {
            report_embedding_refusal("the text did not fit the tokenizer's buffer");
            return None;
        }
    };
    let mut vector = [0.0f32; 768];
    let report = match run_installed_embedding(path, &ids[..len], &mut vector) {
        Ok(report) => report,
        Err(FileEmbedError::Open) => {
            report_embedding_refusal("the model file could not be opened by this service");
            return None;
        }
        Err(FileEmbedError::IdentityMismatch) => {
            report_embedding_refusal("the model publication did not match its trust decision");
            return None;
        }
        Err(FileEmbedError::Config(error)) => {
            report_embedding_refusal(search_engine_error_word(error));
            return None;
        }
        Err(FileEmbedError::Load(_)) => {
            report_embedding_refusal("the model's tensors could not be read");
            return None;
        }
    };
    let dim = report.hidden_dim.min(rag::RAG_VECTOR_DIM);
    if dim < 128 {
        report_embedding_refusal("the model's output width is too narrow to index");
        return None;
    }
    let mut q7 = [0i8; rag::RAG_VECTOR_DIM];
    std::ai::quantize_f32_to_q7(&vector[..dim], &mut q7[..dim]);
    Some(q7)
}

/// Says, in the service's own words, why a chunk could not be embedded.
///
/// WHY a refusal is printed and not swallowed: a corpus that comes back empty
/// is a fact about the device, and a reader of the transcript has to be able to
/// tell an empty corpus from a corpus the engine could not build.
fn report_embedding_refusal(reason: &str) {
    use core::fmt::Write;
    let mut line = LogLine::<160>::new();
    let _ = writeln!(
        line,
        "[searchd] embed: a chunk could not be embedded: {reason} (scratch budget {} bytes).",
        inference::dynamic_scratch_byte_budget()
    );
    let _ = std::log(line.as_str());
}

/// The name of an engine refusal, in one word per kind.
fn search_engine_error_word(error: inference::InferenceError) -> &'static str {
    match error {
        inference::InferenceError::UnsupportedQuantization(_) => {
            "the model's quantization is not one this engine reads"
        }
        inference::InferenceError::CorruptedWeights => "the model's weights were refused as corrupted",
        inference::InferenceError::BufferTooSmall => {
            "the answer buffer is narrower than the model's own width"
        }
        inference::InferenceError::ContextLengthExceeded => {
            "the question is longer than the model's context"
        }
        inference::InferenceError::TokenOutOfVocabulary(_, _) => {
            "the question named a token the model's vocabulary does not hold"
        }
        inference::InferenceError::Cancelled => "the run was cancelled",
        inference::InferenceError::ModelUnavailable => "the model was unavailable",
        inference::InferenceError::ModelDeclaration(_, _, _) => {
            "the model's own declaration is not one this engine is built for"
        }
        inference::InferenceError::ScratchTooLarge(_, _) => {
            "the model's shape needs more scratch than the device offers"
        }
        inference::InferenceError::ScratchUnavailable => {
            "the heap refused the scratch the shape was accepted for"
        }
    }
}

/// The name of a tokenizer refusal, in one word per kind.
fn tokenizer_refusal_word(error: tokenizer::TokenizerError) -> &'static str {
    match error {
        tokenizer::TokenizerError::Reader(_) => "the model's metadata could not be read",
        tokenizer::TokenizerError::NoVocabulary => "the model declares no vocabulary",
        tokenizer::TokenizerError::FileNotFound => "the model file was not found",
        tokenizer::TokenizerError::VocabTooLarge(_, _) => "the vocabulary is larger than the budget",
        tokenizer::TokenizerError::VocabHeldTooLarge(_, _) => "the vocabulary outgrew the budget",
        tokenizer::TokenizerError::PieceTooLong(_, _, _) => "a vocabulary piece is too long",
        _ => "the vocabulary was refused",
    }
}

/// Builds the search corpus from the platform's own record of the documents
/// under `/storage`, embedding each chunk with the device's file-backed engine.
///
/// WHY the content index and not a walk of the storage tree: the index is the
/// platform's own record of what has been published, and the service that owns
/// the corpus reads that record rather than walking storage itself.
///
/// Returns the number of documents and chunks the corpus holds.
fn build_search_corpus(index: &mut rag::RagIndex) -> (usize, usize) {
    let Some(model_path) = installed_embedding_model_path() else {
        let _ = std::log("[searchd] index: the device holds no embedding model, so no chunk was embedded.");
        return (0, 0);
    };
    let Some(model_digest) = installed_embedding_model_digest(model_path) else {
        let _ = std::log("[searchd] index: the embedding model's bytes could not be hashed, so no chunk was embedded.");
        return (0, 0);
    };
    let Some(observation) = installed_embedding_model_observation(model_path) else {
        let _ = std::log("[searchd] index: the embedding model's file record could not be read, so no chunk was embedded.");
        return (0, 0);
    };
    // WHY the corpus is bound to the model's digest before a single chunk is
    // embedded: the index's vectors are that file's vectors, and an index
    // that did not name the file could not say which space a query has to
    // come from. The binding also means a corpus built from another model is
    // rebuilt rather than compared across two spaces.
    if !index.bind_neural_artifact(
        model_digest,
        observation.inode,
        observation.size,
        observation.mtime,
    ) {
        let _ = std::log("[searchd] index: the corpus could not be bound to the embedding model, so no chunk was embedded.");
        return (0, 0);
    }

    let mut listing = [0u8; 4096];
    let listed = match std::content::content_index_list(&mut listing) {
        Ok(len) => len,
        Err(_) => {
            let _ = std::log("[searchd] index: the document index did not answer, so no chunk was embedded.");
            return (0, 0);
        }
    };
    let mut records: [std::content::DocumentRecord<'_>; 16] = core::array::from_fn(|_| {
        std::content::DocumentRecord {
            id: 0,
            path: "",
            mime: "",
            provenance: "",
            length: 0,
            mtime: 0,
        }
    });
    let listed_count = std::content::parse_index(&listing[..listed], &mut records);
    {
        use core::fmt::Write;
        let mut line = LogLine::<160>::new();
        let _ = writeln!(line, "[searchd] index: the index listed {listed_count} document(s).");
        let _ = std::log(line.as_str());
        for record in records.iter().take(listed_count) {
            let mut line = LogLine::<160>::new();
            let _ = writeln!(line, "[searchd] index: document {} ({})", record.path, record.mime);
            let _ = std::log(line.as_str());
        }
    }

    let mut documents = 0usize;
    let mut chunks = 0usize;
    // WHY the share is computed before the first chunk is embedded: the budget
    // is the corpus's, and the documents that come first in the index are not
    // more important than the ones that come after it. Each text document
    // gets an equal share of the budget, so a long document cannot take the
    // corpus for itself and leave the others unsearchable.
    let text_documents = records
        .iter()
        .take(listed_count)
        .filter(|record| record.mime.starts_with("text/"))
        .count();
    let share = corpus_share_per_document(text_documents);
    for record in records.iter().take(listed_count) {
        if chunks >= SEARCH_CORPUS_CHUNK_BUDGET {
            break;
        }
        // WHY only text: the corpus embeds text, and a document whose bytes are
        // not text would be embedded as noise. A media file is left to the
        // applications that know what it is.
        if !record.mime.starts_with("text/") {
            continue;
        }
        let fd = match std::fs_open(record.path, std::FS_READ) {
            Ok(fd) => fd,
            Err(_) => continue,
        };
        let mut content = [0u8; SEARCH_CORPUS_DOCUMENT_BYTES];
        let read = std::fs_read(fd, &mut content).unwrap_or(0);
        let _ = std::fs_close(fd);
        if read == 0 {
            continue;
        }
        let added = index.ingest_document_neural_bounded(
            record.path.as_bytes(),
            &content[..read],
            share,
            &mut |chunk| {
                let vector = embed_text_for_search(model_path, chunk);
                vector
            },
        );
        if added > 0 {
            documents += 1;
            chunks += added;
        }
    }
    let _ = index.deduplicate_chunks();

    (documents, chunks)
}

/// Incrementally upserts a single document into a bound neural `RagIndex`:
/// removes stale chunks for `path`, evicts the oldest indexed document(s) if
/// capacity is exhausted, ingests up to `max_chunks`, and deduplicates.
pub fn upsert_search_document_neural(
    index: &mut rag::RagIndex,
    path: &[u8],
    content: &[u8],
    max_chunks: usize,
    embed: &mut impl FnMut(&[u8]) -> Option<[i8; rag::RAG_VECTOR_DIM]>,
) -> usize {
    if path.is_empty()
        || content.is_empty()
        || max_chunks == 0
        || rag::is_path_excluded(path)
        || index.vector_space != rag::VectorSpace::NeuralGemmaQ7
        || !index.identity.is_bound()
    {
        return 0;
    }
    let _ = index.remove_document(path);
    while index.remaining_capacity() == 0 {
        if index.evict_oldest_document() == 0 {
            break;
        }
    }
    let added = index.ingest_document_neural_bounded(path, content, max_chunks, embed);
    let _ = index.deduplicate_chunks();
    added
}

/// Incrementally synchronizes `index` against `records`: removes chunks for
/// documents no longer present in the ContentIndex snapshot, and embeds/upserts
/// newly added `text/*` documents via [`upsert_search_document_neural`].
///
/// Returns `true` if `index` was modified.
fn sync_search_documents_from_records(
    index: &mut rag::RagIndex,
    records: &[std::content::DocumentRecord<'_>],
    max_chunks_per_doc: usize,
    read_doc: &mut impl FnMut(&str, &mut [u8]) -> usize,
    embed: &mut impl FnMut(&[u8]) -> Option<[i8; rag::RAG_VECTOR_DIM]>,
) -> bool {
    if index.vector_space != rag::VectorSpace::NeuralGemmaQ7 || !index.identity.is_bound() {
        return false;
    }
    let mut changed = false;

    // 1. Prune indexed documents that no longer appear as text/* records.
    let mut stale_paths = [[0u8; rag::MAX_DOC_PATH_LEN]; rag::MAX_RAG_CHUNKS];
    let mut stale_lens = [0usize; rag::MAX_RAG_CHUNKS];
    let mut stale_count = 0usize;
    for chunk in index.chunks[..index.count.min(rag::MAX_RAG_CHUNKS)].iter() {
        let len = chunk.source_path_len as usize;
        let cpath = &chunk.source_path[..len];
        let still_listed = records
            .iter()
            .any(|r| r.mime.starts_with("text/") && r.path.as_bytes() == cpath);
        if !still_listed
            && !stale_paths[..stale_count]
                .iter()
                .zip(stale_lens[..stale_count].iter())
                .any(|(p, &plen)| plen == len && &p[..plen] == cpath)
        {
            stale_paths[stale_count][..len].copy_from_slice(cpath);
            stale_lens[stale_count] = len;
            stale_count += 1;
        }
    }
    for i in 0..stale_count {
        if index.remove_document(&stale_paths[i][..stale_lens[i]]) > 0 {
            changed = true;
        }
    }

    // 2. Embed and upsert newly added text/* documents.
    let mut content = [0u8; SEARCH_CORPUS_DOCUMENT_BYTES];
    for record in records.iter() {
        if !record.mime.starts_with("text/") {
            continue;
        }
        let path_bytes = record.path.as_bytes();
        if path_bytes.is_empty()
            || rag::is_path_excluded(path_bytes)
            || index.has_document(path_bytes)
        {
            continue;
        }
        let read = read_doc(record.path, &mut content);
        if read == 0 {
            continue;
        }
        if upsert_search_document_neural(
            index,
            path_bytes,
            &content[..read],
            max_chunks_per_doc,
            embed,
        ) > 0
        {
            changed = true;
        }
    }

    changed
}

/// Queries the kernel ContentIndex registry and incrementally syncs any new or
/// removed `text/*` documents into `index` using the installed embedding model.
fn sync_search_corpus_incremental(index: &mut rag::RagIndex, model_path: &str) -> bool {
    if index.vector_space != rag::VectorSpace::NeuralGemmaQ7 || !index.identity.is_bound() {
        return false;
    }
    let mut listing = [0u8; 4096];
    let listed = match std::content::content_index_list(&mut listing) {
        Ok(len) => len,
        Err(_) => return false,
    };
    let mut records: [std::content::DocumentRecord<'_>; 16] = core::array::from_fn(|_| {
        std::content::DocumentRecord {
            id: 0,
            path: "",
            mime: "",
            provenance: "",
            length: 0,
            mtime: 0,
        }
    });
    let listed_count = std::content::parse_index(&listing[..listed], &mut records);
    let text_documents = records
        .iter()
        .take(listed_count)
        .filter(|record| record.mime.starts_with("text/"))
        .count();
    let share = corpus_share_per_document(text_documents).max(1);
    sync_search_documents_from_records(
        index,
        &records[..listed_count],
        share,
        &mut |path, out| {
            let Ok(fd) = std::fs_open(path, std::FS_READ) else {
                return 0;
            };
            let read = std::fs_read(fd, out).unwrap_or(0);
            let _ = std::fs_close(fd);
            read
        },
        &mut |chunk| embed_text_for_search(model_path, chunk),
    )
}

/// Writes a retrieval reply -- the response header, then each hit with its path
/// and its snippet -- and returns how many bytes it wrote.
///
/// WHY one writer for every service that answers a query: the inference service
/// and the search service both answer with this frame, and a reader that had to
/// parse two layouts would be a reader that could be handed the wrong one.
fn write_search_reply(
    matches: &[rag::RagMatch],
    found_count: usize,
    status: u32,
    latency_micros: u64,
    tx_buf: &mut [u8; 1024],
) -> usize {
    let resp_hdr = std::ai::AiInferenceResponse {
        status,
        output_dim: found_count as u32,
        latency_micros,
        output_offset: core::mem::size_of::<std::ai::AiInferenceResponse>() as u64,
    };
    let resp_hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
    if resp_hdr_len > tx_buf.len() {
        return 0;
    }
    let resp_bytes = unsafe {
        core::slice::from_raw_parts(&resp_hdr as *const _ as *const u8, resp_hdr_len)
    };
    tx_buf[..resp_hdr_len].copy_from_slice(resp_bytes);

    let mut cursor = resp_hdr_len;
    for m in matches.iter().take(found_count) {
        let hit = std::ai::AiSearchHit {
            chunk_id: m.chunk_id,
            start_offset: m.start_offset,
            end_offset: m.end_offset,
            score_q15: m.score_q15,
            confidence_percent: m.confidence_percent,
            // The index's own flag, which is the flag the scoring ran under,
            // not a second reading of the model namespace.
            is_neural: m.is_neural as u8,
            path_len: m.source_path_len as u16,
            snippet_len: m.snippet_len,
        };
        let hit_len = core::mem::size_of::<std::ai::AiSearchHit>();
        let path_len = m.source_path_len as usize;
        let snip_len = m.snippet_len as usize;
        if cursor + hit_len + path_len + snip_len > tx_buf.len() {
            break;
        }
        let hit_bytes = unsafe {
            core::slice::from_raw_parts(&hit as *const _ as *const u8, hit_len)
        };
        tx_buf[cursor..cursor + hit_len].copy_from_slice(hit_bytes);
        cursor += hit_len;

        tx_buf[cursor..cursor + path_len].copy_from_slice(&m.source_path[..path_len]);
        cursor += path_len;

        tx_buf[cursor..cursor + snip_len].copy_from_slice(&m.snippet[..snip_len]);
        cursor += snip_len;
    }

    cursor
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchAuthError {
    InvalidSender,
    UnauthorizedCaller,
}

/// Enforces kernel-authenticated caller identity policy for semantic search queries.
///
/// WHY identity-based authorization in searchd: the kernel gates `MSG_TYPE_SEARCH`
/// with `SearchService`, and searchd additionally verifies that the sender is a
/// designated search shell (`org.interos.launcher`, `org.interos.agentmanager`) or
/// an AI/launcher platform service peer rather than an arbitrary task holding an
/// `IpcSend` grant.
pub fn authorize_search_request(
    caller_identity: &std::TaskIdentityInfo,
    sender_task_id: u64,
) -> Result<(), SearchAuthError> {
    if sender_task_id == 0 {
        return Err(SearchAuthError::InvalidSender);
    }

    if std::service_peer_matches(10, sender_task_id)
        || std::service_peer_matches(std::ai::SERVICE_INFERENCE, sender_task_id)
        || std::service_peer_matches(std::ai::SERVICE_AGENT, sender_task_id)
        || std::service_peer_matches(std::ai::SERVICE_SEARCH, sender_task_id)
    {
        return Ok(());
    }

    let pkg = caller_identity.package_name();
    let task = caller_identity.task_name();

    if pkg == "org.interos.launcher" || pkg == "org.interos.agentmanager" {
        return Ok(());
    }

    if caller_identity.is_system != 0
        && (task == "launcher"
            || task == "inferenced"
            || task == "agentd"
            || task == "searchd"
            || pkg == "inferenced"
            || pkg == "agentd"
            || pkg == "searchd")
    {
        return Ok(());
    }

    Err(SearchAuthError::UnauthorizedCaller)
}

fn send_search_refusal(sender_task_id: u64, tx_buf: &mut [u8; 1024], reason: &str) {
    let _ = std::log(reason);
    let cursor = write_search_reply(&[], 0, STATUS_ERROR, 0, tx_buf);
    if cursor > 0
        && !stream_answer(
            sender_task_id,
            STATUS_ERROR,
            MSG_TYPE_SEARCH_CHUNK,
            &tx_buf[..cursor],
        )
    {
        let _ = std::ipc_send(sender_task_id, MSG_TYPE_SEARCH, &tx_buf[..cursor]);
    }
}

/// Ranks `index` against `query_text` and its neural `query_vector` using
/// hybrid semantic + lexical fusion (70% neural cosine, 30% lexical term/path).
fn rank_search_index_with_vector(
    index: &rag::RagIndex,
    query_text: &[u8],
    query_vector: &[i8],
    target_dim: usize,
    top_k: usize,
    min_confidence: u8,
    out_matches: &mut [rag::RagMatch],
) -> usize {
    index.search_hybrid_with_vector(
        query_text,
        query_vector,
        rag::VectorSpace::NeuralGemmaQ7,
        target_dim.min(rag::RAG_VECTOR_DIM),
        70,
        top_k,
        min_confidence,
        out_matches,
    )
}

/// Runs Ring-3 voice activity detection and Whisper 80-bin log-mel feature
/// extraction on 16 kHz PCM16 audio without heap allocation.
///
/// Returns `Some((vad_start, vad_end, mel_frames))` when speech is detected, or
/// `None` for silence.
pub fn extract_voice_asr_features(
    pcm16: &[i16],
    norm_buf: &mut [f32],
    mel_frames_out: &mut [[f32; inference::speech::WHISPER_N_MELS]],
) -> Option<(usize, usize, usize)> {
    let n = inference::speech::pcm16_to_f32_normalized(pcm16, norm_buf);
    let (vad_start, vad_end) = inference::speech::detect_voice_activity(
        &norm_buf[..n],
        inference::speech::WHISPER_HOP_LENGTH,
        inference::speech::WHISPER_HOP_LENGTH / 2,
        0.03,
        2,
    )?;
    let frames = inference::speech::extract_whisper_mel_spectrogram(
        &norm_buf[vad_start..vad_end],
        mel_frames_out,
    )
    .ok()?;
    Some((vad_start, vad_end, frames))
}

/// Runs Ring-3 voice activity detection and incremental Whisper 80-bin log-mel
/// streaming (`WhisperFrameStreamer::push_samples` + `flush`) on 16 kHz PCM16
/// audio without heap allocation.
pub fn extract_voice_asr_features_streamed(
    pcm16: &[i16],
    norm_buf: &mut [f32],
    mel_frames_out: &mut [[f32; inference::speech::WHISPER_N_MELS]],
) -> Option<(usize, usize, usize)> {
    if mel_frames_out.is_empty() {
        return None;
    }
    let n = inference::speech::pcm16_to_f32_normalized(pcm16, norm_buf);
    let (vad_start, vad_end) = inference::speech::detect_voice_activity(
        &norm_buf[..n],
        inference::speech::WHISPER_HOP_LENGTH,
        inference::speech::WHISPER_HOP_LENGTH / 2,
        0.03,
        2,
    )?;
    let mut streamer = inference::speech::WhisperFrameStreamer::new();
    let mut written = 0usize;
    streamer.push_samples(&norm_buf[vad_start..vad_end], |mel| {
        if written < mel_frames_out.len() {
            mel_frames_out[written] = *mel;
            written += 1;
        }
    });
    if written < mel_frames_out.len() && streamer.buffered_samples() > 0 {
        streamer.flush(|mel| {
            if written < mel_frames_out.len() {
                mel_frames_out[written] = *mel;
                written += 1;
            }
        });
    }
    if written == 0 {
        None
    } else {
        Some((vad_start, vad_end, written))
    }
}

/// Synthesizes Kokoro 24 kHz PCM16 audio incrementally via
/// [`inference::speech::KokoroStreamSynthesizer`] without requiring caller-side
/// float/norm scratch buffers.
pub fn synthesize_kokoro_tts_streamed(
    magnitudes: &[[f32; inference::speech::KOKORO_ISTFT_FREQS]],
    phases: &[[f32; inference::speech::KOKORO_ISTFT_FREQS]],
    pcm16_out: &mut [i16],
) -> Result<usize, inference::InferenceError> {
    if magnitudes.len() != phases.len() {
        return Err(inference::InferenceError::BufferTooSmall);
    }
    if magnitudes.is_empty() {
        return Ok(0);
    }
    let total_samples = (magnitudes.len() - 1)
        .checked_mul(inference::speech::KOKORO_ISTFT_HOP)
        .and_then(|v| v.checked_add(inference::speech::KOKORO_ISTFT_N_FFT))
        .ok_or(inference::InferenceError::BufferTooSmall)?;
    if pcm16_out.len() < total_samples {
        return Err(inference::InferenceError::BufferTooSmall);
    }

    let mut synth = inference::speech::KokoroStreamSynthesizer::new();
    let mut offset = 0usize;
    for (mag, phase) in magnitudes.iter().zip(phases.iter()) {
        let mut hop_out = [0i16; inference::speech::KOKORO_ISTFT_HOP];
        let n = synth.push_frame(mag, phase, &mut hop_out);
        pcm16_out[offset..offset + n].copy_from_slice(&hop_out[..n]);
        offset += n;
    }
    let mut tail_out = [0i16; inference::speech::KOKORO_ISTFT_N_FFT - inference::speech::KOKORO_ISTFT_HOP];
    let tail_n = synth.flush(&mut tail_out);
    pcm16_out[offset..offset + tail_n].copy_from_slice(&tail_out[..tail_n]);
    offset += tail_n;
    Ok(offset)
}

/// Synthesizes Kokoro 24 kHz PCM16 audio from STFT magnitude/phase spectra
/// using zero-allocation overlap-add ISTFT.
pub fn synthesize_kokoro_tts_audio(
    magnitudes: &[[f32; inference::speech::KOKORO_ISTFT_FREQS]],
    phases: &[[f32; inference::speech::KOKORO_ISTFT_FREQS]],
    float_scratch: &mut [f32],
    norm_scratch: &mut [f32],
    pcm16_out: &mut [i16],
) -> Result<usize, inference::InferenceError> {
    inference::speech::synthesize_kokoro_pcm16(
        magnitudes,
        phases,
        float_scratch,
        norm_scratch,
        pcm16_out,
    )
}

fn user_session_matches(
    bound_uid: u32,
    active_uid: u32,
    lock_state: Option<std::UserLockState>,
) -> bool {
    bound_uid != 0
        && bound_uid == active_uid
        && matches!(lock_state, Some(std::UserLockState::Unlocked))
}

fn bound_user_unlocked(uid: u32) -> bool {
    let active_uid = std::user_get_current();
    let lock_state = std::user_get_lock_state(active_uid).ok();
    observe_auth_state_snapshot(active_uid, lock_state);
    user_session_matches(uid, active_uid, lock_state)
}

fn handle_search_ipc(
    sender_task_id: u64,
    msg_type: u32,
    payload: &[u8],
    index: &mut rag::RagIndex,
    tx_buf: &mut [u8; 1024],
    search_handle: Option<std::keystore::KeyHandle>,
    bound_uid: u32,
) {
    if sender_task_id == 0 {
        return;
    }
    // WHY only `MSG_TYPE_SEARCH`: the kernel's `search_operation_message` gates
    // `SRCH`/`SRCK` on `SearchService`, whereas `msg_type == 0` bypassed that
    // capability check for any wildcard `IpcSend` holder.
    if msg_type != MSG_TYPE_SEARCH {
        return;
    }

    let caller_identity = match std::task_identity_query(sender_task_id) {
        Ok(id) => id,
        Err(_) => {
            send_search_refusal(
                sender_task_id,
                tx_buf,
                "[searchd] retrieval refused: sender identity unavailable.",
            );
            return;
        }
    };
    if authorize_search_request(&caller_identity, sender_task_id).is_err() {
        send_search_refusal(
            sender_task_id,
            tx_buf,
            "[searchd] retrieval refused: caller is not an authorized search client.",
        );
        return;
    }

    if !bound_user_unlocked(bound_uid) {
        index.reset_user_session();
        tx_buf.fill(0);
        send_search_refusal(
            sender_task_id,
            tx_buf,
            "[searchd] retrieval refused: bound user is not active and unlocked.",
        );
        return;
    }
    if caller_identity.is_application != 0
        && caller_identity.is_system == 0
        && caller_identity.user_id != bound_uid
    {
        send_search_refusal(
            sender_task_id,
            tx_buf,
            "[searchd] retrieval refused: caller belongs to another user.",
        );
        return;
    }

    let mut target_dim = 256usize;
    let mut top_k = 4usize;
    let mut min_confidence = 10u8;
    let mut query_text = payload;

    if payload.len() >= core::mem::size_of::<std::ai::AiSearchRequest>() {
        let req = unsafe {
            core::ptr::read_unaligned(payload.as_ptr() as *const std::ai::AiSearchRequest)
        };
        if req.top_k > 0 && req.top_k <= 10 && req.target_dim <= 768 {
            if let Some(m_dim) = std::ai::MatryoshkaDim::from_u32(req.target_dim) {
                target_dim = m_dim.as_usize();
            }
            top_k = req.top_k as usize;
            min_confidence = req.min_confidence as u8;
            let hdr_len = core::mem::size_of::<std::ai::AiSearchRequest>();
            if req.query_len > 0 {
                let end = hdr_len + (req.query_len as usize).min(payload.len().saturating_sub(hdr_len));
                query_text = &payload[hdr_len..end];
            } else if payload.len() > hdr_len {
                query_text = &payload[hdr_len..];
            }
        }
    } else if payload.len() >= 4 && (&payload[..4] == b"SRCH" || &payload[..4] == b"RAGQ") {
        query_text = &payload[4..];
    }

    // The corpus: the platform's own record of the documents under `/storage`,
    // embedded with the device's own engine.
    //
    // WHY it is built on the first query and not at boot: a build is one model
    // pass per chunk, and a device with no model file -- or with nothing
    // published -- must not pay for it before anyone has asked it anything. The
    // index the build produces is persisted, so the next query pays only for
    // its own embedding.
    //
    // WHY a restored index that names another model is rebuilt: its chunks
    // are that model's vectors, and a query embedded by the model the device
    // holds now would be compared against vectors from a different space.
    //
    // WHY the file is compared by its inode, length and modification time
    // rather than by hashing it again: the installed model is 333 MB, and
    // hashing it on every query would cost a full pass over the file for an
    // answer the corpus already carries. A kernel replacement changes the
    // inode, so the corpus is invalidated when the publication generation
    // changes. The digest in the index's identity is what the vectors came
    // from -- it was taken when the corpus was built, and it is taken again
    // on the rebuild this check asks for.
    //
    // WHAT THE DETECTOR DOES NOT CATCH: a write that replaces the file's
    // bytes and restores its length and its modification time. The digest is
    // what would catch it, and the price of asking for the digest on every
    // query is a pass over the whole model.
    let model_path = installed_embedding_model_path();
    let observation = model_path.and_then(installed_embedding_model_observation);
    let index_matches_the_model = match observation {
        Some(observed) => {
            index.vector_space == rag::VectorSpace::NeuralGemmaQ7
                && index.identity.artifact_inode == observed.inode
                && index.identity.artifact_size == observed.size
                && index.identity.artifact_mtime == observed.mtime
        }
        None => index.count == 0,
    };
    if !index_matches_the_model {
        index.clear();
        let started = monotonic_ms();
        let (documents, chunks) = build_search_corpus(index);
        let elapsed = monotonic_ms()
            .map(|now| now.saturating_sub(started.unwrap_or(now)))
            .unwrap_or(0);
        {
            use core::fmt::Write;
            let mut line = LogLine::<160>::new();
            let _ = writeln!(
                line,
                "[searchd] corpus: {documents} documents, {chunks} chunks embedded with the device's own engine in {elapsed} ms (budget {SEARCH_CORPUS_CHUNK_BUDGET} chunks)."
            );
            let _ = std::log(line.as_str());
        }
        // Corpus construction may outlive the foreground session.
        if !bound_user_unlocked(bound_uid) {
            index.reset_user_session();
            tx_buf.fill(0);
            send_search_refusal(
                sender_task_id,
                tx_buf,
                "[searchd] retrieval refused: user session changed during indexing.",
            );
            return;
        }
        if let Some(handle) = search_handle {
            let _ = index.save_to_disk_with_handle(
                rag::PATH_SEARCH_INDEX_STORAGE,
                handle,
                std::ai::SERVICE_KEYSTORE_TASK_ID,
            );
        }
    } else if let Some(model_path) = model_path {
        if sync_search_corpus_incremental(index, model_path) {
            if !bound_user_unlocked(bound_uid) {
                index.reset_user_session();
                tx_buf.fill(0);
                send_search_refusal(
                    sender_task_id,
                    tx_buf,
                    "[searchd] retrieval refused: user session changed during indexing.",
                );
                return;
            }
            if let Some(handle) = search_handle {
                let _ = index.save_to_disk_with_handle(
                    rag::PATH_SEARCH_INDEX_STORAGE,
                    handle,
                    std::ai::SERVICE_KEYSTORE_TASK_ID,
                );
            }
        }
    }

    let start_tick = std::cap_lookup(std::cap_type::TIMER_TICK_READ, 0)
        .ok()
        .and_then(|_| std::get_ticks().ok())
        .unwrap_or(0);

    // The query is embedded by the same engine that embedded the corpus, so the
    // two sides of every cosine are vectors from one model file and one
    // arithmetic. A query the engine could not embed is not scored against the
    // corpus in some other space: it is not scored at all.
    let mut matches = [rag::RagMatch::default(); 8];
    let found_count = match model_path {
        Some(model_path) => match embed_text_for_search(model_path, query_text) {
            Some(query_vector) => rank_search_index_with_vector(
                index,
                query_text,
                &query_vector,
                target_dim,
                top_k,
                min_confidence,
                &mut matches,
            ),
            None => 0,
        },
        None => 0,
    };

    let end_tick = std::cap_lookup(std::cap_type::TIMER_TICK_READ, 0)
        .ok()
        .and_then(|_| std::get_ticks().ok())
        .unwrap_or(start_tick);
    // The platform timer exposes millisecond-resolution ticks; multiplying by
    // 1000 converts elapsed milliseconds to nominal microseconds for the wire
    // descriptor `AiInferenceResponse.latency_micros`.
    let latency_micros = end_tick.saturating_sub(start_tick).saturating_mul(1000);

    // Inference can be slow. Check again before logging or releasing a result.
    if !bound_user_unlocked(bound_uid) {
        index.reset_user_session();
        tx_buf.fill(0);
        send_search_refusal(
            sender_task_id,
            tx_buf,
            "[searchd] retrieval refused: user session changed during retrieval.",
        );
        return;
    }

    // The daemon's own account of the answer it is about to send.
    //
    // WHY this line and not only the frame: the frame is a structure the
    // caller parses, and a reader of the device's transcript has to be able
    // to see that the retrieval ran, how many hits it found, and how long the
    // engine took, without a parser in hand.
    {
        use core::fmt::Write;
        let query_len = query_text.len().min(64);
        let mut line = LogLine::<160>::new();
        let _ = writeln!(
            line,
            "[searchd] retrieval: {found_count} hits for the query '{}' in {} ms.",
            core::str::from_utf8(&query_text[..query_len]).unwrap_or(""),
            latency_micros / 1000
        );
        let _ = std::log(line.as_str());
    }

    // WHY each hit is named: the count says how many, and a reader of the
    // device's transcript needs to see which documents those were and how
    // strongly the engine scored them -- a count of four is not evidence of
    // anything a reader can check, and the score is what says whether the
    // engine found this document or merely returned it.
    for hit in matches.iter().take(found_count) {
        use core::fmt::Write;
        let path_len = hit.source_path_len as usize;
        let mut line = LogLine::<160>::new();
        let _ = writeln!(
            line,
            "[searchd] hit: {} (score {} of 32767, confidence {}%).",
            core::str::from_utf8(&hit.source_path[..path_len]).unwrap_or(""),
            hit.score_q15,
            hit.confidence_percent
        );
        let _ = std::log(line.as_str());
    }

    // WHY zero hits is not a success: `output_dim` counts the matches this
    // frame carries, and a retrieval that matched nothing must not read as one
    // that found what the caller asked for.
    let status = if found_count == 0 {
        STATUS_UNAVAILABLE
    } else {
        STATUS_SUCCESS
    };

    let cursor = write_search_reply(&matches, found_count, status, latency_micros, tx_buf);

    // WHY the frame goes over the channel whole and framed: the mailbox cuts a
    // message at sixty-four bytes, and a ranked result is a record followed by
    // a path and a snippet, so every reply that carried text arrived cut.
    if !stream_answer(
        sender_task_id,
        status,
        MSG_TYPE_SEARCH_CHUNK,
        &tx_buf[..cursor],
    ) && sender_task_id != 0
    {
        let _ = std::ipc_send(sender_task_id, MSG_TYPE_SEARCH, &tx_buf[..cursor]);
    }
}

// The opaque AEAD operation currently admits at most 1024 record bytes.
const AGENT_RECORD_BYTES: usize = std::companion::COMPANION_HEADER_SIZE + 1024;

fn read_agent_file(path: &str, out: &mut [u8]) -> Result<Option<usize>, ()> {
    let fd = match std::fs_open(path, std::FS_READ) {
        Ok(fd) => fd,
        Err(-8) => return Ok(None),
        Err(_) => return Err(()),
    };
    let result = (|| {
        let mut pos = 0;
        while pos < out.len() {
            let n = std::fs_read(fd, &mut out[pos..]).map_err(|_| ())?;
            if n == 0 { return Ok(Some(pos)); }
            if n > out.len() - pos { return Err(()); }
            pos += n;
        }
        let mut extra = [0u8; 1];
        if std::fs_read(fd, &mut extra).map_err(|_| ())? != 0 { return Err(()); }
        Ok(Some(pos))
    })();
    std::fs_close(fd).map_err(|_| ())?;
    result
}

fn write_agent_file(path: &str, bytes: &[u8]) -> Result<(), ()> {
    if bytes.is_empty() { return Err(()); }
    let fd = std::fs_open(path, std::FS_WRITE).map_err(|_| ())?;
    let written = std::fs_write(fd, bytes) == Ok(bytes.len());
    let synced = written && std::fs_fsync(fd).is_ok();
    let closed = std::fs_close(fd).is_ok();
    if synced && closed { Ok(()) } else { Err(()) }
}

fn agent_record_len(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < std::companion::COMPANION_HEADER_SIZE
        || bytes[..4] != std::companion::COMPANION_FORMAT_MAGIC
    { return None; }
    let payload = u32::from_le_bytes(bytes[24..28].try_into().ok()?) as usize;
    let len = std::companion::COMPANION_HEADER_SIZE.checked_add(payload)?;
    if len > AGENT_RECORD_BYTES || len > bytes.len() { return None; }
    // Earlier overwrites did not truncate files. Only the exact authenticated
    // record prefix is used, never stale bytes remaining after it.
    Some(len)
}

struct AgentJournalRecord {
    state: std::companion::CompanionState,
    len: u32,
    crc: u32,
}

fn read_agent_record(path: &str, uid: u32, floor: u64, handle: std::keystore::KeyHandle)
    -> Result<Option<AgentJournalRecord>, ()>
{
    let mut bytes = [0u8; AGENT_RECORD_BYTES];
    let Some(n) = read_agent_file(path, &mut bytes)? else { return Ok(None); };
    let len = agent_record_len(&bytes[..n]).ok_or(())?;
    let mut state = std::companion::CompanionState::new();
    state.deserialize_encrypted_for_user_with_handle(
        handle, &bytes[..len], uid, floor, std::ai::SERVICE_KEYSTORE_TASK_ID,
    )?;
    let crc = std::companion::crc32(&bytes[..len]);
    std::companion::secure_zero(&mut bytes);
    Ok(Some(AgentJournalRecord { state, len: len as u32, crc }))
}

fn agent_marker_matches(
    marker: &std::companion::SlotMarker, uid: u32, floor: u64, generation: u64,
    len: u32, crc: u32,
) -> bool {
    marker.user_id == uid && marker.generation >= floor
        && marker.generation == generation && marker.record_len == len
        && marker.payload_crc32 == crc
}

/// Recover the committed slot first; use the highest authenticated generation
/// only when its marker cannot be validated. Never initialize empty memory
/// over a corrupt existing journal.
fn recover_agent_journal(
    state: &mut std::companion::CompanionState, uid: u32,
    handle: std::keystore::KeyHandle,
) -> Result<u8, ()> {
    let mut p = [0u8; 64];
    let mut floor_bytes = [0u8; 8];
    let floor = match read_agent_file(std::companion::companion_user_gen_path(uid, &mut p)?, &mut floor_bytes)? {
        Some(8) => u64::from_le_bytes(floor_bytes),
        None => 0,
        _ => return Err(()),
    };
    let mut marker_bytes = [0u8; 32];
    let marker_read = read_agent_file(
        std::companion::companion_user_marker_path(uid, &mut p)?, &mut marker_bytes,
    );
    let marker = if marker_read == Ok(Some(32)) {
        std::companion::SlotMarker::deserialize(&marker_bytes).ok()
    } else { None };
    let mut a = read_agent_record(std::companion::companion_user_slot_a_path(uid, &mut p)?, uid, floor, handle);
    let mut b = read_agent_record(std::companion::companion_user_slot_b_path(uid, &mut p)?, uid, floor, handle);
    let ar = a.as_ref().ok().and_then(|r| r.as_ref());
    let br = b.as_ref().ok().and_then(|r| r.as_ref());
    let marked = marker.as_ref().and_then(|m| {
        let record = if m.active_slot == b'A' { ar } else { br }?;
        agent_marker_matches(m, uid, floor, record.state.generation, record.len, record.crc)
            .then_some(m.active_slot)
    });
    let selected = marked.or_else(|| match (ar, br) {
        (Some(x), Some(y)) => Some(if x.state.generation >= y.state.generation { b'A' } else { b'B' }),
        (Some(_), None) => Some(b'A'),
        (None, Some(_)) => Some(b'B'),
        _ => None,
    });
    if let Some(slot) = selected {
        let record = if slot == b'A' { a.as_mut().ok().and_then(Option::take) }
            else { b.as_mut().ok().and_then(Option::take) }.ok_or(())?;
        if let Ok(Some(mut other)) = a { other.state.wipe_in_memory_plaintext(); }
        if let Ok(Some(mut other)) = b { other.state.wipe_in_memory_plaintext(); }
        state.wipe_in_memory_plaintext();
        *state = record.state;
        return Ok(slot);
    }
    if !matches!(a, Ok(None)) || !matches!(b, Ok(None)) || marker_read != Ok(None) || floor != 0 {
        return Err(());
    }
    if let Some(record) = read_agent_record(
        std::companion::companion_user_storage_path(uid, &mut p)?, uid, 0, handle,
    )? {
        state.wipe_in_memory_plaintext();
        *state = record.state;
    }
    Ok(b'A')
}

#[cfg(test)]
#[test]
fn agent_journal_marker_requires_exact_authenticated_record_identity() {
    let marker = std::companion::SlotMarker::new(b'A', 7, 1000, 64, 0x1234);
    assert!(agent_marker_matches(&marker, 1000, 6, 7, 64, 0x1234));
    assert!(!agent_marker_matches(&marker, 1001, 6, 7, 64, 0x1234));
    assert!(!agent_marker_matches(&marker, 1000, 8, 7, 64, 0x1234));
    assert!(!agent_marker_matches(&marker, 1000, 6, 8, 64, 0x1234));
    assert!(!agent_marker_matches(&marker, 1000, 6, 7, 65, 0x1234));
    assert!(!agent_marker_matches(&marker, 1000, 6, 7, 64, 0x1235));
}


fn is_authorized_agent_admin(sender_task_id: u64) -> bool {
    if sender_task_id == 0 {
        return false;
    }
    // Prohibit model runtime / agent daemon from approving its own actions
    if sender_task_id == std::ai::SERVICE_AGENT_TASK_ID || std::service_peer_matches(14, sender_task_id) {
        return false;
    }
    // Only designated user-facing shells and Launcher service are authorized admins
    if std::service_peer_matches(10, sender_task_id) {
        return true;
    }
    if let Ok(info) = std::task_identity_query(sender_task_id) {
        if info.task_id != sender_task_id || info.code_digest == [0u8; 32] {
            return false;
        }
        // Built-in app shells run under an account, unlike the registered
        // launcher service. A previous user's shell must not approve tools.
        if info.is_application != 0 && info.user_id != std::user_get_current() {
            return false;
        }
        let pkg = info.package_name();
        if pkg == "org.interos.launcher"
            || pkg == "org.interos.settings"
            || pkg == "org.interos.agentmanager"
        {
            return true;
        }
    }
    false
}

fn populate_default_installed_tools(registry: &mut std::appmcp::DynamicToolRegistry) {
    let mut reg_buf = [0u8; 1024];
    let reg_data = if let Ok(n) = std::package_registry(&mut reg_buf) {
        core::str::from_utf8(&reg_buf[..n]).unwrap_or("")
    } else {
        ""
    };

    let tools: &[(u32, &[u8], &[u8], &[u8], &[u8], std::appmcp::ToolRiskClass, std::appmcp::ToolConsentClass)] = &[
        (std::appmcp::TOOL_ID_NOTES_CREATE, b"notes.create", b"Create Note", b"Append text to user notes", b"org.interos.notes", std::appmcp::ToolRiskClass::PersonalMutation, std::appmcp::ToolConsentClass::AlwaysAsk),
        (std::appmcp::TOOL_ID_NOTES_LIST, b"notes.list", b"List Notes", b"List existing note summaries", b"org.interos.notes", std::appmcp::ToolRiskClass::Observe, std::appmcp::ToolConsentClass::AlwaysAllow),
        (std::appmcp::TOOL_ID_NOTES_READ, b"notes.read", b"Read Note", b"Read full text of a note by id", b"org.interos.notes", std::appmcp::ToolRiskClass::Observe, std::appmcp::ToolConsentClass::AlwaysAllow),
        (std::appmcp::TOOL_ID_NOTES_DELETE, b"notes.delete", b"Delete Note", b"Remove a note permanently", b"org.interos.notes", std::appmcp::ToolRiskClass::PersonalMutation, std::appmcp::ToolConsentClass::AlwaysAsk),
        (std::appmcp::TOOL_ID_CALCULATOR_EVAL, b"calculator.eval", b"Calculate", b"Evaluate arithmetic expression", b"org.interos.calculator", std::appmcp::ToolRiskClass::Observe, std::appmcp::ToolConsentClass::AlwaysAllow),
        (std::appmcp::TOOL_ID_CALENDAR_SCHEDULE, b"calendar.schedule", b"Schedule Event", b"Create calendar appointment", b"org.interos.calendar", std::appmcp::ToolRiskClass::PersonalMutation, std::appmcp::ToolConsentClass::AlwaysAsk),
        (std::appmcp::TOOL_ID_CALENDAR_LIST, b"calendar.list", b"List Events", b"List scheduled calendar events", b"org.interos.calendar", std::appmcp::ToolRiskClass::Observe, std::appmcp::ToolConsentClass::AlwaysAllow),
        (std::appmcp::TOOL_ID_CALENDAR_GET_DATE, b"calendar.date", b"Get Date", b"Read current system date and time", b"org.interos.calendar", std::appmcp::ToolRiskClass::Observe, std::appmcp::ToolConsentClass::AlwaysAllow),
        (std::appmcp::TOOL_ID_MESSAGES_SEND_SMS, b"messages.send", b"Send SMS", b"Send text message to contact", b"org.interos.messages", std::appmcp::ToolRiskClass::ExternalConsequence, std::appmcp::ToolConsentClass::AlwaysAsk),
        (std::appmcp::TOOL_ID_MESSAGES_LIST, b"messages.list", b"List Messages", b"List conversation threads", b"org.interos.messages", std::appmcp::ToolRiskClass::Observe, std::appmcp::ToolConsentClass::AlwaysAllow),
        (std::appmcp::TOOL_ID_MESSAGES_READ, b"messages.read", b"Read Thread", b"Read messages in thread", b"org.interos.messages", std::appmcp::ToolRiskClass::Observe, std::appmcp::ToolConsentClass::AlwaysAllow),
        (std::appmcp::TOOL_ID_SETTINGS_GET, b"settings.get", b"Get Setting", b"Read configuration value", b"org.interos.settings", std::appmcp::ToolRiskClass::Observe, std::appmcp::ToolConsentClass::AlwaysAllow),
        (std::appmcp::TOOL_ID_SETTINGS_SET, b"settings.set", b"Update Setting", b"Modify system configuration", b"org.interos.settings", std::appmcp::ToolRiskClass::PersonalMutation, std::appmcp::ToolConsentClass::AlwaysAsk),
        (std::appmcp::TOOL_ID_DIALER_CALL, b"dialer.call", b"Place Call", b"Initiate telephony voice call", b"org.interos.dialer", std::appmcp::ToolRiskClass::ExternalConsequence, std::appmcp::ToolConsentClass::AlwaysAsk),
        (std::appmcp::TOOL_ID_MUSIC_PLAY, b"music.play", b"Play Music", b"Start audio playback", b"org.interos.music", std::appmcp::ToolRiskClass::Reversible, std::appmcp::ToolConsentClass::AlwaysAllow),
        (std::appmcp::TOOL_ID_MUSIC_PAUSE, b"music.pause", b"Pause Music", b"Pause active playback", b"org.interos.music", std::appmcp::ToolRiskClass::Reversible, std::appmcp::ToolConsentClass::AlwaysAllow),
    ];
    for &(id, name, label, desc, pkg, risk, consent) in tools {
        let pkg_str = core::str::from_utf8(pkg).unwrap_or("");
        if !reg_data.is_empty() && !reg_data.contains(pkg_str) {
            continue;
        }
        let descriptor = std::appmcp::DynamicToolDescriptor::new(
            id,
            name,
            label,
            desc,
            pkg,
            1,
            risk,
            consent,
            std::appmcp::TOOL_CAP_TYPE,
        );
        let _ = registry.register(descriptor);
    }
}

/// Companion & Autonomous Agent runtime daemon execution path (`agentd`).
///
/// Designated as service id 14 (`SERVICE_AGENT`) in the system service ABI.
/// Owns the user's CompanionState (preferences, routines, corrections, tool stats),
/// AppMCP dynamic tool dispatch, interactive execution plans, lock sanitization,
/// and privacy modes.
pub fn run_agent() -> ! {
    let _ = std::log("[agentd] userspace Companion & Agent runtime daemon online.");
    set_liveness_service_id(std::ai::SERVICE_AGENT);
    let timer_slot = std::cap_lookup(std::cap_type::TIMER_TICK_READ, 0).ok();
    let ipc_slot = std::cap_lookup(std::cap_type::IPC_RECEIVE, 0).ok();
    let has_epoll = std::cap_lookup(std::cap_type::EVENT_POLL, 0).is_ok();

    let mut state = std::companion::CompanionState::new();
    let mut tool_registry = std::appmcp::DynamicToolRegistry::new();
    populate_default_installed_tools(&mut tool_registry);

    // Authenticated user resolution - fails closed if unauthenticated
    let uid = std::user_get_current();
    if uid == 0 {
        state.set_locked(true);
        state.user_id = 0;
    } else {
        state.user_id = uid;
    }

    let mut enc_handle = None;
    let mut active_slot = b'A';
    let mut nonce_gen = std::companion::NonceGenerator::new(uid, state.generation);
    let mut reload_needed = true;
    let mut explicit_lock = false;
    state.set_locked(true);
    let mut last_recovery_attempt = None;
    let mut journal_buf = [0u8; AGENT_RECORD_BYTES];

    let mut rx_buf = [0u8; 1024];
    let mut tx_buf = [0u8; 1024];
    let mut last_save_tick = 0u64;

    loop {
        let _ = std::service_heartbeat(std::ai::SERVICE_AGENT);
        if !bound_user_unlocked(uid) {
            if !state.is_locked || !reload_needed {
                invalidate_agent_session(&mut state, &mut tool_registry);
            }
            reload_needed = true;
            explicit_lock = false;
            last_recovery_attempt = None;
            std::companion::secure_zero(&mut rx_buf);
            std::companion::secure_zero(&mut tx_buf);
        } else if reload_needed && !explicit_lock {
            if let Ok(now) = std::get_ticks() {
                if last_recovery_attempt.map_or(true, |last: u64| now.saturating_sub(last) >= 1000) {
                    last_recovery_attempt = Some(now);
                    if enc_handle.is_none() {
                        enc_handle = std::keystore::keystore_derive_key(
                            std::ai::SERVICE_KEYSTORE_TASK_ID, std::keystore::DOMAIN_COMPANION,
                            std::keystore::RIGHT_ENCRYPT | std::keystore::RIGHT_DECRYPT,
                            b"companion_state",
                        ).ok();
                    }
                    if let Some(handle) = enc_handle {
                        let previous_generation = state.generation;
                        if let Ok(slot) = recover_agent_journal(&mut state, uid, handle) {
                            if let Some(generation) = state.generation.max(previous_generation).checked_add(1) {
                                if bound_user_unlocked(uid) {
                                    state.generation = generation;
                                    state.set_locked(false);
                                    active_slot = slot;
                                    reload_needed = false;
                                    nonce_gen = std::companion::NonceGenerator::new(uid, generation);
                                    let _ = std::log("[agentd] companion journal ready; hardware-backed anti-rollback unavailable.");
                                }
                            }
                        }
                        if reload_needed { state.set_locked(true); }
                    }
                }
            }
        }

        if let Some(_) = ipc_slot {
            if let Ok((sender_task_id, msg_type, len)) = std::ipc::receive_any(&mut rx_buf) {
                // WHY the receive is answered even with no bytes: the mailbox
                // is a queue, so a message that falls out of the loop without
                // an answer is a caller waiting for a reply that was never
                // sent. A zero-length message of a known verb is that verb's
                // own empty request; of an unknown type it is answered as an
                // unknown message; both are answers the dispatcher can give.
                if len > 0 {
                    // A lock notification can arrive before the kernel lock.
                    // Hold it until an actual lock/unlock or an authenticated
                    // unlock notification; do not reopen memory in between.
                    if reload_needed {
                        let lock_notice = msg_type == std::ai::MSG_TYPE_COMPANION_QUERY
                            && len == 2 && rx_buf[0] == 1 && rx_buf[1] <= 1
                            && is_authorized_agent_admin(sender_task_id);
                        if lock_notice && rx_buf[1] == 1 {
                            explicit_lock = bound_user_unlocked(uid);
                            emit_agent_ack(sender_task_id, msg_type, 0, b"LOCK_ACK", &mut tx_buf);
                        } else {
                            if lock_notice && rx_buf[1] == 0 && bound_user_unlocked(uid) {
                                notify_auth_state_invalidated();
                                explicit_lock = false;
                                last_recovery_attempt = None;
                            }
                            emit_agent_ack(sender_task_id, msg_type, 4, b"MEMORY_UNAVAILABLE", &mut tx_buf);
                        }
                    } else {
                        handle_agent_ipc(
                            sender_task_id,
                            msg_type,
                            &rx_buf[..len],
                            &mut state,
                            &mut tool_registry,
                            &mut tx_buf,
                        );
                        if state.is_locked {
                            reload_needed = true;
                            explicit_lock = bound_user_unlocked(uid);
                            last_recovery_attempt = None;
                        }
                    }
                } else if sender_task_id != 0 {
                    let _ = std::log("[agentd] a message with no bytes arrived; it was answered as unanswered rather than dropped.");
                    emit_agent_ack(sender_task_id, msg_type, 1, b"EMPTY_REQUEST", &mut tx_buf);
                }
            }
        }

        if let Some(_) = timer_slot {
            if let Ok(ticks) = std::get_ticks() {
                if ticks.saturating_sub(last_save_tick) >= 30_000 {
                    last_save_tick = ticks;
                    let pending_plan = state.active_plan.as_ref().is_some_and(|plan| {
                        matches!(plan.status, std::companion::PlanStatus::Proposed
                            | std::companion::PlanStatus::AwaitingConsent
                            | std::companion::PlanStatus::Running)
                    });
                    if let Some(handle) = enc_handle {
                        if !reload_needed && bound_user_unlocked(uid) && !state.is_locked
                            && !state.is_private_session && !pending_plan
                            && state.learning_mode != std::companion::LearningMode::Disabled
                            && state.learning_mode != std::companion::LearningMode::Off
                        {
                            let result = (|| {
                                state.generation = state.generation.checked_add(1).ok_or(())?;
                                let nonce = nonce_gen.next_nonce()?;
                                let len = state.serialize_encrypted_with_handle(
                                    handle, &nonce, &mut journal_buf, std::ai::SERVICE_KEYSTORE_TASK_ID,
                                )?;
                                if len == 0 || len > journal_buf.len() || !bound_user_unlocked(uid) {
                                    return Err(());
                                }
                                let next_slot = if active_slot == b'A' { b'B' } else { b'A' };
                                let mut path = [0u8; 64];
                                let target = if next_slot == b'A' {
                                    std::companion::companion_user_slot_a_path(uid, &mut path)?
                                } else {
                                    std::companion::companion_user_slot_b_path(uid, &mut path)?
                                };
                                // Only the inactive slot may be removed to ensure exact length.
                                match std::fs_unlink(target) {
                                    Ok(()) | Err(-8) => {}
                                    Err(_) => return Err(()),
                                }
                                write_agent_file(target, &journal_buf[..len])?;
                                if !bound_user_unlocked(uid) { return Err(()); }
                                let marker = std::companion::SlotMarker::new(
                                    next_slot, state.generation, uid, len as u32,
                                    std::companion::crc32(&journal_buf[..len]),
                                );
                                let mut marker_bytes = [0u8; 32];
                                marker.serialize(&mut marker_bytes);
                                write_agent_file(
                                    std::companion::companion_user_marker_path(uid, &mut path)?,
                                    &marker_bytes,
                                )?;
                                // Publish the floor only after the slot and marker are durable.
                                active_slot = next_slot;
                                write_agent_file(
                                    std::companion::companion_user_gen_path(uid, &mut path)?,
                                    &state.generation.to_le_bytes(),
                                )
                            })();
                            std::companion::secure_zero(&mut journal_buf);
                            if result.is_err() {
                                let _ = std::log("[agentd] companion journal write not confirmed.");
                            }
                        }
                    }
                }
            }
        }

        if has_epoll {
            let _ = std::event_poll(std::EVENT_IPC_MSG | std::EVENT_TIMER_TICK, 50);
        } else {
            std::yield_now();
        }
    }
}

fn invalidate_agent_session(
    state: &mut std::companion::CompanionState,
    registry: &mut std::appmcp::DynamicToolRegistry,
) {
    if !state.is_locked {
        state.generation = state.generation.saturating_add(1);
    }
    state.set_locked(true);
    registry.expire_session_grants();
    registry.clear_invocation_grants();
    notify_auth_state_invalidated();
}

// Distinct correlation identifiers for every dispatch; do not reuse a clock
// sample for two requests or continue after the counter is exhausted.
fn next_tool_token() -> Option<u32> {
    use core::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(1);
    NEXT.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1)).ok()
}

fn handle_agent_ipc(
    sender_task_id: u64,
    msg_type: u32,
    payload: &[u8],
    state: &mut std::companion::CompanionState,
    tool_registry: &mut std::appmcp::DynamicToolRegistry,
    tx_buf: &mut [u8; 1024],
) {
    if !bound_user_unlocked(state.user_id) {
        invalidate_agent_session(state, tool_registry);
        // Accept an authenticated lock notification idempotently; all other
        // requests must wait for this account to be active and unlocked.
        if msg_type == std::ai::MSG_TYPE_COMPANION_QUERY
            && payload == [1, 1] && is_authorized_agent_admin(sender_task_id)
        {
            emit_agent_ack(sender_task_id, msg_type, 0, b"LOCK_ACK", tx_buf);
        } else {
            emit_agent_ack(sender_task_id, msg_type, 4, b"DEVICE_LOCKED", tx_buf);
        }
        return;
    }
    match msg_type {
        std::ai::MSG_TYPE_COMPANION_QUERY => {
            if payload.is_empty() {
                return;
            }
            if matches!(payload[0], 1 | 2 | 3 | 4 | 6 | 7 | 8) && !is_authorized_agent_admin(sender_task_id) {
                emit_agent_ack(sender_task_id, msg_type, 3, b"UNAUTHORIZED_CALLER", tx_buf);
                return;
            }
            match payload[0] {
                1 => {
                    let locked = payload.get(1).copied().unwrap_or(0) != 0;
                    state.set_locked(locked);
                    notify_auth_state_invalidated();
                    if locked {
                        state.generation = state.generation.saturating_add(1);
                        tool_registry.expire_session_grants();
                        tool_registry.clear_invocation_grants();
                        if let Some(ref mut plan) = state.active_plan {
                            plan.cancel();
                        }
                    }
                    emit_agent_ack(sender_task_id, msg_type, 0, b"LOCK_ACK", tx_buf);
                }
                2 => {
                    let mode = std::companion::LearningMode::from_u8(payload.get(1).copied().unwrap_or(0));
                    state.set_learning_mode(mode);
                    let resp = [mode as u8];
                    emit_agent_ack(sender_task_id, msg_type, 0, &resp, tx_buf);
                }
                3 => {
                    let priv_sess = payload.get(1).copied().unwrap_or(0) != 0;
                    state.set_private_session(priv_sess);
                    emit_agent_ack(sender_task_id, msg_type, 0, b"PRIV_ACK", tx_buf);
                }
                4 => {
                    state.clear_memory();
                    let _ = std::fs_unlink(std::companion::PATH_COMPANION_MEMORY);
                    let mut path_buf = [0u8; 64];
                    let uid = std::user_get_current();
                    if uid > 0 {
                        if let Ok(p) = std::companion::companion_user_storage_path(uid, &mut path_buf) {
                            let _ = std::fs_unlink(p);
                        }
                        if let Ok(pa) = std::companion::companion_user_slot_a_path(uid, &mut path_buf) {
                            let _ = std::fs_unlink(pa);
                        }
                        if let Ok(pb) = std::companion::companion_user_slot_b_path(uid, &mut path_buf) {
                            let _ = std::fs_unlink(pb);
                        }
                        if let Ok(pm) = std::companion::companion_user_marker_path(uid, &mut path_buf) {
                            let _ = std::fs_unlink(pm);
                        }
                        if let Ok(pg) = std::companion::companion_user_gen_path(uid, &mut path_buf) {
                            let _ = std::fs_unlink(pg);
                        }
                    }
                    emit_agent_ack(sender_task_id, msg_type, 0, b"CLEAR_ACK", tx_buf);
                }
                5 => {
                    let mut resp = [0u8; 16];
                    resp[0] = state.learning_mode as u8;
                    resp[1] = if state.is_private_session { 1 } else { 0 };
                    resp[2] = if state.is_locked { 1 } else { 0 };
                    resp[3] = state.pref_count as u8;
                    resp[4] = state.corr_count as u8;
                    resp[5] = state.routine_count as u8;
                    resp[6] = tool_registry.count as u8;
                    let est = (state.pref_count * 32 + state.corr_count * 40 + state.routine_count * 24) as u32;
                    resp[7..11].copy_from_slice(&est.to_le_bytes());
                    resp[11..15].copy_from_slice(&std::companion::COMPANION_STORAGE_BUDGET_MAX.to_le_bytes());
                    emit_agent_ack(sender_task_id, msg_type, 0, &resp, tx_buf);
                }
                6 => {
                    if state.is_locked {
                        emit_agent_ack(sender_task_id, msg_type, 4, b"DEVICE_LOCKED", tx_buf);
                        return;
                    }
                    if payload.len() >= 37 {
                        let tool_id = u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]);
                        let mut digest = [0u8; 32];
                        digest.copy_from_slice(&payload[5..37]);
                        let desc_gen = tool_registry.find_by_id(tool_id).map(|d| d.generation).unwrap_or(0);
                        let ticks = match std::get_ticks() {
                            Ok(ticks) => ticks,
                            Err(_) => {
                                emit_agent_ack(sender_task_id, msg_type, 2, b"CONSENT_CLOCK_UNAVAILABLE", tx_buf);
                                return;
                            }
                        };
                        let Some(expiry) = ticks.checked_add(60_000) else {
                            emit_agent_ack(sender_task_id, msg_type, 2, b"CONSENT_CLOCK_UNAVAILABLE", tx_buf);
                            return;
                        };
                        tool_registry.prune_expired_grants(ticks);
                        let grant = std::appmcp::InvocationGrant {
                            tool_id,
                            user_id: state.user_id,
                            plan_id: 0,
                            plan_gen: state.generation,
                            tool_gen: desc_gen,
                            args_digest: digest,
                            expiry_ticks: expiry,
                            valid: true,
                        };
                        if tool_registry.grant_exact_invocation(grant) {
                            emit_agent_ack(sender_task_id, msg_type, 0, b"GRANT_ACK", tx_buf);
                        } else {
                            emit_agent_ack(sender_task_id, msg_type, 2, b"GRANT_REJECTED", tx_buf);
                        }
                    } else {
                        emit_agent_ack(sender_task_id, msg_type, 1, b"INVALID_GRANT_PAYLOAD", tx_buf);
                    }
                }
                7 => {
                    tool_registry.clear_invocation_grants();
                    emit_agent_ack(sender_task_id, msg_type, 0, b"CLEAR_GRANTS_ACK", tx_buf);
                }
                8 => {
                    populate_default_installed_tools(tool_registry);
                    emit_agent_ack(sender_task_id, msg_type, 0, b"SYNC_TOOLS_ACK", tx_buf);
                }
                _ => {
                    emit_agent_ack(sender_task_id, msg_type, 1, b"UNKNOWN_OP", tx_buf);
                }
            }
        }
        std::ai::MSG_TYPE_AGENT_PLAN => {
            if payload.is_empty() {
                return;
            }
            if !is_authorized_agent_admin(sender_task_id) {
                emit_agent_ack(sender_task_id, msg_type, 3, b"UNAUTHORIZED_CALLER", tx_buf);
                return;
            }
            match payload[0] {
                1 => {
                    if state.is_locked {
                        emit_agent_ack(sender_task_id, msg_type, 4, b"DEVICE_LOCKED", tx_buf);
                        return;
                    }
                    let Some(generation) = state.generation.checked_add(1) else {
                        emit_agent_ack(sender_task_id, msg_type, 8, b"PLAN_GENERATION_EXHAUSTED", tx_buf);
                        return;
                    };
                    if let Some(mut old) = state.active_plan.take() {
                        old.cancel();
                        for step in &mut old.steps {
                            std::companion::secure_zero(&mut step.args);
                            step.args_len = 0;
                        }
                    }
                    tool_registry.clear_invocation_grants();
                    state.generation = generation;
                    let plan_id = generation;
                    let mut plan = std::companion::ExecutionPlan::new_with_gen(plan_id, generation);
                    if payload.len() >= 5 {
                        let tool_id_raw = u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]);
                        let (tool_id, args) = if tool_id_raw == 0 && payload.len() > 5 {
                            // Dynamic action planning: user request + installed tool schemas
                            if let Some((dyn_id, dyn_args)) = tool_registry.match_intent(&payload[5..]) {
                                (dyn_id, dyn_args)
                            } else {
                                (0, &payload[5..])
                            }
                        } else {
                            (tool_id_raw, if payload.len() > 5 { &payload[5..] } else { b"" })
                        };

                        if let Some(desc) = tool_registry.find_by_id(tool_id) {
                            if desc.consent_class != std::appmcp::ToolConsentClass::NeverAllow
                                && args.len() <= std::appmcp::APPMCP_INLINE_ARGUMENT_BYTES
                            {
                                let _ = plan.add_step(tool_id, desc.risk_class, desc.consent_class, args);
                            }
                        }
                    }
                    if plan.step_count == 0 {
                        plan.status = std::companion::PlanStatus::Failed;
                    } else if plan.requires_user_consent() {
                        plan.status = std::companion::PlanStatus::AwaitingConsent;
                    } else {
                        plan.status = std::companion::PlanStatus::Running;
                    }
                    state.active_plan = Some(plan);

                    let status_byte = plan.status as u8;
                    let mut resp = [0u8; 17];
                    resp[0] = status_byte;
                    resp[1..9].copy_from_slice(&plan_id.to_le_bytes());
                    resp[9..17].copy_from_slice(&state.generation.to_le_bytes());
                    emit_agent_ack(sender_task_id, msg_type, 0, &resp, tx_buf);
                }
                2 => {
                    // Check 1: Reject approval while device is locked
                    if state.is_locked {
                        emit_agent_ack(sender_task_id, msg_type, 4, b"DEVICE_LOCKED", tx_buf);
                        return;
                    }

                    // Check 2: The model/agent runtime itself cannot approve its own plans
                    if sender_task_id == std::ai::SERVICE_AGENT_TASK_ID || std::service_peer_matches(14, sender_task_id) {
                        emit_agent_ack(sender_task_id, msg_type, 3, b"MODEL_CANNOT_SELF_APPROVE", tx_buf);
                        return;
                    }

                    // Check 3: Require complete expected payload (Opcode 2 + 8-byte plan_id + 8-byte plan_gen = 17 bytes)
                    if payload.len() < 9 {
                        emit_agent_ack(sender_task_id, msg_type, 5, b"MISSING_PLAN_ID", tx_buf);
                        return;
                    }
                    if payload.len() < 17 {
                        emit_agent_ack(sender_task_id, msg_type, 5, b"INCOMPLETE_APPROVAL_PAYLOAD", tx_buf);
                        return;
                    }

                    // Check 4: Validate active plan presence
                    let active_plan = match state.active_plan.as_ref() {
                        Some(p) => p,
                        None => {
                            emit_agent_ack(sender_task_id, msg_type, 1, b"NO_PLAN", tx_buf);
                            return;
                        }
                    };

                    // Check 5: Verify plan state before approval (reject cancelled, completed, or already executing plans)
                    if active_plan.status == std::companion::PlanStatus::Cancelled {
                        emit_agent_ack(sender_task_id, msg_type, 6, b"PLAN_ALREADY_CANCELLED", tx_buf);
                        return;
                    }
                    if active_plan.status == std::companion::PlanStatus::Completed {
                        emit_agent_ack(sender_task_id, msg_type, 6, b"PLAN_ALREADY_COMPLETED", tx_buf);
                        return;
                    }
                    if active_plan.status != std::companion::PlanStatus::AwaitingConsent && active_plan.status != std::companion::PlanStatus::Running {
                        emit_agent_ack(sender_task_id, msg_type, 6, b"INVALID_PLAN_STATE", tx_buf);
                        return;
                    }

                    // Check 6: Verify exact plan ID
                    let req_plan_id = u64::from_le_bytes([
                        payload[1], payload[2], payload[3], payload[4],
                        payload[5], payload[6], payload[7], payload[8],
                    ]);
                    if req_plan_id == 0 || req_plan_id != active_plan.id {
                        emit_agent_ack(sender_task_id, msg_type, 2, b"PLAN_ID_MISMATCH", tx_buf);
                        return;
                    }

                    // Check 7: Verify plan generation against active state generation
                    let req_plan_gen = u64::from_le_bytes([
                        payload[9], payload[10], payload[11], payload[12],
                        payload[13], payload[14], payload[15], payload[16],
                    ]);
                    if req_plan_gen != state.generation || req_plan_gen != active_plan.generation {
                        emit_agent_ack(sender_task_id, msg_type, 7, b"STALE_PLAN_GENERATION", tx_buf);
                        return;
                    }

                    let cur_ticks = match std::get_ticks() {
                        Ok(ticks) => ticks,
                        Err(_) => {
                            emit_agent_ack(sender_task_id, msg_type, 8, b"CONSENT_CLOCK_UNAVAILABLE", tx_buf);
                            return;
                        }
                    };
                    let Some(expiry) = cur_ticks.checked_add(60_000) else {
                        emit_agent_ack(sender_task_id, msg_type, 8, b"CONSENT_CLOCK_UNAVAILABLE", tx_buf);
                        return;
                    };
                    tool_registry.prune_expired_grants(cur_ticks);

                    // Take plan for execution (single-use consumption)
                    let mut plan = state.active_plan.take().unwrap();
                    plan.user_consent_granted = true;
                    plan.status = std::companion::PlanStatus::Running;

                    // Grant exact invocations for each step in the consented plan
                    let mut grants_ok = true;
                    for i in 0..plan.step_count {
                        let step = &plan.steps[i];
                        let desc_gen = tool_registry.find_by_id(step.tool_id).map(|d| d.generation).unwrap_or(0);
                        let grant = std::appmcp::InvocationGrant {
                            tool_id: step.tool_id,
                            user_id: state.user_id,
                            plan_id: plan.id,
                            plan_gen: state.generation,
                            tool_gen: desc_gen,
                            args_digest: step.args_digest(),
                            expiry_ticks: expiry,
                            valid: true,
                        };
                        if !tool_registry.grant_exact_invocation(grant) {
                            grants_ok = false;
                            break;
                        }
                    }

                    if !grants_ok {
                        tool_registry.clear_invocation_grants();
                        plan.status = std::companion::PlanStatus::Failed;
                        state.generation = state.generation.saturating_add(1);
                        state.active_plan = Some(plan);
                        emit_agent_ack(sender_task_id, msg_type, 8, b"GRANT_REGISTRATION_FAILED", tx_buf);
                        return;
                    }

                        let mut all_succeeded = true;
                        while plan.current_step < plan.step_count {
                            if !bound_user_unlocked(state.user_id) {
                                invalidate_agent_session(state, tool_registry);
                            }
                            if state.is_locked {
                                plan.cancel();
                                all_succeeded = false;
                                break;
                            }
                            if plan.status == std::companion::PlanStatus::Cancelled {
                                all_succeeded = false;
                                break;
                            }

                            // Check non-blocking IPC for screen lock or plan cancellation
                            let mut peek_buf = [0u8; 64];
                            // WHY the answer buffer is built here and not per
                            // message: the loop is inside a plan step, and a
                            // refusal that cannot be assembled without an
                            // allocation would trade a lost caller for an
                            // aborted step.
                            let mut peek_tx = [0u8; 1024];
                            if let Ok((sender, m_type, rlen)) = std::ipc::receive_any(&mut peek_buf) {
                                if is_authorized_agent_admin(sender) {
                                    if m_type == std::ai::MSG_TYPE_AGENT_PLAN && rlen >= 1 && peek_buf[0] == 3 {
                                        plan.cancel();
                                        all_succeeded = false;
                                        break;
                                    } else if m_type == std::ai::MSG_TYPE_COMPANION_QUERY && rlen >= 1 && peek_buf[0] == 1 {
                                        state.set_locked(true);
                                        plan.cancel();
                                        all_succeeded = false;
                                        break;
                                    }
                                    // WHY everything else this loop consumed is
                                    // answered: the receive above took the
                                    // caller's message out of the kernel's
                                    // mailbox, and the mailbox is a queue, so a
                                    // message that falls out of neither branch
                                    // is a caller waiting on a reply that was
                                    // never sent. A plan step is in flight, so
                                    // the request cannot be executed now --
                                    // refusing it keeps the single request at a
                                    // time rule and tells the caller why.
                                    refuse_unserved_ipc(
                                        sender,
                                        m_type,
                                        AGENT_ACK_UNAVAILABLE,
                                        AGENT_STEP_RUNNING_REFUSAL,
                                        &mut peek_tx,
                                    );
                                } else {
                                    // WHY an unauthorized sender is refused
                                    // outright: its message was consumed too,
                                    // and answering silence leaves that caller
                                    // waiting for a refusal it never hears.
                                    let _ = std::log("[agentd] refused a message from a caller with no standing while a plan step was running.");
                                    refuse_unserved_ipc(
                                        sender,
                                        m_type,
                                        AGENT_ACK_UNAUTHORIZED,
                                        UNAUTHORIZED_CALLER_REFUSAL,
                                        &mut peek_tx,
                                    );
                                }
                            }

                            let step_idx = plan.current_step;
                            let tool_id = plan.steps[step_idx].tool_id;
                            let args = plan.steps[step_idx].args_bytes();
                            let args_digest = plan.steps[step_idx].args_digest();

                            let desc = match tool_registry.find_by_id(tool_id) {
                                Some(d) => *d,
                                None => {
                                    plan.steps[step_idx].status = std::companion::StepStatus::Failed;
                                    plan.status = std::companion::PlanStatus::Failed;
                                    all_succeeded = false;
                                    break;
                                }
                            };

                            if desc.consent_class == std::appmcp::ToolConsentClass::NeverAllow {
                                plan.steps[step_idx].status = std::companion::StepStatus::Failed;
                                plan.status = std::companion::PlanStatus::Failed;
                                all_succeeded = false;
                                break;
                            }

                            let ticks = match std::get_ticks() {
                                Ok(ticks) => ticks,
                                Err(_) => {
                                    plan.steps[step_idx].status = std::companion::StepStatus::Failed;
                                    plan.status = std::companion::PlanStatus::Failed;
                                    all_succeeded = false;
                                    break;
                                }
                            };
                            if desc.consent_class == std::appmcp::ToolConsentClass::AlwaysAsk {
                                if !tool_registry.consume_exact_invocation(
                                    tool_id,
                                    state.user_id,
                                    plan.id,
                                    state.generation,
                                    desc.generation,
                                    &args_digest,
                                    ticks,
                                ) {
                                    plan.steps[step_idx].status = std::companion::StepStatus::Failed;
                                    plan.status = std::companion::PlanStatus::Failed;
                                    all_succeeded = false;
                                    break;
                                }
                            } else if desc.consent_class == std::appmcp::ToolConsentClass::AllowOnce {
                                if !tool_registry.consume_consent(tool_id) {
                                    plan.steps[step_idx].status = std::companion::StepStatus::Failed;
                                    plan.status = std::companion::PlanStatus::Failed;
                                    all_succeeded = false;
                                    break;
                                }
                            }

                            let cap_type = if desc.required_cap_type != 0 { desc.required_cap_type } else { std::appmcp::TOOL_CAP_TYPE };
                            let cap_handle = match std::capability_handle(cap_type, std::appmcp::TOOL_CAP_OBJECT) {
                                Ok(h) => h,
                                Err(_) => {
                                    plan.steps[step_idx].status = std::companion::StepStatus::Failed;
                                    plan.status = std::companion::PlanStatus::Failed;
                                    all_succeeded = false;
                                    break;
                                }
                            };

                            let target_tid = match std::app_launch(desc.package_id_str()) {
                                Ok(tid) => tid,
                                Err(_) => {
                                    plan.steps[step_idx].status = std::companion::StepStatus::Failed;
                                    plan.status = std::companion::PlanStatus::Failed;
                                    all_succeeded = false;
                                    break;
                                }
                            };

                            if !bound_user_unlocked(state.user_id) {
                                invalidate_agent_session(state, tool_registry);
                                plan.cancel();
                                all_succeeded = false;
                                break;
                            }
                            let Some(token) = next_tool_token() else {
                                plan.steps[step_idx].status = std::companion::StepStatus::Failed;
                                all_succeeded = false;
                                break;
                            };
                            let Ok(req) = std::appmcp::AppMcpRequest::new(cap_handle, tool_id, token)
                                .try_with_inline_payload(args)
                            else {
                                plan.steps[step_idx].status = std::companion::StepStatus::Failed;
                                all_succeeded = false;
                                break;
                            };

                            plan.steps[step_idx].status = std::companion::StepStatus::Executing;
                            if std::ipc_send(target_tid, std::appmcp::APPMCP_MSG_INVOKE, &req.to_bytes()).is_err() {
                                plan.steps[step_idx].status = std::companion::StepStatus::Failed;
                                plan.status = std::companion::PlanStatus::Failed;
                                all_succeeded = false;
                                break;
                            }

                            let mut wait_rx = [0u8; 128];
                            // WHY this answer buffer is built once for the whole
                            // wait rather than per message: a tool invocation is
                            // in flight, so a refusal has to be assemblable
                            // without an allocation while the step waits.
                            let mut wait_tx = [0u8; 1024];
                            let mut step_ok = false;
                            for _ in 0..20 {
                                if !bound_user_unlocked(state.user_id) {
                                    invalidate_agent_session(state, tool_registry);
                                    plan.cancel();
                                    all_succeeded = false;
                                    break;
                                }
                                if let Ok((sender, msg_type, rlen)) = std::ipc::receive_any(&mut wait_rx) {
                                    if sender == target_tid && msg_type == std::appmcp::APPMCP_MSG_RESPONSE && rlen >= 8 {
                                        if let Some(resp) = std::appmcp::AppMcpResponse::from_bytes(&wait_rx[..rlen]) {
                                            if resp.token == token && resp.tool_id == tool_id {
                                                if resp.status == std::appmcp::APPMCP_STATUS_SUCCESS {
                                                    step_ok = true;
                                                }
                                                break;
                                            }
                                        }
                                    } else if is_authorized_agent_admin(sender) {
                                        if msg_type == std::ai::MSG_TYPE_AGENT_PLAN && rlen >= 1 && wait_rx[0] == 3 {
                                            plan.cancel();
                                            all_succeeded = false;
                                            break;
                                        } else if msg_type == std::ai::MSG_TYPE_COMPANION_QUERY && rlen >= 1 && wait_rx[0] == 1 {
                                            state.set_locked(true);
                                            plan.cancel();
                                            all_succeeded = false;
                                            break;
                                        }
                                        // WHY everything else this wait consumed
                                        // is answered: the receive above took the
                                        // caller's message out of the kernel's
                                        // mailbox, and the mailbox is a queue, so
                                        // a message that falls out of neither
                                        // branch is a caller waiting on a reply
                                        // that was never sent.
                                        refuse_unserved_ipc(
                                            sender,
                                            msg_type,
                                            AGENT_ACK_UNAVAILABLE,
                                            AGENT_STEP_RUNNING_REFUSAL,
                                            &mut wait_tx,
                                        );
                                    } else {
                                        // WHY an unauthorized sender is refused
                                        // outright: its message was consumed too,
                                        // and answering silence leaves that caller
                                        // waiting for a refusal it never hears.
                                        refuse_unserved_ipc(
                                            sender,
                                            msg_type,
                                            AGENT_ACK_UNAUTHORIZED,
                                            UNAUTHORIZED_CALLER_REFUSAL,
                                            &mut wait_tx,
                                        );
                                    }
                                }
                                std::yield_now();
                            }

                            if plan.status == std::companion::PlanStatus::Cancelled {
                                break;
                            }
                            if step_ok {
                                plan.steps[step_idx].status = std::companion::StepStatus::Succeeded;
                                state.record_tool_result(tool_id, true, 0);
                                plan.current_step += 1;
                            } else {
                                plan.steps[step_idx].status = std::companion::StepStatus::Failed;
                                state.record_tool_result(tool_id, false, -1);
                                plan.status = std::companion::PlanStatus::Failed;
                                all_succeeded = false;
                                break;
                            }
                        }

                        if all_succeeded && plan.current_step >= plan.step_count {
                            plan.status = std::companion::PlanStatus::Completed;
                        } else if plan.status != std::companion::PlanStatus::Cancelled {
                            plan.status = std::companion::PlanStatus::Failed;
                        }
                        // Invalidate plan generation so any late/queued message for this plan cannot be re-executed
                        state.generation = state.generation.saturating_add(1);
                        tool_registry.clear_invocation_grants();
                        let status_byte = plan.status as u8;
                        if state.is_locked || !bound_user_unlocked(state.user_id) {
                            for step in &mut plan.steps {
                                std::companion::secure_zero(&mut step.args);
                                step.args_len = 0;
                            }
                            invalidate_agent_session(state, tool_registry);
                            emit_agent_ack(sender_task_id, msg_type, 4, b"DEVICE_LOCKED", tx_buf);
                        } else {
                            state.active_plan = Some(plan);
                            emit_agent_ack(sender_task_id, msg_type, 0, &[status_byte], tx_buf);
                        }
                }
                3 => {
                    if payload.len() < 9 {
                        emit_agent_ack(sender_task_id, msg_type, 5, b"MISSING_PLAN_ID", tx_buf);
                        return;
                    }
                    if payload.len() < 17 {
                        emit_agent_ack(sender_task_id, msg_type, 5, b"INCOMPLETE_CANCEL_PAYLOAD", tx_buf);
                        return;
                    }
                    let req_plan_id = u64::from_le_bytes([
                        payload[1], payload[2], payload[3], payload[4],
                        payload[5], payload[6], payload[7], payload[8],
                    ]);
                    let req_plan_gen = u64::from_le_bytes([
                        payload[9], payload[10], payload[11], payload[12],
                        payload[13], payload[14], payload[15], payload[16],
                    ]);

                    let active_plan = match state.active_plan.as_mut() {
                        Some(p) => p,
                        None => {
                            emit_agent_ack(sender_task_id, msg_type, 1, b"NO_PLAN", tx_buf);
                            return;
                        }
                    };

                    if req_plan_id != active_plan.id {
                        emit_agent_ack(sender_task_id, msg_type, 2, b"PLAN_ID_MISMATCH", tx_buf);
                        return;
                    }

                    if req_plan_gen != state.generation || req_plan_gen != active_plan.generation {
                        emit_agent_ack(sender_task_id, msg_type, 7, b"STALE_PLAN_GENERATION", tx_buf);
                        return;
                    }

                    state.generation = state.generation.saturating_add(1);
                    tool_registry.clear_invocation_grants();
                    active_plan.cancel();
                    emit_agent_ack(sender_task_id, msg_type, 0, &[active_plan.status as u8], tx_buf);
                }
                4 => {
                    if let Some(ref plan) = state.active_plan {
                        emit_agent_ack(sender_task_id, msg_type, 0, &[plan.status as u8], tx_buf);
                    } else {
                        emit_agent_ack(sender_task_id, msg_type, 0, &[std::companion::PlanStatus::Completed as u8], tx_buf);
                    }
                }
                _ => {
                    emit_agent_ack(sender_task_id, msg_type, 1, b"UNKNOWN_PLAN_OP", tx_buf);
                }
            }
        }
        std::ai::MSG_TYPE_TOOL_EXEC => {
            if !is_authorized_agent_admin(sender_task_id) {
                emit_agent_ack(sender_task_id, msg_type, 3, b"UNAUTHORIZED_CALLER", tx_buf);
                return;
            }
            if state.is_locked {
                emit_agent_ack(sender_task_id, msg_type, 4, b"DEVICE_LOCKED", tx_buf);
                return;
            }
            if payload.len() < 4 {
                emit_agent_ack(sender_task_id, msg_type, 1, b"INVALID_TOOL_PAYLOAD", tx_buf);
                return;
            }
            let tool_id = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
            let desc = match tool_registry.find_by_id(tool_id) {
                Some(d) => *d,
                None => {
                    emit_agent_ack(sender_task_id, msg_type, 2, b"TOOL_NOT_FOUND", tx_buf);
                    return;
                }
            };

            if desc.consent_class == std::appmcp::ToolConsentClass::NeverAllow {
                state.record_tool_result(tool_id, false, -1);
                emit_agent_ack(sender_task_id, msg_type, 3, b"TOOL_DENIED_BY_POLICY", tx_buf);
                return;
            }

            let tool_args = if payload.len() > 4 { &payload[4..] } else { b"" };
            if tool_args.len() > std::appmcp::APPMCP_INLINE_ARGUMENT_BYTES {
                emit_agent_ack(sender_task_id, msg_type, 1, b"ARGUMENTS_TOO_LARGE", tx_buf);
                return;
            }
            let args_digest = std::crypto::Sha256::digest(tool_args);
            let ticks = match std::get_ticks() {
                Ok(ticks) => ticks,
                Err(_) => {
                    emit_agent_ack(sender_task_id, msg_type, 6, b"CONSENT_CLOCK_UNAVAILABLE", tx_buf);
                    return;
                }
            };

            if desc.consent_class == std::appmcp::ToolConsentClass::AlwaysAsk {
                // Cryptographic binding: only an exact match on user, tool, generations,
                // and SHA-256 argument digest authorizes execution. No CRC32 fallback!
                if !tool_registry.consume_exact_invocation(
                    tool_id,
                    state.user_id,
                    0,
                    state.generation,
                    desc.generation,
                    &args_digest,
                    ticks,
                ) {
                    state.record_tool_result(tool_id, false, -6);
                    emit_agent_ack(sender_task_id, msg_type, 6, b"CONSENT_REQUIRED", tx_buf);
                    return;
                }
            } else if desc.consent_class == std::appmcp::ToolConsentClass::AllowOnce {
                if !tool_registry.consume_consent(tool_id) {
                    state.record_tool_result(tool_id, false, -6);
                    emit_agent_ack(sender_task_id, msg_type, 6, b"CONSENT_REQUIRED", tx_buf);
                    return;
                }
            }

            let cap_type = if desc.required_cap_type != 0 { desc.required_cap_type } else { std::appmcp::TOOL_CAP_TYPE };
            let cap_handle = match std::capability_handle(cap_type, std::appmcp::TOOL_CAP_OBJECT) {
                Ok(h) => h,
                Err(_) => {
                    state.record_tool_result(tool_id, false, -5);
                    emit_agent_ack(sender_task_id, msg_type, 4, b"CAPABILITY_NOT_HELD", tx_buf);
                    return;
                }
            };
            if desc.required_cap_type != 0 && desc.required_cap_type != std::appmcp::TOOL_CAP_TYPE {
                let has_cap = std::cap_lookup(desc.required_cap_type, 0).is_ok();
                if !has_cap {
                    state.record_tool_result(tool_id, false, -2);
                    emit_agent_ack(sender_task_id, msg_type, 4, b"CAPABILITY_NOT_HELD", tx_buf);
                    return;
                }
            }

            let pkg_str = desc.package_id_str();
            let target_task_id = match std::app_launch(pkg_str) {
                Ok(tid) => tid,
                Err(_) => {
                    state.record_tool_result(tool_id, false, -3);
                    emit_agent_ack(sender_task_id, msg_type, 5, b"APP_LAUNCH_FAILED", tx_buf);
                    return;
                }
            };

            if !bound_user_unlocked(state.user_id) {
                invalidate_agent_session(state, tool_registry);
                emit_agent_ack(sender_task_id, msg_type, 4, b"DEVICE_LOCKED", tx_buf);
                return;
            }
            let Some(token) = next_tool_token() else {
                emit_agent_ack(sender_task_id, msg_type, 8, b"TOOL_TOKEN_EXHAUSTED", tx_buf);
                return;
            };
            let Ok(req) = std::appmcp::AppMcpRequest::new(cap_handle, tool_id, token)
                .try_with_inline_payload(tool_args)
            else {
                emit_agent_ack(sender_task_id, msg_type, 1, b"ARGUMENTS_TOO_LARGE", tx_buf);
                return;
            };
            let req_bytes = req.to_bytes();

            if std::ipc_send(target_task_id, std::appmcp::APPMCP_MSG_INVOKE, &req_bytes).is_err() {
                state.record_tool_result(tool_id, false, -4);
                emit_agent_ack(sender_task_id, msg_type, 6, b"IPC_SEND_FAILED", tx_buf);
                return;
            }

            let mut app_rx_buf = [0u8; 128];
            let mut success = false;
            let mut resp_payload_len = 0usize;
            let mut resp_payload = [0u8; 64];
            let mut wait_tx = [0u8; 1024];

            let start_tick = std::get_ticks().unwrap_or(0);
            for _ in 0..20 {
                if !bound_user_unlocked(state.user_id) {
                    invalidate_agent_session(state, tool_registry);
                    break;
                }
                if let Ok((sender, resp_msg, len)) = std::ipc::receive_any(&mut app_rx_buf) {
                    if sender == target_task_id && resp_msg == std::appmcp::APPMCP_MSG_RESPONSE {
                        if let Some(resp) = std::appmcp::AppMcpResponse::from_bytes(&app_rx_buf[..len]) {
                            if resp.token == token && resp.tool_id == tool_id {
                                if resp.status == std::appmcp::APPMCP_STATUS_SUCCESS {
                                    success = true;
                                    let p = resp.payload();
                                    resp_payload_len = p.len().min(64);
                                    resp_payload[..resp_payload_len].copy_from_slice(&p[..resp_payload_len]);
                                }
                                break;
                            }
                        }
                    } else if is_authorized_agent_admin(sender) {
                        // WHY everything else this wait consumed is answered:
                        // the receive above took the caller's message out of
                        // the kernel's mailbox, and the mailbox is a queue, so
                        // a message that falls out of neither branch is a
                        // caller waiting on a reply that was never sent. A
                        // tool step is in flight, so the request cannot be
                        // executed now -- refusing it keeps the single request
                        // at a time rule and tells the caller why.
                        refuse_unserved_ipc(
                            sender,
                            resp_msg,
                            AGENT_ACK_UNAVAILABLE,
                            AGENT_STEP_RUNNING_REFUSAL,
                            &mut wait_tx,
                        );
                    } else {
                        // WHY an unauthorized sender is refused outright: its
                        // message was consumed too, and answering silence
                        // leaves that caller waiting for a refusal it never
                        // hears.
                        refuse_unserved_ipc(
                            sender,
                            resp_msg,
                            AGENT_ACK_UNAUTHORIZED,
                            UNAUTHORIZED_CALLER_REFUSAL,
                            &mut wait_tx,
                        );
                    }
                }
                std::yield_now();
            }

            let end_tick = std::get_ticks().unwrap_or(start_tick);
            let latency_ticks = end_tick.saturating_sub(start_tick) as i32;

            if state.is_locked || !bound_user_unlocked(state.user_id) {
                invalidate_agent_session(state, tool_registry);
                std::companion::secure_zero(&mut app_rx_buf);
                std::companion::secure_zero(&mut resp_payload);
                emit_agent_ack(sender_task_id, msg_type, 4, b"DEVICE_LOCKED", tx_buf);
                return;
            }
            state.record_tool_result(tool_id, success, latency_ticks);
            if success {
                let out_data = if resp_payload_len > 0 { &resp_payload[..resp_payload_len] } else { b"TOOL_SUCCESS" };
                emit_agent_ack(sender_task_id, msg_type, 0, out_data, tx_buf);
            } else {
                emit_agent_ack(sender_task_id, msg_type, 7, b"TOOL_EXECUTION_FAILED", tx_buf);
            }
        }
        _ => {
            emit_agent_ack(sender_task_id, msg_type, 0xFF, b"UNSUPPORTED_MSG", tx_buf);
        }
    }
}

fn emit_agent_ack(
    sender_task_id: u64,
    msg_type: u32,
    status: u32,
    data: &[u8],
    tx_buf: &mut [u8; 1024],
) {
    let resp = std::ai::AiInferenceResponse {
        status,
        output_dim: data.len() as u32,
        latency_micros: 0,
        output_offset: core::mem::size_of::<std::ai::AiInferenceResponse>() as u64,
    };
    let hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
    let resp_bytes = unsafe {
        core::slice::from_raw_parts(&resp as *const _ as *const u8, hdr_len)
    };
    tx_buf[..hdr_len].copy_from_slice(resp_bytes);
    let total = hdr_len + data.len();
    if total <= std::IPC_MAX_PAYLOAD {
        tx_buf[hdr_len..total].copy_from_slice(data);
        if sender_task_id != 0 {
            let _ = std::ipc_send(sender_task_id, msg_type, &tx_buf[..total]);
        }
    } else {
        // WHY the oversized frame is not sent: the mailbox carries 64 bytes
        // and refuses a longer payload outright, so a frame claiming more
        // than that would be dropped by the transport and the caller would
        // wait for a result that never arrived -- the silence this platform
        // exists to end. The cut is named here instead: the caller is told
        // the tool answered and how many bytes of its answer did not go,
        // and the status in the same frame stays the tool's own.
        let mut digits = [0u8; 12];
        let mut value = data.len() as u64;
        let mut index = digits.len();
        loop {
            index -= 1;
            digits[index] = b'0' + (value % 10) as u8;
            if value == 0 {
                break;
            }
            value /= 10;
        }
        let text = core::str::from_utf8(&digits[index..]).unwrap_or("0");
        let marker = alloc::format!("[result cut: {text} bytes not sent]");
        let marker = marker.as_bytes();
        let marker_len = marker.len().min(std::IPC_MAX_PAYLOAD - hdr_len);
        tx_buf[hdr_len..hdr_len + marker_len].copy_from_slice(&marker[..marker_len]);
        let _ = std::log("[agentd] a tool result did not fit the mailbox; the caller was told it was cut.");
        if sender_task_id != 0 {
            let _ = std::ipc_send(
                sender_task_id,
                msg_type,
                &tx_buf[..hdr_len + marker_len],
            );
        }
    }
}

/// Dedicated Keystore Service Daemon execution path (`keystored`).
///
/// Designated for opaque cryptographic key derivation, AEAD encryption/decryption,
/// HMAC signing/verification, and secure lifecycle custody.
pub fn run_keystore() -> ! {
    let _ = std::log("[keystored] userspace Keystore & Key Custody daemon online.");
    let timer_slot = std::cap_lookup(std::cap_type::TIMER_TICK_READ, 0).ok();
    let ipc_slot = std::cap_lookup(std::cap_type::IPC_RECEIVE, 0).ok();
    let has_epoll = std::cap_lookup(std::cap_type::EVENT_POLL, 0).is_ok();
    let mut last_tick = 0u64;

    let secret_root = std::companion::load_or_generate_device_secret().ok();
    if secret_root.is_some() {
        let _ = std::log("[keystored] device secret root in custody via emulated software trust root (not physical secure element).");
    } else {
        let _ = std::log("[keystored] device secret root unavailable; key derivation disabled.");
    }
    let mut table = std::keystore::KeystoreTable::<64>::new();
    let mut rx_buf = [0u8; std::IPC_MAX_PAYLOAD];
    let mut tx_buf = [0u8; std::keystore::KEYSTORE_FRAME_LIMIT];
    let mut assemblies: [std::keystore::KeystoreAssembly; 4] =
        core::array::from_fn(|_| std::keystore::KeystoreAssembly::new());

    loop {
        let _ = std::service_heartbeat(std::ai::SERVICE_KEYSTORE);

        if ipc_slot.is_some() {
            while let Ok((sender, msg_type, len)) = std::ipc::receive_any(&mut rx_buf) {
                if sender != 0 && len > 0 {
                    if msg_type == std::keystore::SERVICE_KEYSTORE_FRAME_MSG {
                        if let (Some(frame), Ok(now)) = (
                            std::keystore::KeystoreFrame::parse(&rx_buf[..len]),
                            std::get_ticks(),
                        ) {
                            for slot in assemblies.iter_mut() { slot.expire(now); }
                            let index = assemblies.iter().position(|slot| slot.owns(sender))
                                .or_else(|| assemblies.iter().position(|slot| slot.is_empty()));
                            if let Some(index) = index {
                                let slot = &mut assemblies[index];
                                match slot.push(sender, frame, now) {
                                    Ok(true) => {
                                        if let Some((transaction, request)) = slot.completed() {
                                            handle_keystore_ipc(
                                                &mut table, &secret_root, sender, request,
                                                &mut tx_buf, Some(transaction),
                                            );
                                        }
                                        slot.clear();
                                    }
                                    Ok(false) => {}
                                    Err(_) => {
                                        if slot.owns(sender) { slot.clear(); }
                                    }
                                }
                            }
                        }
                    } else if msg_type == std::keystore::SERVICE_KEYSTORE_MSG {
                        handle_keystore_ipc(
                            &mut table, &secret_root, sender, &rx_buf[..len],
                            &mut tx_buf, None,
                        );
                    }
                }
                std::companion::secure_zero(&mut rx_buf);
                std::companion::secure_zero(&mut tx_buf);
            }
        }
        if let Ok(now) = std::get_ticks() {
            for slot in assemblies.iter_mut() { slot.expire(now); }
        }

        let now = timer_slot.and_then(|_| std::get_ticks().ok()).unwrap_or(last_tick);
        if now.saturating_sub(last_tick) >= 1000 || last_tick == 0 {
            last_tick = now;
        }

        if has_epoll {
            let _ = std::event_poll(std::EVENT_IPC_MSG | std::EVENT_TIMER_TICK, 50);
        } else {
            std::yield_now();
        }
    }
}

/// Enforces kernel-authenticated keystore domain and rights authorization policy.
pub fn authorize_keystore_derive_policy(
    caller_identity: &std::TaskIdentityInfo,
    sender: u64,
    domain: u32,
    rights: u32,
) -> Result<(), std::keystore::KeystoreError> {
    // 1. DOMAIN_DEVICE_ROOT must never be directly derivable by callers over IPC
    if domain == std::keystore::DOMAIN_DEVICE_ROOT {
        return Err(std::keystore::KeystoreError::UnauthorizedDomain);
    }

    // 2. Validate requested rights: must be non-zero and within RIGHT_ALL
    if rights == 0 || (rights & !std::keystore::RIGHT_ALL) != 0 {
        return Err(std::keystore::KeystoreError::InvalidRights);
    }

    // 3. Domain authorization policy:
    match domain {
        std::keystore::DOMAIN_SEMANTIC_SEARCH => {
            // Must be authenticated searchd service
            let is_searchd = (caller_identity.is_system != 0 && (caller_identity.task_name() == "searchd" || caller_identity.package_name() == "searchd"))
                || std::service_peer_matches(std::ai::SERVICE_SEARCH, sender);
            if !is_searchd {
                return Err(std::keystore::KeystoreError::UnauthorizedDomain);
            }
        }
        std::keystore::DOMAIN_COMPANION => {
            // Must be authenticated agentd service
            let is_agentd = (caller_identity.is_system != 0 && (caller_identity.task_name() == "agentd" || caller_identity.package_name() == "agentd"))
                || std::service_peer_matches(std::ai::SERVICE_AGENT, sender);
            if !is_agentd {
                return Err(std::keystore::KeystoreError::UnauthorizedDomain);
            }
        }
        std::keystore::DOMAIN_CONVERSATION_HISTORY => {
            // Must be authenticated agentd or conversation service
            let is_conv = (caller_identity.is_system != 0 && (caller_identity.task_name() == "agentd" || caller_identity.task_name() == "conversation"))
                || std::service_peer_matches(std::ai::SERVICE_AGENT, sender);
            if !is_conv {
                return Err(std::keystore::KeystoreError::UnauthorizedDomain);
            }
        }
        std::keystore::DOMAIN_APP_STORAGE => {
            // Ordinary applications may only derive their own application storage domain
            // Rights for ordinary apps in app storage are limited to encrypt/decrypt
            if caller_identity.is_system == 0 {
                let allowed = std::keystore::RIGHT_ENCRYPT | std::keystore::RIGHT_DECRYPT;
                if (rights & !allowed) != 0 {
                    return Err(std::keystore::KeystoreError::InvalidRights);
                }
            }
        }
        _ => {
            return Err(std::keystore::KeystoreError::UnauthorizedDomain);
        }
    }

    Ok(())
}

/// Sends a keystore reply and names the failure when it cannot be delivered.
///
/// WHY the failure is named: a request that is answered with silence looks
/// identical to a caller that never asked, so the only way to tell a
/// refused reply from a lost one is to say which one happened.
fn keystore_reply(sender: u64, payload: &[u8]) {
    if let Err(code) = std::ipc_send(sender, std::keystore::SERVICE_KEYSTORE_MSG, payload) {
        let reason = match code {
            -1 => "[keystored] a reply was refused: the caller holds no authority to receive it.",
            -3 => "[keystored] a reply was refused: the message shape was not accepted.",
            -5 => "[keystored] a reply was refused: the caller's mailbox is full.",
            -6 => "[keystored] a reply was refused: the caller's task is not known to the platform.",
            -30 => "[keystored] a reply was refused: the caller is not ready to receive one.",
            _ => "[keystored] a reply was refused: the kernel did not accept the message.",
        };
        let _ = std::log(reason);
    }
}

fn handle_keystore_ipc<const N: usize>(
    table: &mut std::keystore::KeystoreTable<N>,
    secret_root: &Option<[u8; 32]>,
    sender: u64,
    req: &[u8],
    tx_buf: &mut [u8; 2048],
    transaction: Option<u32>,
) {
    let reply = |payload: &[u8]| {
        if let Some(transaction) = transaction {
            if std::keystore::send_keystore_frames(sender, transaction, payload).is_err() {
                let _ = std::log("[keystored] framed response delivery failed");
            }
        } else {
            keystore_reply(sender, payload);
        }
    };
    if req.is_empty() {
        return;
    }
    let opcode = req[0];

    // Authenticate sender identity through the kernel (Syscall 167 TaskIdentityQuery)
    // Never trust payload strings or infer caller identity from ambient state!
    let caller_identity = match std::task_identity_query(sender) {
        Ok(id) => id,
        Err(_) => {
            reply(&[0xFF, 0x10]);
            return;
        }
    };

    let caller_uid = if caller_identity.is_system != 0 {
        let active = std::user_get_current();
        if active > 0 { active } else { caller_identity.user_id }
    } else {
        caller_identity.user_id
    };

    if caller_uid == 0 && caller_identity.is_system == 0 {
        reply(&[0xFF, 0x11]);
        return;
    }

    match opcode {
        std::keystore::KEYSTORE_OP_DERIVE => {
            if req.len() < 10 {
                reply(&[0xFF, 1]);
                return;
            }
            let domain = u32::from_le_bytes([req[1], req[2], req[3], req[4]]);
            let rights = u32::from_le_bytes([req[5], req[6], req[7], req[8]]);
            let label_len = req[9] as usize;
            if label_len > 54 || req.len() != 10 + label_len {
                reply(&[0xFF, 2]);
                return;
            }
            let label = &req[10..10 + label_len];

            // Explicit authenticated domain and rights authorization policy check
            if let Err(e) = authorize_keystore_derive_policy(&caller_identity, sender, domain, rights) {
                let err_code = match e {
                    std::keystore::KeystoreError::UnauthorizedDomain => 0x20,
                    std::keystore::KeystoreError::InvalidRights => 0x21,
                    _ => 0x22,
                };
                reply(&[0xFF, err_code]);
                return;
            }

            let root = match secret_root {
                Some(r) => r,
                None => {
                    reply(&[0xFF, 3]);
                    return;
                }
            };

            let pkg_id_bytes = caller_identity.package_name().as_bytes();
            match table.derive_key_with_principal(caller_uid, sender, domain, caller_identity.principal_id, pkg_id_bytes, label, rights, root) {
                Ok(handle) => {
                    let mut resp = [0u8; 13];
                    resp[0] = 0x00;
                    resp[1..13].copy_from_slice(&handle.to_bytes());
                    reply(&resp);
                }
                Err(_) => {
                    reply(&[0xFF, 4]);
                }
            }
        }
        std::keystore::KEYSTORE_OP_ENCRYPT => {
            if req.len() < 29 {
                reply(&[0xFF, 1]);
                return;
            }
            let handle = match std::keystore::KeyHandle::from_bytes(&req[1..13]) {
                Some(h) => h,
                None => {
                    reply(&[0xFF, 2]);
                    return;
                }
            };
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&req[13..25]);
            let aad_len = u16::from_le_bytes([req[25], req[26]]) as usize;
            let plain_len = u16::from_le_bytes([req[27], req[28]]) as usize;
            if aad_len > 256 || plain_len > 1024 || req.len() != 29 + aad_len + plain_len {
                reply(&[0xFF, 3]);
                return;
            }
            let aad = &req[29..29 + aad_len];
            let plain = &req[29 + aad_len..29 + aad_len + plain_len];

            if 17 + plain_len > tx_buf.len() {
                reply(&[0xFF, 4]);
                return;
            }

            match table.encrypt(
                handle,
                caller_uid,
                sender,
                &nonce,
                aad,
                plain,
                &mut tx_buf[17..17 + plain_len],
            ) {
                Ok(tag) => {
                    tx_buf[0] = 0x00;
                    tx_buf[1..17].copy_from_slice(&tag);
                    reply(&tx_buf[..17 + plain_len],
                    );
                }
                Err(_) => {
                    reply(&[0xFF, 5]);
                }
            }
        }
        std::keystore::KEYSTORE_OP_DECRYPT => {
            if req.len() < 45 {
                reply(&[0xFF, 1]);
                return;
            }
            let handle = match std::keystore::KeyHandle::from_bytes(&req[1..13]) {
                Some(h) => h,
                None => {
                    reply(&[0xFF, 2]);
                    return;
                }
            };
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&req[13..25]);
            let mut tag = [0u8; 16];
            tag.copy_from_slice(&req[25..41]);
            let aad_len = u16::from_le_bytes([req[41], req[42]]) as usize;
            let ct_len = u16::from_le_bytes([req[43], req[44]]) as usize;
            if aad_len > 256 || ct_len > 1024 || req.len() != 45 + aad_len + ct_len {
                reply(&[0xFF, 3]);
                return;
            }
            let aad = &req[45..45 + aad_len];
            let ct = &req[45 + aad_len..45 + aad_len + ct_len];

            if 1 + ct_len > tx_buf.len() {
                reply(&[0xFF, 4]);
                return;
            }

            match table.decrypt(
                handle,
                caller_uid,
                sender,
                &nonce,
                aad,
                ct,
                &tag,
                &mut tx_buf[1..1 + ct_len],
            ) {
                Ok(()) => {
                    tx_buf[0] = 0x00;
                    reply(&tx_buf[..1 + ct_len],
                    );
                }
                Err(_) => {
                    reply(&[0xFF, 5]);
                }
            }
        }
        std::keystore::KEYSTORE_OP_SIGN => {
            if req.len() < 13 {
                reply(&[0xFF, 1]);
                return;
            }
            let handle = match std::keystore::KeyHandle::from_bytes(&req[1..13]) {
                Some(h) => h,
                None => {
                    reply(&[0xFF, 2]);
                    return;
                }
            };
            let msg = &req[13..];
            match table.sign(handle, caller_uid, sender, msg) {
                Ok(sig) => {
                    let mut resp = [0u8; 33];
                    resp[0] = 0x00;
                    resp[1..33].copy_from_slice(&sig);
                    reply(&resp);
                }
                Err(_) => {
                    reply(&[0xFF, 3]);
                }
            }
        }
        std::keystore::KEYSTORE_OP_VERIFY => {
            if req.len() < 45 {
                reply(&[0xFF, 1]);
                return;
            }
            let handle = match std::keystore::KeyHandle::from_bytes(&req[1..13]) {
                Some(h) => h,
                None => {
                    reply(&[0xFF, 2]);
                    return;
                }
            };
            let mut tag = [0u8; 32];
            tag.copy_from_slice(&req[13..45]);
            let msg = &req[45..];
            match table.verify(handle, caller_uid, sender, msg, &tag) {
                Ok(valid) => {
                    let resp = [0x00, if valid { 1 } else { 0 }];
                    reply(&resp);
                }
                Err(_) => {
                    reply(&[0xFF, 3]);
                }
            }
        }
        std::keystore::KEYSTORE_OP_DESTROY => {
            if req.len() < 13 {
                reply(&[0xFF, 1]);
                return;
            }
            let handle = match std::keystore::KeyHandle::from_bytes(&req[1..13]) {
                Some(h) => h,
                None => {
                    reply(&[0xFF, 2]);
                    return;
                }
            };
            match table.destroy_key(handle, caller_uid, sender) {
                Ok(()) => {
                    reply(&[0x00]);
                }
                Err(_) => {
                    reply(&[0xFF, 3]);
                }
            }
        }
        std::keystore::KEYSTORE_OP_DERIVE_SERVICE_KEY => {
            // Opaque Key Custody Policy: Raw master or derived cryptographic keys
            // must NEVER leave keystored into any userspace process. All callers
            // (including system services) must interact exclusively via opaque KeyHandles.
            reply(&[0xFF, 0x12]);
        }
        _ => {
            reply(&[0xFF, 0xEE]);
        }
    }
}

/// AI & Embedding inference service daemon execution path (`aid`).
///
/// Designated as service id 12 (`SERVICE_INFERENCE`) in the system service ABI.
/// Handles on-device embedding queries and vector similarity calculation requests.
/// Respects the Platform Truth Contract: if physical model weights in `/system/models`
/// or NPU acceleration are absent, reports unavailable honestly over IPC.
pub fn run_ai() -> ! {
    let _ = std::log("[aid] userspace AI inference daemon online.");
    set_liveness_service_id(std::ai::SERVICE_INFERENCE);
    let timer_slot = std::cap_lookup(std::cap_type::TIMER_TICK_READ, 0).ok();
    let ipc_slot = std::cap_lookup(std::cap_type::IPC_RECEIVE, 0).ok();
    let has_epoll = std::cap_lookup(std::cap_type::EVENT_POLL, 0).is_ok();
    let mut last_tick = 0u64;

    // Authoritative BrokerLedger initialization from real system telemetry
    if let Ok(telemetry) = std::memory_telemetry() {
        let reserve = backend::foreground_ram_reserve(telemetry.total_bytes);
        *BROKER_LEDGER.lock() = Some(backend::BrokerLedger::new(
            telemetry.free_bytes,
            0,
            reserve,
        ));
        let _ = std::log("[aid] authoritative BrokerLedger initialized from system memory telemetry.");
    }

    // WHY the trust registry is restored here and not on the first request:
    // the first answer must already agree with the device's durable records.
    // A listing taken before a restore reports a model installed -- which the
    // kernel's durable publications say -- while the run gate would still
    // refuse it, and the surface would contradict the gate in every boot until
    // the person re-made the decision. Every restored decision is re-validated
    // against the device before it is admitted (see `restore_model_trust`), so
    // a model whose bytes changed or went missing refuses exactly as an
    // untrusted model does.
    restore_model_trust();

    // Probe storage for real physical GGUF model weights on startup.
    //
    // WHY only the header probe runs here: a probe reads the file's first
    // bytes, while an identity or tensor walk pulls the whole metadata through
    // 512-byte positioned reads -- tens of thousands of syscalls for a
    // model-sized file. Nothing model-sized may run before this service answers
    // IPC, so the walks are left to the first request that needs them, and the
    // identity claim is made there from the file's own `general.architecture`.
    // A path in the candidate list is not a model identity: the install flow
    // writes any offered file to the same local slot.
    let mut probed_models = gguf::probe_all_models();
    if probed_models.embedding.is_some() {
        let _ = std::log("[aid] embedding weights file present; its declared identity is read from its metadata on first use.");
    } else {
        let _ = std::log("[aid] no embedding weights file found; lexical baseline active.");
    }
    if probed_models.generative.is_some() {
        let _ = std::log("[aid] GGUF header found in a generative model slot; identity and execution are checked on request.");
    } else {
        let _ = std::log("[aid] physical generative model weights absent; generative queries will report unavailable honestly.");
    }

    // Stack-allocated scratch buffer for non-allocating IPC reception (zero heap allocation)
    let mut rx_buf = [0u8; 1024];
    let mut tx_buf = [0u8; 1024];

    loop {
        let _ = std::service_heartbeat(std::ai::SERVICE_INFERENCE);
        {
            let active_uid = std::user_get_current();
            let lock_state = std::user_get_lock_state(active_uid).ok();
            observe_auth_state_snapshot(active_uid, lock_state);
            prune_exited_kv_cache_owner();
        }

        // WHY the probe is re-run here: an install puts a file in the namespace
        // this probe reads, and a probe only taken at startup keeps answering
        // "no weights" about a model the service itself just installed.
        if MODEL_NAMESPACE_CHANGED.swap(false, core::sync::atomic::Ordering::Relaxed) {
            GENERATIVE_STREAMED_READY.store(false, core::sync::atomic::Ordering::SeqCst);
            invalidate_resident_model_cache();
            probed_models = gguf::probe_all_models();
            let _ = std::log("[aid] re-probed the model namespace after an install.");
            // WHY what the re-probe found is stated: the startup probe says
            // whether it found weights, and a re-probe that did not say so left
            // a reader with a namespace that had changed and no account of what
            // it now holds. The answer decides whether the next request can be
            // served from a file at all.
            if probed_models.embedding.is_some() {
                let _ = std::log("[aid] embedding weights file present after the re-probe.");
            } else {
                let _ = std::log("[aid] no embedding weights file found after the re-probe; lexical baseline active.");
            }
        }

        // Drain any deferred IPC messages in strict FIFO order
        while let Some(deferred) = pop_deferred_ipc() {
            let _ = std::log("[aid] processing deferred IPC message from FIFO queue");
            handle_ipc_inference_query(
                deferred.sender,
                deferred.msg_type,
                &deferred.payload[..deferred.len],
                &probed_models,
                &mut tx_buf,
            );
        }

        // Non-allocating IPC listener for AI inference and embedding status requests
        if let Some(_) = ipc_slot {
            if let Ok((sender_task_id, msg_type, len)) = std::ipc::receive_any(&mut rx_buf) {
                // WHY a model verb is answered even when it carries no bytes: a
                // listing names no model, so its payload is empty, and a
                // reader that dropped every empty message would drop the one
                // request that asks what the device holds. That is the same
                // predicate as in the shared decision function below it, so the
                // two cannot drift apart about which requests the device holds.
                if ipc_message_carries_a_request(len, msg_type) {
                    if sender_task_id == 0 {
                        let _ = std::log("[aid] rejected anonymous AI query: sender=0 violates authenticated identity requirement");
                        continue;
                    }
                    let _ = std::log("[aid] received inference / embedding query over IPC");
                    handle_ipc_inference_query(
                        sender_task_id,
                        msg_type,
                        &rx_buf[..len],
                        &probed_models,
                        &mut tx_buf,
                    );
                } else if sender_task_id != 0 {
                    // WHY the other zero-length case is answered and not
                    // dropped: the receive above already took the caller's
                    // request out of the kernel's mailbox, and the mailbox is a
                    // queue, so a message that falls out of neither branch is a
                    // caller waiting on a reply that was never sent. The
                    // dispatcher would refuse it too, so the loop answers with
                    // that refusal here.
                    let _ = std::log("[aid] a message with no request bytes arrived; it was answered as unanswered rather than dropped.");
                    refuse_unserved_ipc(
                        sender_task_id,
                        msg_type,
                        STATUS_UNAVAILABLE,
                        UNANSWERED_NO_REQUEST,
                        &mut tx_buf,
                    );
                }
            }
        }

        let now = timer_slot.and_then(|_| std::get_ticks().ok()).unwrap_or(last_tick);
        if now.saturating_sub(last_tick) >= 100 || last_tick == 0 {
            last_tick = now;
        }

        if has_epoll {
            let _ = std::event_poll(std::EVENT_IPC_MSG, 50);
        } else {
            std::yield_now();
        }
    }
}

/// Extracts prompt text from IPC payload, stripping header prefixes if present.
///
/// WHY the shape test is `generative_payload_is_header_shaped` and not a local
/// clause: this route's cut guard has to fire on exactly the payloads this parse
/// would have trusted, and the only way to keep the two clause sets from drifting
/// is for one of them to call the other.
fn extract_prompt_text(payload: &[u8]) -> &[u8] {
    if payload.len() >= 4 && (&payload[..4] == b"GENR" || &payload[..4] == b"GEN:") {
        return &payload[4..];
    }
    if payload.len() >= core::mem::size_of::<std::ai::AiInferenceRequest>() {
        let req = unsafe {
            core::ptr::read_unaligned(payload.as_ptr() as *const std::ai::AiInferenceRequest)
        };
        if generative_payload_is_header_shaped(&req) {
            let start = core::mem::size_of::<std::ai::AiInferenceRequest>();
            if req.input_len > 0 {
                let end = start + (req.input_len as usize).min(payload.len().saturating_sub(start));
                return &payload[start..end];
            } else if payload.len() > start {
                return &payload[start..];
            }
        }
    }
    payload
}

/// Emits an inference response with given status code and message payload with zero heap allocation.
///
/// WHY the header counts bytes and not tokens: every answer this service sends
/// reports the length of what it attached, and a reader can tell a whole answer
/// from a cut one only by comparing that number with what arrived.
fn emit_inference_response(
    sender_task_id: u64,
    status: u32,
    message: &[u8],
    tx_buf: &mut [u8; 1024],
) {
    emit_response_as(sender_task_id, status, MSG_TYPE_GENERATE, message, tx_buf);
}

/// The notice type under which a long answer to `msg_type` travels.
///
/// WHY the mapping is one function: the readers on the other end drain a notice
/// under the chunk type that belongs to the answer's own type, and a fallback
/// that guessed the notice type would hand a reader a frame it reads as the
/// answer's own bytes. The four families are the four the platform's readers
/// know; a type outside them has no channel reader, so its long answers have
/// only the inline form and the marked cut below.
fn chunk_notice_type_for(msg_type: u32) -> Option<u32> {
    match msg_type {
        MSG_TYPE_GENERATE | MSG_TYPE_GENERATE_ALT => Some(MSG_TYPE_GENERATE_CHUNK),
        MSG_TYPE_EMBED => Some(MSG_TYPE_EMBED_CHUNK),
        MSG_TYPE_INSTALL => Some(MSG_TYPE_INSTALL_CHUNK),
        MSG_TYPE_SEARCH => Some(MSG_TYPE_SEARCH_CHUNK),
        _ => None,
    }
}

/// What a caller is told when the reason it is owed does not fit the inline
/// mailbox and no answer channel could be claimed.
///
/// WHY the reason is replaced and not truncated: cutting the sentence at a byte
/// boundary would hand back a reason that stops mid-word with nothing saying so,
/// and a reader would take the fragment for the whole refusal. A reason this
/// service cannot carry whole is named as carried-whole-elsewhere-and-absent,
/// which is a true sentence about what happened. The status in the same header
/// still says what the refusal was, so the caller learns the request was refused
/// rather than waiting on a reply that never arrives.
///
/// WHY the sentence says the mailbox is what it exceeded and stops there: the
/// transport allows exactly two ways to reach a caller -- an inline frame of
/// sixty-four bytes, of which forty survive the header, or a channel with a
/// notice. When both are unavailable there is no third, and the caller's repair
/// is to read the console, not to change its request. Naming a reason the
/// caller cannot act on would be a third sentence about a fact it cannot reach.
/// The bytes after it are the marker and nothing else, so the header's count is
/// the count of the marker.
const UNANSWERED_REASON_CUT: &[u8] = b"[refusal cut: exceeds the mailbox]";

/// The sentence a caller gets when its cancellation of somebody else's
/// generation is refused. Kept as one constant so the two sites that emit it
/// cannot drift, and the tests can pin it without copying the literal.
const CANCELLATION_REJECTED_NOTICE: &[u8] =
    b"[Cancellation rejected: sender does not own active session]";

/// Sends a notice in the answer layout under a message type the reader chose.
///
/// WHY the type is a parameter: a reader that cannot tell an install report from
/// a model's words would paint "installed" as though the model said so.
///
/// WHY a frame the transport cannot carry is never attempted: an inline mailbox
/// message is 64 bytes (`interos_std::IPC_MAX_PAYLOAD`) and the platform refuses
/// a longer payload outright rather than sending it, so building a 74-byte frame
/// and calling send with the result discarded left a caller with no answer at
/// all -- the very silence the refusal existed to end. A reason that fits is sent
/// whole, exactly as before. A longer one travels the answer channel when the
/// message type has a channel reader, and only when there is no channel does the
/// caller receive the status plus a marker that names the reason as cut.
pub(crate) fn emit_response_as(
    sender_task_id: u64,
    status: u32,
    msg_type: u32,
    message: &[u8],
    tx_buf: &mut [u8; 1024],
) {
    // WHY the delivery is decided before a byte of the frame is written: the
    // frame in `tx_buf` is the frame this service hands to the transport, and a
    // frame left behind that describes bytes the transport could never carry is
    // a frame some later caller could send by mistake. Deciding first, and
    // writing once, is what makes the buffer hold what was actually delivered.
    let delivery = decide_reply_delivery(sender_task_id, msg_type, message.len());
    match delivery {
        ReplyDelivery::Inline => {
            write_reply_header(tx_buf, status, message.len() as u32);
            tx_buf[reply_header_len()..reply_header_len() + message.len()].copy_from_slice(message);
            if sender_task_id != 0 {
                let _ = std::ipc_send(sender_task_id, msg_type, &tx_buf[..reply_header_len() + message.len()]);
            }
        }
        ReplyDelivery::Channel { notice_type } => {
            // WHY the frame is not written with the reason here: the reason
            // travels on the answer channel, and the delivered artefact is the
            // 16-byte notice, not this buffer. Writing the reason into the
            // scratch and leaving it there would leave a frame whose header
            // claims an attached length the inline mailbox refuses -- the shape
            // a future caller could hand to `ipc_send` and drop on the floor.
            //
            // WHY the cut frame is written anyway: the same buffer is what a
            // caller with a channel that then failed is answered from, so the
            // one write serves both outcomes of the channel attempt. A partial
            // stream is reported by the notice's own `streamed_len`, never by
            // this frame.
            write_cut_reply(tx_buf, status);
            if sender_task_id != 0 {
                match claim_answer_channel(sender_task_id as u32) {
                    AnswerPipeClaim::Claimed(pipe_id) => stream_over_answer_channel(
                        pipe_id,
                        sender_task_id,
                        status,
                        notice_type,
                        message,
                    ),
                    AnswerPipeClaim::Busy => {
                        let _ = std::log("[aid] a refusal was longer than the inline mailbox and the answer channel still holds the caller's undrained answer; the caller was told the reason was cut.");
                        let _ = std::ipc_send(
                            sender_task_id,
                            msg_type,
                            &tx_buf[..reply_header_len() + UNANSWERED_REASON_CUT.len()],
                        );
                    }
                    AnswerPipeClaim::Unavailable => {
                        let _ = std::log("[aid] a refusal was longer than the inline mailbox and no answer channel could be claimed; the caller was told the reason was cut.");
                        let _ = std::ipc_send(
                            sender_task_id,
                            msg_type,
                            &tx_buf[..reply_header_len() + UNANSWERED_REASON_CUT.len()],
                        );
                    }
                }
            }
        }
        ReplyDelivery::Cut => {
            // No reader awaits a notice for this type, so the caller cannot be
            // handed the reason whole: the marked cut is what it receives, and
            // the status beside it still says the request was refused.
            write_cut_reply(tx_buf, status);
            if sender_task_id != 0 {
                let _ = std::ipc_send(
                    sender_task_id,
                    msg_type,
                    &tx_buf[..reply_header_len() + UNANSWERED_REASON_CUT.len()],
                );
            }
        }
    }
}

/// Decides how a reply is delivered from the reason's own length.
///
/// WHY the sender is not consulted: the decision is a property of the bytes and
/// the message type's readers, not of who asked. A test that wants the channel
/// outcome needs only a reason longer than the mailbox and a type whose reader
/// drains a notice -- exactly the shape the busy refusal has.
fn decide_reply_delivery(sender_task_id: u64, msg_type: u32, reason_len: usize) -> ReplyDelivery {
    let _ = sender_task_id;
    if reply_header_len() + reason_len <= std::IPC_MAX_PAYLOAD {
        return ReplyDelivery::Inline;
    }
    match chunk_notice_type_for(msg_type) {
        Some(notice_type) => ReplyDelivery::Channel { notice_type },
        // A type with no channel reader has only the inline route, and the
        // inline route cannot carry this reason whole, so the marked cut is what
        // the caller receives. The notice type here is never used to send a
        // notice -- `emit_response_as` writes the cut frame instead, because
        // there is no reader for a notice under this type to read.
        None => ReplyDelivery::Cut,
    }
}

/// What this service does with a reply whose reason is `reason_len` bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ReplyDelivery {
    /// The reason fits the inline mailbox and travels there whole.
    Inline,
    /// The reason is past the inline mailbox and travels the answer channel
    /// under this notice type.
    Channel { notice_type: u32 },
    /// The reason is past the inline mailbox and no reader awaits a notice for
    /// this type, so the caller receives the marked cut.
    Cut,
}

/// Writes the frame a caller receives when the reason could not be carried whole.
fn write_cut_reply(tx_buf: &mut [u8; 1024], status: u32) {
    let cut_len = UNANSWERED_REASON_CUT.len();
    let hdr_len = reply_header_len();
    tx_buf[hdr_len..hdr_len + cut_len].copy_from_slice(UNANSWERED_REASON_CUT);
    // WHY the length is the cut's and not the reason's: a reader that read the
    // longer number would walk off the end of the frame it was handed.
    write_reply_header(tx_buf, status, cut_len as u32);
}

/// The reply header's length, in one place so every frame is measured the same.
fn reply_header_len() -> usize {
    core::mem::size_of::<std::ai::AiInferenceResponse>()
}

/// Streams the notice that says an answer is waiting on a channel.
///
/// WHY it is a function of an already-claimed channel: `stream_answer` claims
/// one itself, and a refusal that had already claimed one would claim a second
/// on the same answer. Here the channel is claimed by the caller that decided
/// the delivery, so exactly one is used, and the notice's `pipe_id` names it.
fn stream_over_answer_channel(
    pipe_id: u32,
    sender_task_id: u64,
    status: u32,
    notice_type: u32,
    message: &[u8],
) {
    let streamed = stream_in_slots(message, std::ai::ANSWER_SLOT_BYTES, |chunk| {
        std::shm_pipe_transfer(pipe_id, chunk, 0).is_ok()
    });
    let notice = std::ai::AiStreamNotice {
        status,
        pipe_id,
        streamed_len: streamed as u32,
        total_len: message.len() as u32,
    };
    let mut wire = [0u8; std::ai::AiStreamNotice::WIRE_LEN];
    if notice.to_bytes(&mut wire) == 0 {
        return;
    }
    let _ = std::ipc_send(sender_task_id, notice_type, &wire);
    if streamed != message.len() {
        let _ = std::log("[aid] the answer channel filled before the whole reason streamed; the notice names the shortfall.");
    }
}

/// Writes the answer layout's header into a frame the service is about to send.
fn write_reply_header(tx_buf: &mut [u8; 1024], status: u32, attached_len: u32) {
    let resp = std::ai::AiInferenceResponse {
        status,
        output_dim: attached_len,
        latency_micros: 0,
        output_offset: core::mem::size_of::<std::ai::AiInferenceResponse>() as u64,
    };
    let hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
    let bytes = unsafe {
        core::slice::from_raw_parts(&resp as *const _ as *const u8, hdr_len)
    };
    tx_buf[..hdr_len].copy_from_slice(bytes);
}

/// The claim that an answer is waiting on a shared-memory channel.
///
/// WHY a channel and not the mailbox: an IPC message carries 64 bytes and the
/// kernel truncates rather than refusing, so an answer of the size a model
/// produces reached the app cut off with no sign that it had been -- and the
/// service's own failure reasons are already past that limit. The bytes go over
/// one of the dynamic pipes the platform provides; only this 16-byte notice
/// travels by IPC, and it names the channel, the answer's length, and how many
/// bytes actually made it.
///
/// Returns false when there is no app to answer, no channel to claim, or the
/// notice itself was refused; the caller then replies inline as it always did.
/// A short stream is reported as delivered, because the notice carries the
/// shortfall, which is the honest answer where an inline reply is a silent cut.
///
/// WHY the notice type is a parameter: an answer and a retrieval frame are read
/// by different readers, and a reader that cannot tell which it was handed will
/// paint a document path as the model's words.
fn stream_answer(sender_task_id: u64, status: u32, notice_type: u32, message: &[u8]) -> bool {
    if sender_task_id == 0 {
        return false;
    }
    let pipe_id = match claim_answer_pipe(sender_task_id as u32) {
        AnswerPipeClaim::Claimed(pipe_id) => pipe_id,
        AnswerPipeClaim::Busy | AnswerPipeClaim::Unavailable => return false,
    };

    let streamed = stream_in_slots(message, std::ai::ANSWER_SLOT_BYTES, |chunk| {
        std::shm_pipe_transfer(pipe_id, chunk, 0).is_ok()
    });

    let notice = std::ai::AiStreamNotice {
        status,
        pipe_id,
        streamed_len: streamed as u32,
        total_len: message.len() as u32,
    };
    let mut wire = [0u8; std::ai::AiStreamNotice::WIRE_LEN];
    if notice.to_bytes(&mut wire) == 0 {
        return false;
    }
    if std::ipc_send(sender_task_id, notice_type, &wire).is_err() {
        return false;
    }
    if streamed != message.len() {
        let _ = std::log("[aid] answer channel filled before the whole answer streamed.");
    }
    true
}

/// Streams a model-management answer and names the verb it answers.
///
/// WHY the verb travels with the notice: the five model verbs share one
/// answer type, and a caller that had two requests outstanding could not tell
/// which one this answer belonged to. The verb is four bytes, and the notice
/// stays inside the forty bytes an inline mailbox reply keeps.
///
/// Returns false when there is no app to answer, no channel to claim, or the
/// notice itself was refused; the caller then replies inline as it always did.
pub(crate) fn stream_model_answer(
    sender_task_id: u64,
    verb: u32,
    status: u32,
    message: &[u8],
) -> bool {
    if sender_task_id == 0 {
        return false;
    }
    let pipe_id = match claim_answer_pipe(sender_task_id as u32) {
        AnswerPipeClaim::Claimed(pipe_id) => pipe_id,
        AnswerPipeClaim::Busy | AnswerPipeClaim::Unavailable => return false,
    };
    let streamed = stream_in_slots(message, std::ai::ANSWER_SLOT_BYTES, |chunk| {
        std::shm_pipe_transfer(pipe_id, chunk, 0).is_ok()
    });
    let answer = std::ai::ModelAnswerNotice {
        notice: std::ai::AiStreamNotice {
            status,
            pipe_id,
            streamed_len: streamed as u32,
            total_len: message.len() as u32,
        },
        verb,
    };
    let mut wire = [0u8; std::ai::ModelAnswerNotice::WIRE_LEN];
    if answer.to_bytes(&mut wire) == 0 {
        return false;
    }
    if std::ipc_send(sender_task_id, std::ai::MSG_TYPE_MODEL_NOTICE, &wire).is_err() {
        return false;
    }
    if streamed != message.len() {
        let _ = std::log("[aid] answer channel filled before the whole model answer streamed.");
    }
    true
}

/// Hands `message` to `write_slot` in pieces of at most `slot_bytes`, stopping at
/// the first piece the transport refuses, and returns how many bytes it accepted.
///
/// WHY a function of its own: this is the drain every answer and refusal runs
/// through on the write side, and the reader on the other end drains slots until
/// the same count arrives, so the number of bytes a notice carries is decided here
/// and nowhere else. A loop that stopped after one slot would hand the reader a
/// fragment and still let the notice report it as the whole; keeping the drain in
/// one place is what lets a host test watch the tail either arrive or be named as
/// short, without a device or a running channel.
fn stream_in_slots<W>(message: &[u8], slot_bytes: usize, mut write_slot: W) -> usize
where
    W: FnMut(&[u8]) -> bool,
{
    let mut streamed = 0usize;
    while streamed < message.len() {
        let end = (streamed + slot_bytes).min(message.len());
        if !write_slot(&message[streamed..end]) {
            break;
        }
        streamed = end;
    }
    streamed
}

/// The bytes of a notice that survive the inline mailbox route.
///
/// WHY this number is written down: the kernel's mailbox payload is sixty-four
/// bytes (`IPC_MAX_PAYLOAD`) and every inline reply first lays a
/// twenty-four-byte `AiInferenceResponse` header, so a notice sent by mailbox keeps
/// sixty-four minus twenty-four, forty bytes, and the rest is cut with no word of
/// it. A refusal the service builds runs past forty, so a notice longer than this
/// must travel on the channel `stream_answer` writes; a shorter one fits inline
/// honestly. The delivery itself is decided by `IPC_MAX_PAYLOAD` in the kernel, so
/// this is the bound the tests name -- not a value the service branches on, and not
/// a value to be raised.
#[cfg(test)]
const MAILBOX_NOTICE_ROOM: usize =
    64 - core::mem::size_of::<std::ai::AiInferenceResponse>();

/// How the service's answer-channel seam behaves on this build.
///
/// WHY a seam with a real default: whether an answer channel can be claimed is
/// the one input that decides between the three delivery outcomes, and on the
/// host the platform's pipes and mailbox are not there -- so without a way to
/// say "no channel" the branch that protects a caller with no channel is
/// unreachable from a test, and a test that cannot reach it protects nothing.
/// The default is `Real`, which is every production path; only a test sets
/// `Denied`, and the test restores it in the same expression.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum AnswerChannel {
    /// Claim a real channel, exactly as the device does.
    Real,
    /// Behave as though no channel could be claimed.
    Denied,
}

/// What the channel seam answers, and what a test sets it to.
///
/// WHY the override is test-only: production never sets it, so the production
/// path is the real claim and nothing else. `#[cfg(test)]` on the setter is what
/// keeps a build with no test harness from carrying the field at all.
#[cfg(test)]
static ANSWER_CHANNEL_SEAM: core::sync::atomic::AtomicU8 =
    core::sync::atomic::AtomicU8::new(0);

/// Sets what the channel seam answers, for a test that needs a specific outcome.
///
/// WHY the seam is restored by the caller rather than torn down by a guard: the
/// value is process-wide and the tests that set it run in the same process, so
/// the only safe owner of the undo is the expression that set it. A guard would
/// leave the value denied for the next test that ran in the window between the
/// drop and the assertion that read it.
#[cfg(test)]
fn set_answer_channel_seam(seam: AnswerChannel) {
    let value = match seam {
        AnswerChannel::Real => 0,
        AnswerChannel::Denied => 1,
    };
    ANSWER_CHANNEL_SEAM.store(value, core::sync::atomic::Ordering::SeqCst);
}

/// Whether a channel may be claimed for this answer.
///
/// WHY the seam is read here and not at the send site: every delivery route
/// reaches this one question, so forcing it forces all of them the same way.
fn answer_channel_is_available() -> bool {
    #[cfg(test)]
    {
        ANSWER_CHANNEL_SEAM.load(core::sync::atomic::Ordering::SeqCst) != 1
    }
    #[cfg(not(test))]
    {
        true
    }
}

/// Claims a channel for `consumer_task_id`, unless the seam denies one.
fn claim_answer_channel(consumer_task_id: u32) -> AnswerPipeClaim {
    if !answer_channel_is_available() {
        return AnswerPipeClaim::Unavailable;
    }
    claim_answer_pipe(consumer_task_id)
}

/// The notice a streamed answer's notice carries, built the way the service
/// builds it, so a test can assert the delivered artefact without a channel.
///
/// WHY this is a function and not a literal in the test: the notice's layout is
/// the SDK's own, and a test that spelled the bytes out by hand would pass while
/// the service wrote a different frame. Both sides read one definition.
#[cfg(test)]
fn answer_notice_of(total_len: usize, streamed_len: usize) -> std::ai::AiStreamNotice {
    let notice = std::ai::AiStreamNotice {
        status: STATUS_UNAVAILABLE,
        pipe_id: std::ai::ANSWER_PIPE_FIRST,
        streamed_len: streamed_len as u32,
        total_len: total_len as u32,
    };
    let mut wire = [0u8; std::ai::AiStreamNotice::WIRE_LEN];
    assert_eq!(notice.to_bytes(&mut wire), std::ai::AiStreamNotice::WIRE_LEN);
    std::ai::AiStreamNotice::from_bytes(&wire).expect("the notice's own wire round-trips")
}

/// Delivers one embedding refusal so its whole sentence reaches the reader.
///
/// WHY the channel and not the mailbox: the notice the service builds names its
/// numbers -- the tensor, the byte counts, the bound -- and runs past the forty
/// bytes a mailbox keeps. Sent inline, the reader sees a sentence cut mid-word and
/// cannot tell whether the model ran, the file is missing, or the read was refused,
/// which is the worst way for a refusal to fail. The whole notice goes on the
/// answer channel under [`MSG_TYPE_EMBED_CHUNK`]; only when no channel is free does
/// the inline route run, and there the header's `output_dim` still names the
/// notice's true length so a reader can see it was cut rather than be handed a
/// fragment as though it were whole.
fn emit_embed_notice(
    sender_task_id: u64,
    status: u32,
    notice: &[u8],
    tx_buf: &mut [u8; 1024],
) {
    // WHY the refusal is on the console as well as on the channel: the
    // file-backed answer prints its own line, so a request that produced no
    // such line left a reader with nothing to tell a refusal from a service
    // that never answered. The console line is the service's own account of
    // what it did with the request.
    if let Ok(text) = core::str::from_utf8(notice) {
        let _ = std::log(&alloc::format!("[aid] embedding refused: {}", text));
    }
    // WHY the fallback is `emit_response_as` and not a second channel attempt:
    // `emit_response_as` claims the channel itself, so calling
    // `claim_answer_channel` here first and then falling through to it would
    // claim the pair's channel twice -- once to stream and once to discover it
    // is already held, which is the state that would strand the caller on a
    // channel nobody drains. Letting the fallback be the only claimer keeps
    // one claim per answer, whichever route carries it.
    if !stream_answer(sender_task_id, status, MSG_TYPE_EMBED_CHUNK, notice) {
        emit_response_as(sender_task_id, status, MSG_TYPE_EMBED, notice, tx_buf);
    }
}

/// What claiming an answer channel ran into when none could be claimed.
///
/// WHY the two refusals are told apart: `PipeBusy` means the caller still
/// holds an answer the platform never got read, so the next answer would land
/// under a notice the caller has not drained -- a different problem from no
/// channel existing at all, and a different repair. Collapsing the two into
/// one "no channel" sentence sends a reader with a full queue down the wrong
/// path.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum AnswerPipeClaim {
    Claimed(u32),
    /// Every dynamic channel refused because it still holds an answer the
    /// caller never drained.
    Busy,
    /// No channel could be created for any other reason.
    Unavailable,
}

/// The error number the kernel returns for a pipe it refuses to re-claim
/// while the ring still holds bytes: `SyscallResult::PipeBusy` in
/// `kernel/src/syscall/mod.rs`. It is a distinct refusal from "no pipe":
/// the caller owes the platform a drain of its previous answer before the
/// platform will carry the next one.
const PIPE_BUSY_ERRNO: i64 = -37;

/// Claims one of the dynamic answer channels for this service-and-app pair.
///
/// WHY a search rather than a fixed id: the channels are few and the pair that
/// holds one keeps it until either endpoint exits, so the next app to ask is
/// answered by whichever channel is free.
fn claim_answer_pipe(consumer_task_id: u32) -> AnswerPipeClaim {
    let last = std::ai::ANSWER_PIPE_FIRST + std::ai::ANSWER_PIPE_COUNT;
    let mut saw_busy = false;
    for pipe_id in std::ai::ANSWER_PIPE_FIRST..last {
        match std::shm_pipe_create(pipe_id, 1, consumer_task_id) {
            Ok(_) => return AnswerPipeClaim::Claimed(pipe_id),
            Err(err) if err == PIPE_BUSY_ERRNO => saw_busy = true,
            Err(_) => {}
        }
    }
    if saw_busy {
        AnswerPipeClaim::Busy
    } else {
        AnswerPipeClaim::Unavailable
    }
}

/// How many payload bytes an inline mailbox reply can carry after the header.
///
/// WHY the two numbers are subtracted in one place: the platform's inline
/// mailbox carries 64 bytes (`interos_std::IPC_MAX_PAYLOAD`) and every inline
/// reply first lays the 24-byte [`std::ai::AiInferenceResponse`] header, which
/// leaves forty. A vector of any other width has never fit inline, and the
/// narrowest vector this platform offers is 128 components -- so the subtraction
/// is not a bound the service branches on, it is the number the tests name.
/// The delivery itself is the transport's decision, and the transport refuses
/// rather than truncates, so the only honest thing to do with a frame this
/// capacity cannot hold is not to attempt it.
pub(crate) fn inline_payload_capacity() -> usize {
    std::IPC_MAX_PAYLOAD - core::mem::size_of::<std::ai::AiInferenceResponse>()
}

/// Whether a vector of this width fits an inline mailbox reply.
pub(crate) fn vector_fits_inline(width: usize) -> bool {
    width <= inline_payload_capacity()
}

/// The notice a vector answer travels under on the answer channel.
///
/// WHY the fields are named rather than spelled out at the send site: the reader
/// on the other end uses `status` to tell a vector from a refusal sentence and
/// `total_len` to know how many components to read, and `streamed_len` to see a
/// shortfall. Two sites sending vectors and a test checking the wire both read
/// this one definition, so what is asserted is what is sent.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct EmbedVectorNotice {
    /// The status the answer actually earned. It is the discriminator: only
    /// `STATUS_SUCCESS` and `STATUS_BASELINE_LEXICAL` carry a vector, and any
    /// other status on this channel means the pipe holds a refusal sentence.
    pub status: u32,
    /// The pipe the vector's components were written to.
    pub pipe_id: u32,
    /// The vector's byte count, which is also its component count because a Q7
    /// vector carries one signed byte per component.
    pub total_len: usize,
    /// How many of those bytes the channel actually carried.
    pub streamed_len: usize,
}

/// Builds the notice a vector answer carries, from the answer's own facts.
///
/// WHY a function rather than a literal at two call sites: the two senders
/// disagree about nothing except the status their answer earned, and a notice
/// assembled twice is a notice one side can get wrong. Both the production send
/// and the test that checks the wire call this.
pub(crate) fn embed_vector_notice(
    status: u32,
    pipe_id: u32,
    total_len: usize,
    streamed_len: usize,
) -> EmbedVectorNotice {
    EmbedVectorNotice {
        status,
        pipe_id,
        total_len,
        streamed_len,
    }
}

impl EmbedVectorNotice {
    /// The 16-byte wire form of this notice.
    pub(crate) fn to_wire(self) -> [u8; std::ai::AiStreamNotice::WIRE_LEN] {
        let notice = std::ai::AiStreamNotice {
            status: self.status,
            pipe_id: self.pipe_id,
            streamed_len: self.streamed_len as u32,
            total_len: self.total_len as u32,
        };
        let mut wire = [0u8; std::ai::AiStreamNotice::WIRE_LEN];
        let written = notice.to_bytes(&mut wire);
        debug_assert_eq!(written, std::ai::AiStreamNotice::WIRE_LEN);
        wire
    }
}

/// The reason a caller reads when the answer channel could not be used.
///
/// WHY the sentence names what was lost rather than why it was lost: the reason
/// it could not be used is a channel fact, and the reader's repair is to ask
/// again, not to fix a pipe. The sentence stays inside the forty bytes an inline
/// reply carries so it is delivered whole even with no channel.
const VECTOR_UNSTREAMED_REASON: &[u8] = b"vector unavailable: no answer channel";

/// Streams a vector over the answer channel and reports how much went out.
///
/// WHY the count comes back: the notice carries the shortfall so the reader can
/// see it, but the service's own console must not print a delivery it did not
/// make. The count is what makes that sentence true.
fn stream_vector_bytes(
    sender_task_id: u64,
    status: u32,
    vector_bytes: &[u8],
) -> Option<usize> {
    if sender_task_id == 0 {
        return None;
    }
    let pipe_id = match claim_answer_pipe(sender_task_id as u32) {
        AnswerPipeClaim::Claimed(pipe_id) => pipe_id,
        AnswerPipeClaim::Busy | AnswerPipeClaim::Unavailable => return None,
    };
    let streamed = stream_in_slots(vector_bytes, std::ai::ANSWER_SLOT_BYTES, |chunk| {
        std::shm_pipe_transfer(pipe_id, chunk, 0).is_ok()
    });
    let wire = embed_vector_notice(status, pipe_id, vector_bytes.len(), streamed).to_wire();
    if std::ipc_send(sender_task_id, MSG_TYPE_EMBED_CHUNK, &wire).is_err() {
        return None;
    }
    Some(streamed)
}

/// Delivers an embedding vector over the answer channel, or refuses honestly.
///
/// WHY the vector never travels inline: the inline mailbox carries sixty-four
/// bytes, the reply header takes twenty-four of them, and the narrowest vector
/// this platform offers is 128 components -- so every vector frame the service
/// used to build was refused by the transport, the refusal was swallowed, and
/// the caller waited for an answer that had never been sent. The channel carries
/// the raw Q7 components, one signed byte each, under [`MSG_TYPE_EMBED_CHUNK`],
/// and the notice's status is the status the answer earned so the reader can tell
/// a vector from a refusal sentence.
///
/// WHY a failure is a refusal and not silence: a caller that is told nothing
/// cannot tell a slow device from a broken one, and it is owed the status at
/// minimum.
fn deliver_embedding_vector(
    sender_task_id: u64,
    status: u32,
    vector_bytes: &[u8],
    tx_buf: &mut [u8; 1024],
) -> bool {
    debug_assert!(
        !vector_fits_inline(vector_bytes.len()),
        "a vector this narrow would have fit inline; the channel route exists for the ones that do not"
    );
    match stream_vector_bytes(sender_task_id, status, vector_bytes) {
        Some(streamed) => {
            let _ = std::log(&alloc::format!(
                "[aid] the {} component vector went over the answer channel: {} of {} bytes.",
                vector_bytes.len(),
                streamed,
                vector_bytes.len(),
            ));
            // WHY a short delivery is named and not averaged over: the notice's
            // `streamed_len` reports it to the reader, and the console saying
            // the same is what keeps a reader of the console from believing the
            // whole vector arrived.
            if streamed < vector_bytes.len() {
                let _ = std::log(
                    "[aid] the answer channel filled before the whole vector streamed; the notice names the shortfall.",
                );
            }
            true
        }
        None => {
            emit_embed_notice(
                sender_task_id,
                std::ai::STATUS_UNAVAILABLE,
                VECTOR_UNSTREAMED_REASON,
                tx_buf,
            );
            false
        }
    }
}

/// Bounded writer for the plain-text notices the service answers with.
///
/// WHY it exists: an honest notice names numbers -- the dimensions a model file
/// states and the bounds the engine is compiled to -- and formatting those by
/// hand at each call site is one chance per site to get a unit wrong.
pub(crate) struct Notice<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> Notice<'a> {
    pub(crate) fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }

    pub(crate) fn word(&mut self, text: &[u8]) {
        let take = text
            .len()
            .min(self.buf.len().saturating_sub(self.len));
        self.buf[self.len..self.len + take].copy_from_slice(&text[..take]);
        self.len += take;
    }

    pub(crate) fn number(&mut self, value: u32) {
        let mut digits = [0u8; 10];
        let written = rag::format_u32(value, &mut digits);
        self.word(&digits[..written]);
    }

    /// Writes a byte count, which is larger than what `number` can hold.
    ///
    /// WHY a second width: a model file is measured in the millions of bytes and
    /// a number that overflowed its digits would report a smaller install than
    /// the device actually holds.
    pub(crate) fn byte_count(&mut self, value: u64) {
        let mut digits = [0u8; 20];
        let mut filled = digits.len();
        let mut remaining = value;
        loop {
            filled -= 1;
            digits[filled] = b'0' + (remaining % 10) as u8;
            remaining /= 10;
            if remaining == 0 {
                break;
            }
        }
        self.word(&digits[filled..]);
    }

    /// Writes a 32-bit value as eight hex digits.
    ///
    /// WHY hex and not a decimal: the value this writes is a raw bit pattern
    /// the engine held, and a decimal rendering of it would be a number the
    /// reader has to convert back before it can compare two runs.
    pub(crate) fn hex32(&mut self, value: u32) {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut text = [0u8; 8];
        for index in (0..8).rev() {
            text[index] = DIGITS[((value >> ((7 - index) * 4)) & 0xf) as usize];
        }
        self.word(&text);
    }

    /// Hands the buffer back with its lifetime, not the writer's.
    pub(crate) fn finish(self) -> &'a [u8] {
        let Notice { buf, len } = self;
        &buf[..len]
    }
}
/// Why the generative path reached the model file and still ran nothing.
#[derive(Debug)]
enum ModelGap {
    /// The file configured the engine, and this reply read no tensor of it.
    ///
    /// WHY the sentence is about the reply and not about the engine: `weights` now
    /// reads an installed file's tensors block by block and runs the graph over them
    /// -- measured against the 333 MB file by
    /// `weights::tests::test_the_installed_file_is_read_block_by_block_and_run` --
    /// so "the engine does not read its tensors" stopped being true. This reply still
    /// reads none of them, which is the fact the screen has to carry, and is the
    /// narrower claim a reader can check from this call site.
    Configured,
    /// The file parsed and declares no tensor at all -- metadata and nothing else,
    /// which is what a placeholder install leaves on the disk.
    NoTensors,
    /// The file states a dimension -- or omits one -- the engine cannot be built
    /// from. Carries the key, what the file stated, and the engine's bound.
    Declaration(&'static str, Option<u32>, usize),
    /// The shape the file declares costs more scratch than the device's byte
    /// budget. Carries both numbers -- what the run would have taken and the
    /// budget it was refused against -- because after the budget there is no
    /// per-dimension bound left to name, and "too big" without a byte count is
    /// not an answer the next stage can act on.
    Scratch(usize, usize),
    /// The budget said the shape fits and the memory capability still would not
    /// hand the mapping out.
    ScratchUnavailable,
}

/// Writes what the tokenizer walk reached in the same model file.
///
/// WHY it names what the file did not declare: the engine has a built-in template
/// and a built-in default vocabulary width, and a screen that showed only the
/// dimensions would leave a person guessing which of the two the answer ran on.
/// Every clause here is a statement about the file -- read, counted, refused for
/// length, or absent -- and never a restating of what the engine fell back to as
/// though the file had said it.
fn tokenizer_clause(tok: &gguf::GgufTokenizerInfo, notice: &mut Notice) {
    if tok.declares_no_tokenizer() {
        notice.word(b", tokenizer absent, built-in template in use");
        if let Some(key) = tok.truncated_in {
            notice.word(b", file ended inside ");
            notice.word(key);
        }
        return;
    }
    if tok.vocab_counted_not_loaded() {
        notice.word(b", vocabulary counted not loaded");
    }
    match tok.template_reading {
        gguf::StringReading::Read(len) => {
            notice.word(b", template ");
            notice.number(len as u32);
            notice.word(b" bytes from file");
        }
        gguf::StringReading::Absent => notice.word(b", template built-in default"),
        gguf::StringReading::RefusedTooLong(stated) => {
            notice.word(b", template ");
            notice.byte_count(stated);
            notice.word(b" bytes refused");
        }
    }
    if tok.bos_token_id.is_some() || tok.eos_token_id.is_some() || tok.pad_token_id.is_some() {
        notice.word(b", bos ");
        notice.number(tok.bos_token_id.unwrap_or(u32::MAX));
        notice.word(b" eos ");
        notice.number(tok.eos_token_id.unwrap_or(u32::MAX));
        notice.word(b" pad ");
        notice.number(tok.pad_token_id.unwrap_or(u32::MAX));
    } else {
        notice.word(b", no token ids");
    }
    if let Some(declared) = tok.add_bos_token {
        notice.word(if declared { b", add-bos 1" } else { b", add-bos 0" });
    }
    if let Some(pre) = tok.pre_name() {
        notice.word(b", pre ");
        notice.word(pre.as_bytes());
    }
    if let Some(key) = tok.truncated_in {
        notice.word(b", file ended inside ");
        notice.word(key);
    }
}

/// Writes what the file said about itself, field by field.
///
/// WHY every clause is a statement about one reading: the name a model is
/// reported by used to come from the path the bytes were opened at, so a file
/// renamed `embeddinggemma-2.gguf` was answered as EmbeddingGemma 2 whatever its
/// own metadata claimed. Each clause here has one of five answers and they are not
/// the same answer: the file declared it, the file named no such key, the file
/// stated a value this reader will not hold, the value it stated is not text, or
/// the key sits past where the walk stops. Printing a filename stem, an
/// architecture's vendor name or the dimensions of a test fixture in place of any
/// of those is the invented model this repository's truth rule forbids.
///
/// WHY the name is the clause that carries the model's name: `general.name` is the
/// field its author filled in, and the architecture is the family the tensors are
/// laid out for. They are both quoted, and neither is inferred.
fn identity_clause(identity: &inference::ModelIdentity<'_>, notice: &mut Notice) {
    use inference::{NumField, StrField};

    // The first clause joins the subject with a space; every clause after it is a
    // member of the same list and carries its own comma, so the sentence stays
    // readable whichever of the five readings each field answers with.
    match identity.name {
        StrField::Declared("") => notice.word(b" named nothing"),
        StrField::Declared(name) => {
            notice.word(b" named ");
            notice.word(name.as_bytes());
        }
        StrField::Absent => notice.word(b" names no model"),
        StrField::RefusedTooLong(stated) => {
            notice.word(b" name ");
            notice.byte_count(stated);
            notice.word(b" bytes refused");
        }
        StrField::NotText(stated) => {
            notice.word(b" name ");
            notice.byte_count(stated);
            notice.word(b" bytes not text");
        }
        StrField::NotReached => notice.word(b" name past the walk's stop"),
    }
    match identity.architecture {
        StrField::Declared("") => notice.word(b", states an empty architecture"),
        StrField::Declared(arch) => {
            notice.word(b", declares ");
            notice.word(arch.as_bytes());
        }
        StrField::Absent => notice.word(b", states no architecture"),
        StrField::RefusedTooLong(stated) => {
            notice.word(b", architecture ");
            notice.byte_count(stated);
            notice.word(b" bytes refused");
        }
        StrField::NotText(stated) => {
            notice.word(b", architecture ");
            notice.byte_count(stated);
            notice.word(b" bytes not text");
        }
        StrField::NotReached => notice.word(b", architecture past the walk's stop"),
    }
    match identity.tokenizer_model {
        StrField::Declared("") => notice.word(b", tokenizer model empty"),
        StrField::Declared(model) => {
            notice.word(b", tokenizer model ");
            notice.word(model.as_bytes());
        }
        StrField::Absent => notice.word(b", tokenizer model undeclared"),
        StrField::RefusedTooLong(stated) => {
            notice.word(b", tokenizer model ");
            notice.byte_count(stated);
            notice.word(b" bytes refused");
        }
        StrField::NotText(stated) => {
            notice.word(b", tokenizer model ");
            notice.byte_count(stated);
            notice.word(b" bytes not text");
        }
        StrField::NotReached => notice.word(b", tokenizer model past the walk's stop"),
    }
    // The quantisation the file declares for its tensors, as the number the file
    // states it by. WHY the number and not a name: the reader has no table here
    // that would turn a `7` into "Q8_0" and report that word as the file's own.
    match identity.quantization_type {
        NumField::Declared(kind) => {
            notice.word(b", quantisation type ");
            notice.byte_count(kind);
        }
        NumField::Absent => notice.word(b", quantisation type undeclared"),
        NumField::NotReached => notice.word(b", quantisation type past the walk's stop"),
    }
    match identity.tensor_count {
        NumField::Declared(tensors) => {
            notice.word(b", ");
            notice.byte_count(tensors);
            notice.word(b" tensors");
        }
        NumField::Absent | NumField::NotReached => notice.word(b", tensors uncounted"),
    }
    match identity.embedding_length {
        NumField::Declared(width) => {
            notice.word(b", embedding length ");
            notice.byte_count(width);
        }
        NumField::Absent => notice.word(b", embedding length undeclared"),
        NumField::NotReached => notice.word(b", embedding length past the walk's stop"),
    }
}

/// The window every `model_gap_notice` is written into.
///
/// WHY one number for every arm: each arm used to carry its own literal, and the
/// literal that survived was the one someone had measured against the sentence a
/// test fixture produced, not the widest sentence the reader can be handed. The
/// identity clause quotes the name, the architecture and the tokenizer family at
/// the lengths `gguf` caps them to, so the worst case is set by those caps and by
/// the digit counts of every number the notice can write -- and it is the same
/// worst case whichever arm writes it, because the identity clause opens all of
/// them. `test_the_longest_notice_still_fits_the_window_it_is_written_in` measures
/// it, per arm, from the widest file the reader can report.
///
/// WHY 768 and not "as small as possible": the answer travels the shared-memory
/// pipe in one `ANSWER_SLOT_BYTES` slot and the reader holds a slot, so a window
/// at or under 1024 reaches the app whole. A narrower window that cut a sentence
/// mid-word would be the defect this notice exists to fix.
const NOTICE_WINDOW_BYTES: usize = 768;

/// Builds the notice that answers a generative query when the model file is on
/// the disk and nothing was run from it.
///
/// WHY it quotes the file: "no local model weights loaded" was the reply a real
/// Gemma got too, because the code that loads weights was never reached. Naming
/// the identity the file declares and the dimensions it states says which of the
/// cases the user is in, and writes down the number the next stage has to satisfy.
/// Counting the prompt's bytes says the words arrived, which is the one thing
/// the user can no longer infer from an answer that never came.
///
/// WHY the tokenizer is a parameter and not a field of `info`: the two walks stop
/// for different reasons -- one at the vocabulary, one past it -- and a notice
/// built without the tokenizer walk still says everything it knows, which is what
/// the `None` callers are.
fn model_gap_notice<'a>(
    info: &gguf::GgufModelInfo,
    gap: ModelGap,
    prompt: &[u8],
    tokenizer: Option<&gguf::GgufTokenizerInfo>,
    out: &'a mut [u8],
) -> &'a [u8] {
    let mut notice = Notice::new(out);
    notice.word(b"Model file");
    identity_clause(&inference::ModelIdentity::from_gguf(info), &mut notice);
    match gap {
        ModelGap::Configured | ModelGap::NoTensors => {
            // WHY no `unwrap_or(0)`: a file that states no block count is not a
            // file with zero blocks, and printing the engine's own empty number
            // as though the file had given it is the invention this notice is for.
            match info.num_layers {
                Some(blocks) => {
                    notice.word(b", over ");
                    notice.number(blocks);
                    notice.word(b" blocks");
                }
                None => notice.word(b", block count undeclared"),
            }
            // WHY the vocabulary is named as undeclared when the file never stated
            // it: "vocabulary 0 tokens" is a number the file did not give, and a
            // stripped embedding model is the case that reads it.
            match info.vocab_size {
                Some(tokens) => {
                    notice.word(b", vocabulary ");
                    notice.number(tokens);
                    notice.word(b" tokens");
                }
                None => notice.word(b", vocabulary undeclared"),
            }
            // WHY two endings for one shape: a file whose tensors the engine cannot
            // read and a file that holds no tensors at all call for different next
            // moves, and only one of them is a placeholder install.
            //
            // WHY the first of them names the reply and not the engine: while no
            // loader existed, "the engine does not read its tensors" was the honest
            // reason this arm answers nothing. `weights` now reads an installed
            // file's tensors block by block and runs the graph over what it read, so
            // that sentence is a false claim about capability. What this call site
            // can still attest is that this reply reads none of them, and saying less
            // than that would be deleting the lie so a gate could pass.
            if matches!(gap, ModelGap::NoTensors) {
                notice.word(b", and holds no tensors");
            } else {
                notice.word(b", none of whose tensors this reply reads");
            }
        }
        ModelGap::Declaration(key, Some(stated), limit) => {
            notice.word(b", and states ");
            notice.word(key.as_bytes());
            notice.word(b" as ");
            notice.number(stated);
            notice.word(b" against the engine's bound of ");
            notice.number(limit as u32);
        }
        ModelGap::Declaration(key, None, _) => {
            notice.word(b", and states no ");
            notice.word(key.as_bytes());
        }
        ModelGap::Scratch(needed, budget) => {
            notice.word(b", whose run needs ");
            notice.byte_count(needed as u64);
            notice.word(b" scratch bytes against the ");
            notice.byte_count(budget as u64);
            notice.word(b" byte budget, over by ");
            notice.byte_count(needed.saturating_sub(budget) as u64);
            notice.word(b" bytes");
        }
        ModelGap::ScratchUnavailable => {
            notice.word(b", whose scratch the byte budget prices as fitting but the device would not map");
        }
    }
    if let Some(tok) = tokenizer {
        tokenizer_clause(tok, &mut notice);
    }
    notice.word(b"; the prompt's ");
    notice.number(prompt.len() as u32);
    notice.word(b" bytes were not answered.");
    notice.finish()
}

/// Why the generative arm ran nothing at all because its prompt never arrived.
///
/// WHY this is written beside `reply_with_answer` rather than folded into the arm:
/// the two counts are the whole content of the refusal, and the test that pins them
/// reads this function; an arm that built its notice inline would let the sentence
/// and the guard drift apart the way the embedding route's did until
/// `embedding_gap_notice` pulled them together.
///
/// WHY both counts go back to the caller: the caller knows how long its prompt was
/// and cannot see what the transport did to it. A refusal that said only "too long"
/// would leave it guessing what would have fit -- and unlike an embedding, a
/// generation answered from a prefix reads as fluent prose, so nothing downstream
/// can spot the cut.
fn generation_overrun_notice<'a>(
    declared: usize,
    arrived: usize,
    out: &'a mut [u8],
) -> (u32, &'a [u8]) {
    let mut notice = Notice::new(out);
    notice.word(b"Generation refused: this request declares ");
    notice.byte_count(declared as u64);
    notice.word(b" prompt bytes and the transport delivered ");
    notice.byte_count(arrived as u64);
    notice.word(
        b". Nothing was answered from the piece that arrived: the bytes in front of this service are the request's own header followed partway through the prompt, and words made from them would be an answer to a question the device never received.",
    );
    notice.word(b" Re-send with a prompt no longer than the bytes that arrived.");
    (std::ai::STATUS_UNSUPPORTED, notice.finish())
}

/// Answers a generative query, streaming the bytes when the mailbox cannot hold them.
///
/// WHY this is the delivery route for a refusal as much as for an answer: a notice
/// past the forty bytes an inline mailbox reply keeps must travel whole, and
/// `stream_answer` under `MSG_TYPE_GENERATE_CHUNK` is the channel the reader on the
/// other end already drains -- the same idiom `emit_embed_notice` established on the
/// embedding route, with that route's message type substituted for this one's.
fn reply_with_answer(
    sender_task_id: u64,
    status: u32,
    message: &[u8],
    tx_buf: &mut [u8; 1024],
) {
    if !stream_answer(sender_task_id, status, MSG_TYPE_GENERATE_CHUNK, message) {
        emit_inference_response(sender_task_id, status, message, tx_buf);
    }
}

static NEXT_GENERATION_SESSION_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
static ACTIVE_SESSION_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static ACTIVE_GENERATION_TASK: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static ACTIVE_SESSION_CANCELLED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The broker-ledger session id of the generation now running, or zero when
/// none is running.
///
/// WHY this is not the generation session id: the ledger numbers its own
/// sessions, so a cancel that names the generation's id cancels a session the
/// ledger never created. The top-level cancel path has to name the session the
/// ledger actually knows about.
static ACTIVE_LEDGER_SESSION_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// The backend session id of the generation now running, or zero when none is
/// running.
///
/// WHY this is separate from the ledger's id: the backend numbers its sessions
/// from its own counter, so the two ids are unrelated numbers that happen to
/// be live at the same time.
static ACTIVE_BACKEND_SESSION_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static GENERATIVE_STREAMED_READY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Returns whether the inference service has validated and loaded a
/// streamed-executable generative model in the current session.
pub fn is_generative_streamed_ready() -> bool {
    GENERATIVE_STREAMED_READY.load(core::sync::atomic::Ordering::SeqCst)
}

/// Strict FIFO fair spinlock using ticket-based synchronization.
/// Guarantees that threads acquire the lock in arrival order and eliminates starvation.
pub struct TicketSpinLock<T> {
    next_ticket: core::sync::atomic::AtomicUsize,
    now_serving: core::sync::atomic::AtomicUsize,
    value: core::cell::UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for TicketSpinLock<T> {}
unsafe impl<T: Send> Send for TicketSpinLock<T> {}

impl<T> TicketSpinLock<T> {
    pub const fn new(value: T) -> Self {
        Self {
            next_ticket: core::sync::atomic::AtomicUsize::new(0),
            now_serving: core::sync::atomic::AtomicUsize::new(0),
            value: core::cell::UnsafeCell::new(value),
        }
    }

    #[inline]
    pub fn lock(&self) -> TicketGuard<'_, T> {
        let ticket = self.next_ticket.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        let mut spins = 0usize;
        while self.now_serving.load(core::sync::atomic::Ordering::Acquire) != ticket {
            core::hint::spin_loop();
            spins = spins.wrapping_add(1);
            if spins & 0x7F == 0 {
                #[cfg(not(test))]
                interos_std::yield_now();
            }
        }
        TicketGuard { lock: self }
    }
}

pub struct TicketGuard<'a, T> {
    lock: &'a TicketSpinLock<T>,
}

impl<'a, T> core::ops::Deref for TicketGuard<'a, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        unsafe { &*self.lock.value.get() }
    }
}

impl<'a, T> core::ops::DerefMut for TicketGuard<'a, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<'a, T> Drop for TicketGuard<'a, T> {
    #[inline]
    fn drop(&mut self) {
        self.lock.now_serving.fetch_add(1, core::sync::atomic::Ordering::Release);
    }
}

pub static BROKER_LEDGER: TicketSpinLock<Option<backend::BrokerLedger>> = TicketSpinLock::new(None);
pub static NATIVE_GGUF_BACKEND: TicketSpinLock<backend::NativeGgufBackend> = TicketSpinLock::new(backend::NativeGgufBackend::new());
pub static NATIVE_LITERTLM_BACKEND: TicketSpinLock<backend::NativeLiteRtLmBackend> = TicketSpinLock::new(backend::NativeLiteRtLmBackend::new());
/// Trusted, out-of-band digests for installed models, keyed by source path.
///
/// The installer records the digest a model's bytes must have from a signed
/// provisioning manifest. The generation path verifies the on-disk artifact
/// against this before the model is admitted, so rewriting both a file and its
/// `fs_stat` digest still fails the comparison against this provisioned root.
pub static PROVISIONED_MODELS: TicketSpinLock<backend::ProvisionedRegistry> =
    TicketSpinLock::new(backend::ProvisionedRegistry::new());

/// Records the trusted digest for an installed model at `source`.
///
/// `manifest_text` is a signed provisioning manifest (see
/// [`backend::parse_model_manifest`]); its `sha256` and `artifact_bytes` are the
/// trusted values. Returns whether the entry was recorded.
pub fn provision_installed_model(manifest_text: &[u8]) -> bool {
    match backend::parse_model_manifest(manifest_text) {
        Ok(manifest) => PROVISIONED_MODELS
            .lock()
            .provision(manifest.source, manifest.sha256, manifest.artifact_bytes),
        Err(_) => false,
    }
}

/// Explicitly grants cryptographic trust to a provisioned model source.
/// Provisioning a digest does not imply trust; this is the only transition to a
/// trusted state. Returns whether a provisioned entry exists for `source`.
pub fn trust_installed_model(source: &str) -> bool {
    PROVISIONED_MODELS.lock().mark_trusted(source)
}

/// Grants the user's trust to the current kernel publication at `path`.
///
/// WHY the identity is read through a descriptor: the trust decision names one
/// immutable generation, not a path that a later publication may reuse. The
/// kernel measured the digest and generation in the publication transaction,
/// so this decision does not trust an ordinary file or a path-sized label.
///
/// WHY `expected` is mandatory: the caller names the exact size, digest, and
/// generation its request observed. A publication that replaced it between the
/// observation and this call is refused rather than inheriting the decision.
pub(crate) fn trust_current_published_artifact(
    path: &str,
    expected: (u64, [u8; 32], u64),
) -> Option<artifact_lifecycle::PublishedArtifact> {
    let fd = std::fs_open(path, std::FS_READ).ok()?;
    let identity = std::fs_artifact_identity(fd).ok();
    let _ = std::fs_close(fd);
    let identity = identity?;
    if identity.status != std::ARTIFACT_STATUS_PUBLISHED
        || identity.generation == 0
        || identity.size == 0
        || identity.payload_id == [0u8; 32]
    {
        return None;
    }
    let (size, digest, generation) = expected;
    if identity.size != size
        || identity.payload_id != digest
        || identity.generation != generation
    {
        return None;
    }

    let published = artifact_lifecycle::PublishedArtifact {
        generation: identity.generation,
        size: identity.size,
        payload_id: identity.payload_id,
    };
    let previous = PROVISIONED_MODELS.lock().expected_identity_for(path);
    let current = Some((identity.payload_id, identity.size, identity.generation));
    if previous != current {
        invalidate_model_runtime(path);
    }

    let mut registry = PROVISIONED_MODELS.lock();
    if !registry.provision_artifact(
        path,
        identity.payload_id,
        identity.size,
        identity.generation,
    ) {
        return None;
    }
    if !registry.mark_trusted(path) {
        return None;
    }
    drop(registry);
    // WHY the decision is handed to the storage service here and not at each
    // install site: this function is the one place every production trust
    // decision passes through, so recording it here is what makes the record
    // complete. The decision is already made and granted in this boot; the
    // hand-off is what lets the *next* boot restore it (see
    // `request_durable_trust_record`).
    request_durable_trust_record(path, identity.generation);
    Some(published)
}

/// Reclaims every runtime resource derived from one model publication.
///
/// WHY the backend is unloaded as well as the caches: a replacement or a
/// revocation changes the bytes the resident table and tokenizer describe.
/// Leaving either loaded would let a request continue under a trust decision
/// that names the previous generation.
pub(crate) fn invalidate_model_runtime(path: &str) {
    invalidate_resident_model_cache();
    let handle = {
        let backend = NATIVE_GGUF_BACKEND.lock();
        backend.active_model_by_path(path).map(|(handle, _, _, _)| handle)
    };
    if let Some(handle) = handle {
        let _ = unload_model_everywhere(handle);
    }
}

/// Revokes cryptographic trust for a model source (returns it to user-imported)
/// without forgetting its provisioned digest. Returns whether an entry exists.
pub fn revoke_model_trust(source: &str) -> bool {
    invalidate_model_runtime(source);
    PROVISIONED_MODELS.lock().revoke(source)
}

/// Whether a model source is currently cryptographically trusted.
pub fn is_model_trusted(source: &str) -> bool {
    PROVISIONED_MODELS.lock().is_trusted(source)
}

// ---------------------------------------------------------------------------
// The durable trust ledger: trust decisions that survive a restart.
//
// WHY this section exists: the trust registry above is a record of this
// process, and the process does not outlive a restart. The kernel
// publications, the catalogue and the registry state do outlive one, so a
// device that kept trust only in memory answered "installed" from its durable
// records and "not installed" from its run gate in the same breath after
// every restart -- the listing and the gate contradicting each other until
// the person re-made the decision by hand.
//
// WHY the ledger is written by the storage service and read by this one: the
// ledger sits in the model namespace, and the platform grants filesystem write
// over that namespace to the storage service alone. This service holds
// `FileSystemRead`, so it reads the ledger at startup; a decision is handed to
// the storage service to be recorded against the kernel's own measured
// identity for the generation the decision named. Neither service can grant
// trust to bytes the other did not verify: the writer records only what the
// kernel publishes, and the reader admits only what re-validates.
//
// WHY a restored decision is never trusted on its own: restore re-validates
// every record through the same verification a fresh decision passes (see
// [`open_descriptor_matches_expected`]). A record whose model changed -- a
// different digest, a different generation, a write bit -- or whose model is
// missing fails that check and refuses exactly as an untrusted model does.
// ---------------------------------------------------------------------------

/// The device's durable trust ledger: the trust decisions recorded across
/// restarts, in the form this service restores at startup.
///
/// WHY this path: it sits beside the model registry state the storage service
/// already writes in the same namespace, and it is not a model-artifact
/// target (the name carries no model extension), so the publication lifecycle
/// never touches it and ordinary filesystem write authority governs it -- the
/// same authority that writes the registry state beside it.
pub const PATH_MODEL_TRUST_LEDGER: &str = "/data/models/trust.state";

/// The IPC verb asking the storage service to record a trust decision in the
/// durable ledger: `0x5452_5354` (ASCII `b"TRST"`).
///
/// WHY a local constant and not an SDK one: the SDK's message table is the
/// platform's published ABI for callers outside the kernel image, and this
/// verb is spoken only between the two daemons of this crate -- the inference
/// service asks, the storage service records. It follows the table's own
/// four-ASCII-letter shape, and no other message in the tree carries it.
pub(crate) const MSG_TYPE_MODEL_TRUST_RECORD: u32 = 0x5452_5354;

/// The two kinds of name a trust-record request may carry.
///
/// WHY a catalogue identifier is one kind: the identifier is bounded by the
/// catalogue's own field width and resolves to the path the platform acts on,
/// so a request naming a model travels as the model's name and not as a path
/// -- the same rule the install and removal verbs follow. The raw-path kind
/// exists for the models the catalogue does not name (the platform's local
/// slot, the generative slot the probe found), whose paths the platform's own
/// constants bound.
pub(crate) const TRUST_REQUEST_KIND_CATALOGUE: u8 = 0;
pub(crate) const TRUST_REQUEST_KIND_PATH: u8 = 1;

/// The largest name (catalogue identifier or path) a trust-record request
/// carries: the kernel's 64-byte IPC payload less one kind byte and the
/// eight-byte generation.
const TRUST_REQUEST_MAX_NAME_BYTES: usize = 64 - 1 - 8;

/// Builds the payload asking the storage service to record one trust decision.
///
/// The shape is `[kind(1)][name bytes][generation(8, little endian)]`. WHY the
/// generation travels in the request: the decision names one immutable
/// publication, and the writer must record that generation and no other -- a
/// decision whose generation the device no longer holds is refused, not
/// re-bound to whatever now sits at the path.
pub(crate) fn build_trust_record_request(
    kind: u8,
    name: &str,
    generation: u64,
    out: &mut [u8; 64],
) -> Option<usize> {
    if kind != TRUST_REQUEST_KIND_CATALOGUE && kind != TRUST_REQUEST_KIND_PATH {
        return None;
    }
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() > TRUST_REQUEST_MAX_NAME_BYTES
        || bytes.contains(&0)
        || bytes.contains(&b'\n')
        || bytes.contains(&b'\t')
    {
        return None;
    }
    if out.len() < 1 + bytes.len() + 8 {
        return None;
    }
    out[0] = kind;
    out[1..1 + bytes.len()].copy_from_slice(bytes);
    out[1 + bytes.len()..1 + bytes.len() + 8].copy_from_slice(&generation.to_le_bytes());
    Some(1 + bytes.len() + 8)
}

/// Parses a trust-record request, or `None` when the payload is not one.
///
/// WHY the receiver re-checks every bound: the payload arrives from another
/// task's message, and a message is checked, not trusted -- a name wider than
/// the request format, an unknown kind, a non-text name or a missing
/// generation states no decision this service could record honestly.
pub(crate) fn parse_trust_record_request(payload: &[u8]) -> Option<(u8, &str, u64)> {
    if payload.len() < 9 {
        return None;
    }
    let kind = payload[0];
    if kind != TRUST_REQUEST_KIND_CATALOGUE && kind != TRUST_REQUEST_KIND_PATH {
        return None;
    }
    let name = &payload[1..payload.len() - 8];
    if name.is_empty() || name.len() > TRUST_REQUEST_MAX_NAME_BYTES {
        return None;
    }
    let name = core::str::from_utf8(name).ok()?;
    let mut generation = [0u8; 8];
    generation.copy_from_slice(&payload[payload.len() - 8..]);
    Some((kind, name, u64::from_le_bytes(generation)))
}

/// Hands one trust decision to the storage service to be recorded durably.
///
/// WHY the decision travels as a request and not as a write: this service
/// holds no filesystem write, and the ledger is the storage service's to
/// write. The request names the model and the generation the decision was
/// made about; the storage service records the kernel's own measured identity
/// for that generation, refusing a decision whose generation the device no
/// longer publishes.
///
/// WHY the hand-off is best-effort: the trust decision itself has already been
/// made and granted in this boot, and the install's answer reports that fact.
/// A decision that could not be handed over is logged as what it is -- one
/// that will not survive a restart -- and the device's next install of the
/// model makes the decision again. Failing the whole install for the ledger
/// would report a failed install for bytes the kernel already published.
fn request_durable_trust_record(path: &str, generation: u64) {
    let mut payload = [0u8; 64];
    let Some(len) = durable_trust_request_for(path, generation, &mut payload) else {
        let _ = std::log(&alloc::format!(
            "[aid] the trust decision for {} could not be framed for the durable trust ledger; it will not survive a restart.",
            path
        ));
        return;
    };
    if std::ipc_send(
        std::ai::SERVICE_STORAGE_TASK_ID,
        MSG_TYPE_MODEL_TRUST_RECORD,
        &payload[..len],
    )
    .is_err()
    {
        let _ = std::log(&alloc::format!(
            "[aid] the trust decision for {} could not be handed to the storage service; it will not survive a restart.",
            path
        ));
    }
}

/// Frames the request for one path: the catalogue's identifier when the
/// catalogue names this path, the raw path otherwise.
fn durable_trust_request_for(path: &str, generation: u64, out: &mut [u8; 64]) -> Option<usize> {
    let mut entries = [catalogue::ModelEntry::EMPTY; catalogue::MAX_MODELS];
    let count = catalogue::load(&mut entries);
    if let Some(entry) = entries[..count]
        .iter()
        .find(|entry| entry.device_path_str() == path)
    {
        if let Some(len) =
            build_trust_record_request(TRUST_REQUEST_KIND_CATALOGUE, entry.id_str(), generation, out)
        {
            return Some(len);
        }
    }
    build_trust_record_request(TRUST_REQUEST_KIND_PATH, path, generation, out)
}

/// What reading the durable trust ledger found.
pub(crate) enum TrustLedgerRead {
    /// The ledger file does not exist: the device has never recorded a
    /// decision. This is not an error -- a device that has trusted nothing
    /// holds nothing to restore.
    Absent,
    /// The ledger exists but could not be read as a whole: a short read, a
    /// size wider than the window, or a read the device refused. A partial
    /// read is refused because the tail of a truncated ledger is a decision
    /// nobody can vouch for.
    Unreadable,
    /// The ledger's bytes, `usize` of them.
    Read(usize),
}

/// Whether a filesystem error means the named path does not exist.
///
/// WHY this is restated here: the check is architecture-conditional (the
/// sovereign syscall vocabulary on x86, errno elsewhere), and the ledger is
/// read by one service and written by another, each stating its own findings.
fn ledger_file_absent(error: i64) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        error == -8
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        error == -2
    }
}

/// Reads the durable trust ledger whole, or says why it could not be.
fn read_trust_ledger_bytes(out: &mut [u8]) -> TrustLedgerRead {
    let mut stat_buf = [0u8; std::FILE_STAT_BYTES];
    let size = match std::fs_stat(PATH_MODEL_TRUST_LEDGER, &mut stat_buf) {
        Ok(_) => match std::FileStatRecord::parse(&stat_buf) {
            Some(record) => record.size,
            None => return TrustLedgerRead::Unreadable,
        },
        Err(error) if ledger_file_absent(error) => return TrustLedgerRead::Absent,
        Err(_) => return TrustLedgerRead::Unreadable,
    };
    if size == 0 {
        return TrustLedgerRead::Absent;
    }
    if size > out.len() as u64 {
        return TrustLedgerRead::Unreadable;
    }
    let fd = match std::fs_open(PATH_MODEL_TRUST_LEDGER, std::FS_READ) {
        Ok(fd) => fd,
        Err(_) => return TrustLedgerRead::Unreadable,
    };
    let read = std::fs_read(fd, out).unwrap_or(0);
    let _ = std::fs_close(fd);
    if read == 0 || read as u64 != size {
        return TrustLedgerRead::Unreadable;
    }
    TrustLedgerRead::Read(read)
}

/// Extends a rendered ledger with newlines up to the length of the file it
/// replaces, and returns the length to write.
///
/// WHY padding exists: the platform's filesystem has no truncate on write
/// open -- a write overwrites at the cursor and grows the file, never shrinks
/// it. A ledger rewritten shorter than its former self would therefore keep
/// the old tail at the end, and an old tail line for a removed decision would
/// parse as a decision that was never withdrawn. Padding the tail with
/// newlines overwrites the old bytes with empty lines, which the parser skips
/// and which state no decision.
///
/// WHY this is crate-visible: the padding is the one step of the ledger
/// rewrite the host suite can drive without a device -- the parser's half of
/// the guarantee (a padded tail states no decision) is pinned in the tests.
pub(crate) fn pad_trust_ledger_write(rendered: &mut [u8], len: usize, old_len: usize) -> usize {
    let total = len.max(old_len).min(rendered.len());
    for slot in rendered[len..total].iter_mut() {
        *slot = b'\n';
    }
    total
}

/// Writes the ledger file whole, reporting whether every byte landed.
fn write_trust_ledger_file(bytes: &[u8]) -> bool {
    let fd = match std::fs_open(PATH_MODEL_TRUST_LEDGER, std::FS_WRITE) {
        Ok(fd) => fd,
        Err(_) => return false,
    };
    let written = std::fs_write(fd, bytes).unwrap_or(0);
    let _ = std::fs_fsync(fd);
    let _ = std::fs_close(fd);
    written == bytes.len()
}

/// The ledger bytes after recording one decision into `existing`.
///
/// WHY a malformed existing ledger is healed rather than refused: a line this
/// reader cannot parse states no decision anyone made, and refusing every
/// later recording because of one corrupt line would mean trust stops
/// surviving restarts for good. The valid decisions are kept, the unreadable
/// line is dropped, and the next rewrite states only what can be honoured.
/// A file that is not this ledger at all (no readable header) is likewise
/// replaced: it states nothing this service could restore.
///
/// Returns the new length, or `None` when the decision cannot be recorded:
/// the ledger already holds as many decisions as the registry can admit, or
/// the window cannot hold the result.
pub(crate) fn ledger_after_trust_record(
    existing: &[u8],
    record: backend::TrustLedgerRecord,
    buf: &mut [u8],
) -> Option<usize> {
    let mut records = [backend::TrustLedgerRecord::empty(); backend::TRUST_LEDGER_MAX_RECORDS];
    let mut count = match backend::parse_trust_ledger(existing, &mut records) {
        Some((count, _refused)) => count,
        None => 0,
    };
    // WHY keyed by path: one model holds one decision. A later decision for
    // the same path replaces the earlier line -- the earlier decision named a
    // publication the device no longer holds, and a ledger that kept both
    // would state a decision the run gate would refuse anyway.
    match records[..count]
        .iter()
        .position(|entry| entry.source_str() == record.source_str())
    {
        Some(at) => records[at] = record,
        None => {
            if count == backend::TRUST_LEDGER_MAX_RECORDS {
                return None;
            }
            records[count] = record;
            count += 1;
        }
    }
    backend::render_trust_ledger(&records, count, buf)
}

/// The ledger bytes after removing one path's decision.
///
/// Returns `None` when the ledger holds no line for the path (nothing to
/// rewrite) or when the rewrite does not fit. WHY the removal happens at all:
/// a revoked publication's decision must not wait for a re-validation refusal
/// to stop being restorable -- uninstall withdraws the decision and the record
/// of it together, so the next boot restores nothing for a model the device
/// no longer holds.
pub(crate) fn ledger_after_trust_removal(
    existing: &[u8],
    path: &str,
    buf: &mut [u8],
) -> Option<usize> {
    let mut records = [backend::TrustLedgerRecord::empty(); backend::TRUST_LEDGER_MAX_RECORDS];
    let (count, _) = backend::parse_trust_ledger(existing, &mut records)?;
    // WHY index-based compaction: the records are `Copy`, so each is read out
    // before its slot is written, and no borrow outlives the assignment.
    let mut kept = 0usize;
    let mut removed = false;
    for index in 0..count {
        let record = records[index];
        if record.source_str() == path {
            removed = true;
            continue;
        }
        records[kept] = record;
        kept += 1;
    }
    if !removed {
        return None;
    }
    backend::render_trust_ledger(&records, kept, buf)
}

/// Records one trust decision the inference service handed over.
///
/// WHY the writer observes the publication before recording: the decision the
/// requester made named one generation, and the ledger must state the identity
/// the kernel measured for that generation -- not a digest carried in the
/// message, and not whatever happens to sit at the path now. A request whose
/// generation the device no longer publishes is refused: the decision it
/// names is a decision about bytes this device does not hold.
fn record_model_trust_request(payload: &[u8]) {
    let Some((kind, name, generation)) = parse_trust_record_request(payload) else {
        let _ = std::log(
            "[storaged] a trust-record request could not be read; nothing was recorded in the durable trust ledger.",
        );
        return;
    };
    // Resolve the name to the model path the platform acts on. WHY the
    // resolved path is copied into a fixed window: a catalogue entry's path
    // borrows the catalogue this call loaded, and the loaded catalogue must
    // not outlive the decision it resolved -- the window is the record's own
    // path width, which every platform path fits.
    let mut path_window = [0u8; 128];
    let path: &str = if kind == TRUST_REQUEST_KIND_CATALOGUE {
        let mut entries = [catalogue::ModelEntry::EMPTY; catalogue::MAX_MODELS];
        let count = catalogue::load(&mut entries);
        let resolved = entries[..count]
            .iter()
            .find(|entry| entry.id_str() == name)
            .map(|entry| entry.device_path_str());
        match resolved {
            Some(resolved) => {
                let bytes = resolved.as_bytes();
                if bytes.len() > path_window.len() {
                    let _ = std::log(&alloc::format!(
                        "[storaged] the catalogue's path for {} is wider than the ledger's record; nothing was recorded.",
                        name
                    ));
                    return;
                }
                path_window[..bytes.len()].copy_from_slice(bytes);
                match core::str::from_utf8(&path_window[..bytes.len()]) {
                    Ok(text) => text,
                    Err(_) => {
                        let _ = std::log(&alloc::format!(
                            "[storaged] the catalogue's path for {} is not text; nothing was recorded.",
                            name
                        ));
                        return;
                    }
                }
            }
            None => {
                let _ = std::log(&alloc::format!(
                    "[storaged] a trust-record request named a model the catalogue does not hold; nothing was recorded."
                ));
                return;
            }
        }
    } else {
        // WHY the name is used as it arrived: the request's own parser has
        // already bounded it to the request format's width and checked it is
        // text, and a path is the payload's own content -- there is no
        // catalogue to resolve it against.
        name
    };
    if !artifact_lifecycle::is_model_artifact_target(path) {
        let _ = std::log(&alloc::format!(
            "[storaged] a trust-record request named a path outside the model trees; nothing was recorded."
        ));
        return;
    }
    let Some(observed) = artifact_lifecycle::observe_published(path) else {
        let _ = std::log(&alloc::format!(
            "[storaged] the trust decision for {} named generation {}, but the device publishes nothing at that path; nothing was recorded.",
            path, generation
        ));
        return;
    };
    if observed.generation != generation {
        let _ = std::log(&alloc::format!(
            "[storaged] the trust decision for {} named generation {}, but the device publishes generation {} there; nothing was recorded.",
            path, generation, observed.generation
        ));
        return;
    }
    // WHY the record quotes the observed identity: for one immutable
    // generation the kernel's record is the identity every descriptor-bound
    // check compares against, so the ledger states exactly what the requester
    // verified -- no digest travels in the message to be trusted on arrival.
    let Some(record) = backend::TrustLedgerRecord::new(
        path,
        observed.payload_id,
        observed.size,
        observed.generation,
    ) else {
        let _ = std::log(&alloc::format!(
            "[storaged] the trust decision for {} could not be stated as a ledger record; nothing was recorded.",
            path
        ));
        return;
    };
    let mut existing = [0u8; backend::TRUST_LEDGER_WINDOW_BYTES];
    let old_len = match read_trust_ledger_bytes(&mut existing) {
        TrustLedgerRead::Absent => 0,
        TrustLedgerRead::Unreadable => {
            let _ = std::log(
                "[storaged] the durable trust ledger could not be read; it was not rewritten, because a rewrite would state a ledger this service cannot vouch for.",
            );
            return;
        }
        TrustLedgerRead::Read(len) => len,
    };
    let mut buf = [0u8; backend::TRUST_LEDGER_WINDOW_BYTES];
    let Some(len) = ledger_after_trust_record(&existing[..old_len], record, &mut buf) else {
        let _ = std::log(&alloc::format!(
            "[storaged] the trust decision for {} could not be recorded: the durable trust ledger is full or the record does not fit; nothing was recorded.",
            path
        ));
        return;
    };
    let total = pad_trust_ledger_write(&mut buf, len, old_len);
    if write_trust_ledger_file(&buf[..total]) {
        let _ = std::log(&alloc::format!(
            "[storaged] recorded the trust decision for {} in the durable trust ledger.",
            path
        ));
    } else {
        let _ = std::log(&alloc::format!(
            "[storaged] the durable trust ledger could not be written for {}; the decision will not survive a restart.",
            path
        ));
    }
}

/// Removes one model's line from the durable trust ledger after its
/// publication was revoked.
fn forget_model_trust_record(path: &str) {
    let mut existing = [0u8; backend::TRUST_LEDGER_WINDOW_BYTES];
    let old_len = match read_trust_ledger_bytes(&mut existing) {
        // A device that never recorded this model holds no line to forget.
        TrustLedgerRead::Absent => return,
        TrustLedgerRead::Unreadable => {
            let _ = std::log(
                "[storaged] the durable trust ledger could not be read; no trust record was removed from it.",
            );
            return;
        }
        TrustLedgerRead::Read(len) => len,
    };
    let mut buf = [0u8; backend::TRUST_LEDGER_WINDOW_BYTES];
    // `None` is the normal answer for a model whose decision was never
    // recorded, so it is silent; a removal that happened is stated.
    let Some(len) = ledger_after_trust_removal(&existing[..old_len], path, &mut buf) else {
        return;
    };
    let total = pad_trust_ledger_write(&mut buf, len, old_len);
    if write_trust_ledger_file(&buf[..total]) {
        let _ = std::log(&alloc::format!(
            "[storaged] removed the durable trust record for {} from the durable trust ledger.",
            path
        ));
    } else {
        let _ = std::log(&alloc::format!(
            "[storaged] the durable trust record for {} could not be removed; the next boot will re-validate it against a device that no longer holds the model.",
            path
        ));
    }
}

/// Re-validates one persisted decision against the device.
///
/// WHY this is the same verification a fresh decision passes: the record's
/// identity is checked through an opened descriptor exactly as
/// [`verified_open_model`] checks a registry entry -- generation binding,
/// digest and size, the stat comparison and the write-bit refusal -- through
/// [`open_descriptor_matches_expected`]. A record whose model changed (a
/// different digest or generation) or is missing fails here, and its model
/// refuses exactly as an untrusted model does.
fn revalidate_trust_record(record: &backend::TrustLedgerRecord) -> bool {
    let path = record.source_str();
    let fd = match std::fs_open(path, std::FS_READ) {
        Ok(fd) => fd,
        Err(_) => return false,
    };
    let verified = open_descriptor_matches_expected(path, fd, record.expected_identity()).is_some();
    let _ = std::fs_close(fd);
    verified
}

/// Admits persisted decisions into the registry after re-validation.
///
/// WHY validation runs before the registry is locked: the validator opens and
/// reads model files, and holding the registry's lock across a file read would
/// spin every other requester of the trust registry for as long as the read
/// takes.
///
/// WHY a record whose path is outside the model namespaces is refused without
/// consulting the validator: the ledger only ever holds decisions about model
/// publications, and a line naming another path states no decision the run
/// gate would honour. The refusal is the defense in depth for a ledger this
/// service did not write.
///
/// Returns `(admitted, refused)`. The summary is the caller's to log: this
/// function is the restore path boot uses and the host suite's seam into the
/// same logic with a simulated device.
pub(crate) fn restore_model_trust_records<F>(
    records: &[backend::TrustLedgerRecord],
    mut validate: F,
) -> (usize, usize)
where
    F: FnMut(&backend::TrustLedgerRecord) -> bool,
{
    let mut admitted = 0usize;
    let mut refused = 0usize;
    for record in records {
        let path = record.source_str();
        if path.is_empty() || !artifact_lifecycle::is_model_artifact_target(path) {
            refused += 1;
            let _ = std::log(&alloc::format!(
                "[aid] a persisted trust decision for {} was not admitted after restart: its path names no model artifact.",
                path
            ));
            continue;
        }
        if !validate(record) {
            refused += 1;
            let _ = std::log(&alloc::format!(
                "[aid] a persisted trust decision for {} was not admitted after restart: the model did not pass re-validation.",
                path
            ));
            continue;
        }
        let mut registry = PROVISIONED_MODELS.lock();
        if registry.provision_artifact(path, record.sha256, record.artifact_bytes, record.generation)
            && registry.mark_trusted(path)
        {
            admitted += 1;
        } else {
            refused += 1;
        }
    }
    (admitted, refused)
}

/// Restores trust decisions from the durable ledger at service start.
///
/// WHY this runs at startup and not on the first request: the first answer
/// must already agree with the device's durable records. A listing taken
/// before a restore would report a model installed -- which the kernel's
/// durable publications say -- while the run gate would still refuse it, and
/// the surface would contradict the gate in every boot until the person
/// re-made the decision.
///
/// WHY every restored decision is re-validated: a restored record is a claim
/// about bytes, and bytes change. Restore admits a record only when the
/// device still holds exactly the publication the decision named
/// ([`revalidate_trust_record`]); a changed or missing model refuses exactly
/// as an untrusted one does, and never inherits trust.
fn restore_model_trust() {
    let mut bytes = [0u8; backend::TRUST_LEDGER_WINDOW_BYTES];
    match read_trust_ledger_bytes(&mut bytes) {
        // A device that never recorded a decision holds nothing to restore,
        // and silence is the honest report of that.
        TrustLedgerRead::Absent => return,
        TrustLedgerRead::Unreadable => {
            let _ = std::log(
                "[aid] the durable trust ledger could not be read; no trust decision was restored.",
            );
            return;
        }
        TrustLedgerRead::Read(len) => {
            let mut records =
                [backend::TrustLedgerRecord::empty(); backend::TRUST_LEDGER_MAX_RECORDS];
            match backend::parse_trust_ledger(&bytes[..len], &mut records) {
                Some((0, 0)) => return,
                Some((count, refused_lines)) => {
                    if refused_lines > 0 {
                        let _ = std::log(&alloc::format!(
                            "[aid] the durable trust ledger held {} line(s) this reader refused; they state no decision and were not restored.",
                            refused_lines
                        ));
                    }
                    let (admitted, refused) =
                        restore_model_trust_records(&records[..count], revalidate_trust_record);
                    if admitted + refused > 0 {
                        let _ = std::log(&alloc::format!(
                            "[aid] restored {} trust decision(s) from the durable trust ledger; {} record(s) failed re-validation and were not admitted.",
                            admitted, refused
                        ));
                    }
                }
                None => {
                    let _ = std::log(
                        "[aid] the durable trust ledger is not a trust ledger this service reads; no trust decision was restored.",
                    );
                }
            }
        }
    }
}

/// Reclaims a loaded model's resource reservations from the broker ledger: its
/// resident bytes and every session bound to its handle. Returns sessions reaped.
pub fn unload_model_resources(model_handle: u64) -> usize {
    with_broker_ledger(|ledger| ledger.unload_model(model_handle))
}

/// Unloads a model from the backend and reclaims the ledger's reservation for it.
///
/// WHY both sides in one call: the backend holds the model's bytes and the
/// ledger holds the accounting for them, and a model unloaded on one side
/// alone leaves the other side charging for bytes nobody holds.
fn unload_model_everywhere(model_handle: u64) -> bool {
    GENERATIVE_STREAMED_READY.store(false, core::sync::atomic::Ordering::SeqCst);
    let unloaded = {
        let mut backend = NATIVE_GGUF_BACKEND.lock();
        backend.unload_active_model(model_handle)
    };
    unload_model_resources(model_handle);
    invalidate_resident_kv_cache_for(model_handle);
    unloaded
}

/// The refusal a model source earns under the trust gate, if any.
///
/// WHY the gate reads the registry and the publication identity but no model
/// bytes: a model the user has not trusted must not have its contents read at
/// all. The identity query opens a descriptor and asks the kernel which
/// generation it names; it does not read the payload.
pub fn model_trust_refusal(source: &str) -> Option<backend::TrustRefusal> {
    // WHY the gate says it is asking: the registry is shared with the install
    // path, and a request that stops here is a request waiting on a lock held
    // elsewhere. The line before the lock and the line after it are the only
    // thing that tells the two apart.
    let _ = std::log(&alloc::format!(
        "[aid] trust gate: asking the registry about {}.",
        source
    ));
    let (state, expected) = {
        let registry = PROVISIONED_MODELS.lock();
        (
            registry.trust_state(source),
            registry.expected_identity_for(source),
        )
    };
    let _ = std::log(&alloc::format!(
        "[aid] trust gate: the registry answered {:?}.",
        state
    ));
    if state == Some(backend::TrustState::Trusted) {
        // WHY the current publication is asked about even when the trust record
        // names no generation: a record that predates the lifecycle names
        // generation zero, and a publication that appeared at that path later
        // is an artifact that record never covered. The decision has to be made
        // again for it.
        if let Some(current) = artifact_lifecycle::observe_published(source) {
            let matches = expected.is_some_and(|(digest, size, generation)| {
                generation != 0
                    && generation == current.generation
                    && current.payload_id == digest
                    && current.size == size
            });
            if !matches {
                let _ = revoke_model_trust(source);
                return Some(backend::TrustRefusal::UserImported);
            }
        }
    }
    backend::trust_refusal(state)
}

/// The sentence a caller reads when the trust gate refuses a model.
///
/// WHY the reason is in the sentence: a refusal the caller cannot explain is a
/// refusal the caller cannot act on, and the two refusals have different next
/// moves -- a model the platform has never heard of has to be installed, while
/// a model the user imported has to be trusted before it runs.
///
/// WHY `kind` is a parameter: the generative route and the embedding route
/// answer with the same fact in their own words, and a caller that asked for a
/// vector is not answered in the words of a generation.
fn trust_refusal_notice<'a>(
    kind: &[u8],
    source: &str,
    refusal: backend::TrustRefusal,
    buf: &'a mut [u8],
) -> (u32, &'a [u8]) {
    let mut notice = Notice::new(buf);
    notice.word(kind);
    notice.word(b" refused: the model at ");
    notice.word(source.as_bytes());
    let status = match refusal {
        backend::TrustRefusal::NotProvisioned => {
            notice.word(
                b" is not a provisioned model, so no trust decision covers it; install it through the service to provision its bytes.",
            );
            std::ai::STATUS_UNAVAILABLE
        }
        backend::TrustRefusal::UserImported => {
            notice.word(
                b" is user-imported and holds no explicit trust decision, so it was not run; grant the model's trust to serve it.",
            );
            std::ai::STATUS_UNAVAILABLE
        }
    };
    (status, notice.finish())
}

/// The sentence the generative route sends when the device has no weights to run.
///
/// WHY the platform names no other provider: this platform has no inference
/// service outside the device it runs on, so a sentence that pointed at one
/// would name something that does not exist. The route's own truth is the
/// model file the user installed, and until there is one, the answer says
/// that.
fn generative_unavailable_notice() -> &'static [u8] {
    b"Generative stream unavailable: no model weights are installed on this device. Install a local model and grant it trust to generate here."
}

pub fn with_broker_ledger<F, R>(f: F) -> R
where
    F: FnOnce(&mut backend::BrokerLedger) -> R,
{
    let mut guard = BROKER_LEDGER.lock();
    // WHY the ledger's RAM baseline is refreshed from live telemetry on every
    // admission: the bytes this ledger accumulates are measured against a
    // free-RAM figure, and the figure was read once and then held for ever
    // while the rest of the device kept allocating. A numerator that only grows
    // against a frozen denominator refuses runs a device with free memory could
    // serve. The reading is the platform's own, so the ledger's comparison is
    // always against what the device reports now. A reading the platform
    // refuses leaves the previous figure in place -- the ledger rather than the
    // caller decides what to compare against, and it never invents a number.
    let read_free_ram = || match std::memory_telemetry() {
        Ok(telem) => Some(telem.free_bytes),
        Err(_) => None,
    };
    {
        if guard.is_none() {
            let (free_ram, total_ram) = match std::memory_telemetry() {
                Ok(telem) => (telem.free_bytes, telem.total_bytes),
                Err(_) => (1024 * 1024 * 1024, 1024 * 1024 * 1024),
            };
            let reserve = backend::foreground_ram_reserve(total_ram);
            *guard = Some(backend::BrokerLedger::new(free_ram, 0, reserve));
        }
        if let Some(free_ram) = read_free_ram() {
            guard.as_mut().unwrap().refresh_ram_available(free_ram);
        }
    }
    f(guard.as_mut().unwrap())
}

pub fn reset_broker_ledger(ram: u64, storage: u64, reserve: u64) {
    *BROKER_LEDGER.lock() = Some(backend::BrokerLedger::new(ram, storage, reserve));
}

/// Empties the provisioned-model registry.
///
/// WHY it exists: the registry is a process-wide record of what the user has
/// trusted, and a host test that trusts one path would otherwise leave that
/// trust standing for every test that runs after it.
#[cfg(test)]
pub fn reset_provisioned_models() {
    *PROVISIONED_MODELS.lock() = backend::ProvisionedRegistry::new();
}

pub fn reap_process(task_id: u64) {
    invalidate_resident_kv_cache_for_task(task_id);
    with_broker_ledger(|ledger| {
        let _ = ledger.reap_owner(task_id);
    });
    let mut backend = NATIVE_GGUF_BACKEND.lock();
    let _ = backend.reap_owner(task_id);
    let mut litert_backend = NATIVE_LITERTLM_BACKEND.lock();
    let _ = litert_backend.reap_owner(task_id);
}

pub fn reap_backend(backend_id: u32) {
    with_broker_ledger(|ledger| {
        let _ = ledger.reap_backend(backend_id);
    });
}

/// How many unrelated messages the daemon can hold while a generation runs.
///
/// WHY the number is named once and referenced by the ring's own arithmetic:
/// the bound is what makes a 17th concurrent request a refusal instead of a
/// silent drop, and a bound that lived in three places would let the ring grow
/// in one of them while a caller was still being answered from the others.
pub(crate) const DEFERRED_RING_CAPACITY: usize = 16;

/// Bounded circular ring buffer for deferred IPC messages.
/// Enforces O(1) FIFO enqueue and dequeue with zero heap allocation.
pub struct DeferredIpcQueue {
    head: usize,
    tail: usize,
    count: usize,
    entries: [Option<DeferredIpcEntry>; DEFERRED_RING_CAPACITY],
}

impl DeferredIpcQueue {
    pub const fn new() -> Self {
        const NONE_ENTRY: Option<DeferredIpcEntry> = None;
        Self {
            head: 0,
            tail: 0,
            count: 0,
            entries: [NONE_ENTRY; DEFERRED_RING_CAPACITY],
        }
    }

    pub fn push(&mut self, entry: DeferredIpcEntry) -> bool {
        if self.count >= DEFERRED_RING_CAPACITY {
            return false;
        }
        self.entries[self.tail] = Some(entry);
        self.tail = (self.tail + 1) % DEFERRED_RING_CAPACITY;
        self.count += 1;
        true
    }

    pub fn pop(&mut self) -> Option<DeferredIpcEntry> {
        if self.count == 0 {
            return None;
        }
        let item = self.entries[self.head].take();
        self.head = (self.head + 1) % DEFERRED_RING_CAPACITY;
        self.count -= 1;
        item
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.count
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn clear(&mut self) {
        for slot in self.entries.iter_mut() {
            *slot = None;
        }
        self.head = 0;
        self.tail = 0;
        self.count = 0;
    }
}

/// Deferred IPC message arriving while generative inference is active.
#[derive(Clone, Copy)]
pub struct DeferredIpcEntry {
    pub sender: u64,
    pub msg_type: u32,
    pub len: usize,
    pub payload: [u8; 1024],
}

static DEFERRED_QUEUE: TicketSpinLock<DeferredIpcQueue> =
    TicketSpinLock::new(DeferredIpcQueue::new());
pub static DEFERRED_IPC_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

pub fn push_deferred_ipc(sender: u64, msg_type: u32, data: &[u8]) -> bool {
    let mut entry = DeferredIpcEntry {
        sender,
        msg_type,
        len: data.len().min(1024),
        payload: [0u8; 1024],
    };
    entry.payload[..entry.len].copy_from_slice(&data[..entry.len]);

    let mut q = DEFERRED_QUEUE.lock();
    let pushed = q.push(entry);
    DEFERRED_IPC_COUNT.store(q.len(), core::sync::atomic::Ordering::Release);
    pushed
}

pub fn pop_deferred_ipc() -> Option<DeferredIpcEntry> {
    let mut q = DEFERRED_QUEUE.lock();
    let item = q.pop();
    DEFERRED_IPC_COUNT.store(q.len(), core::sync::atomic::Ordering::Release);
    item
}

pub fn clear_deferred_ipc() {
    let mut q = DEFERRED_QUEUE.lock();
    q.clear();
    DEFERRED_IPC_COUNT.store(0, core::sync::atomic::Ordering::Release);
}

/// How many messages this daemon consumed and could not answer for the caller.
///
/// WHY the count is public and monotonic: a caller that is refused is owed a
/// count of how often the daemon was not able to serve its messages, and a
/// console that showed only the individual refusals could not show a load that
/// is refusing every caller. It is a count of refusals this service made, not a
/// claim about how many callers there were.
pub static UNSERVED_IPC_REFUSALS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// What a loop does with a message it has taken out of the mailbox and cannot
/// act on right now.
///
/// WHY this is one decision in one place: four loops in this crate take messages
/// out of the kernel mailbox and then decide what to do with the ones they
/// cannot serve -- the generation poll inside `run_installed_generation`, the
/// inference service's own receive loop, and the two execution loops of
/// `run_agent`. The kernel's mailbox is a queue, so a receive consumes the
/// caller's request, and a caller whose message is consumed without an answer
/// waits for a reply that was never sent until its own timeout reports it. A
/// fifth loop that re-invents the rule is how this bug comes back.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum UnservedIpcAction {
    /// Hold the message so the daemon's own answer reaches the caller: the
    /// bounded ring has room and the same daemon drains it once the work in
    /// flight is finished.
    Defer,
    /// Answer the caller now, because holding it is impossible or because
    /// nothing this daemon does later would answer it.
    Refuse,
}

/// Whether a message this service took out of the mailbox carries a request
/// its dispatcher can act on.
///
/// WHY a model verb with no payload bytes is still a request: a listing names
/// no model, so its payload is empty, and a reader that dropped every empty
/// message would drop the one request that asks what the device holds. The
/// converse is what this guard exists for -- a message with no bytes and no
/// verb names nothing the dispatcher can answer, so an answer must be produced
/// by the loop that consumed it or not at all.
pub(crate) fn ipc_message_carries_a_request(len: usize, msg_type: u32) -> bool {
    len > 0 || model_ops::is_model_verb(msg_type)
}

/// The facts a loop knows about a message it consumed and cannot serve.
pub(crate) struct UnservedIpcFacts {
    /// The type the message carried.
    pub msg_type: u32,
    /// How many payload bytes it carried.
    pub len: usize,
    /// Whether the loop's daemon drains a deferral ring of its own, so a held
    /// message is really answered later rather than parked for ever.
    pub deferral_is_drained_here: bool,
    /// Whether the bounded ring still has room for one more entry.
    pub ring_has_room: bool,
    /// Whether the sender has standing to make this request of this daemon.
    pub sender_is_authorized: bool,
}

/// Decides what happens to a message a loop consumed and cannot act on.
///
/// WHY an unauthorized sender is refused before anything else is considered: a
/// message from a caller with no standing is not merely unactionable, it is a
/// request this daemon must not perform, and consuming it in silence leaves
/// that caller waiting on a refusal it never hears. Deferring it would only
/// postpone the same decision to a dispatcher that refuses it again.
///
/// WHY a loop with no deferral ring of its own always refuses: the ring this
/// crate owns is drained by the inference service's own loop (`run_ai`), so an
/// agent daemon that pushed into it would park the message in a queue nothing
/// it runs ever drains -- the same silent loss, hidden one layer deeper. The
/// caller is told instead.
///
/// WHY a message that carries no request is refused rather than deferred: the
/// service loop's own gate refuses an empty non-verb message as well, so
/// holding it in the ring would answer it with another silence later.
pub(crate) fn unserved_ipc_action(facts: &UnservedIpcFacts) -> UnservedIpcAction {
    if !facts.sender_is_authorized {
        return UnservedIpcAction::Refuse;
    }
    if !facts.deferral_is_drained_here || !facts.ring_has_room {
        return UnservedIpcAction::Refuse;
    }
    if !ipc_message_carries_a_request(facts.len, facts.msg_type) {
        return UnservedIpcAction::Refuse;
    }
    UnservedIpcAction::Defer
}

/// Answers a caller whose message this daemon consumed and could not serve.
///
/// WHY the answer travels under the caller's own message type: the type is how
/// a caller correlates a reply with the request it sent, and a refusal that
/// arrived under a different type would read as an answer to something else.
///
/// WHY the caller passes its own status vocabulary: the inference service
/// answers in the shared `ai` status codes and the agent daemon answers in its
/// own ack codes, and a caller reading one service's codes in the other
/// service's answer would be told the wrong thing. The count records that a
/// refusal was made either way.
///
/// WHY the reason is short: the reply travels the inline mailbox, whose payload
/// the platform bounds at 64 bytes, and a notice longer than that is refused by
/// the boundary instead of being delivered -- a refusal that does not arrive is
/// the silence this function exists to end. A reason this long is 28 bytes and
/// the frame around it is 52, so it travels whole; a longer one would reach
/// `emit_response_as`, which now marks the cut rather than dropping the frame.
pub(crate) fn refuse_unserved_ipc(
    sender_task_id: u64,
    msg_type: u32,
    status: u32,
    reason: &[u8],
    tx_buf: &mut [u8; 1024],
) {
    if sender_task_id == 0 {
        return;
    }
    UNSERVED_IPC_REFUSALS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    emit_response_as(sender_task_id, status, msg_type, reason, tx_buf);
}

/// Whether the inference service's deferral ring still has room for one entry.
pub(crate) fn deferred_ring_has_room() -> bool {
    DEFERRED_IPC_COUNT.load(core::sync::atomic::Ordering::Acquire) < DEFERRED_RING_CAPACITY
}

/// The refusal a caller reads while a generative pass is running and its request
/// cannot be held for the service loop's own answer.
pub(crate) const UNANSWERED_DURING_GENERATION: &[u8] = b"busy: generation in progress";
/// The refusal a caller reads when its message carried no request the service
/// dispatcher can answer.
pub(crate) const UNANSWERED_NO_REQUEST: &[u8] = b"no request in this message";
/// The refusal a caller reads when it has no standing to make this request.
pub(crate) const UNAUTHORIZED_CALLER_REFUSAL: &[u8] = b"unauthorized caller";
/// The refusal a caller reads while the agent daemon is executing a plan step.
pub(crate) const AGENT_STEP_RUNNING_REFUSAL: &[u8] = b"agent step running";
/// The agent daemon's own ack code for "the device cannot serve this now",
/// which is the code its existing `DEVICE_LOCKED` and `MEMORY_UNAVAILABLE`
/// answers already use.
pub(crate) const AGENT_ACK_UNAVAILABLE: u32 = 4;
/// The agent daemon's own ack code for a caller with no standing to ask, which
/// is the code its existing `UNAUTHORIZED_CALLER` answers already use.
pub(crate) const AGENT_ACK_UNAUTHORIZED: u32 = 3;

/// Set when a model file has reached the model namespace since the last probe.
///
/// WHY a flag and not a re-probe inside the answer: the probe parses a header at
/// each candidate path, and the install answer is a measurement of a directory,
/// not of an engine. The service loop re-probes on its next pass, so an install
/// takes effect without the service being restarted -- which is the difference
/// between the screen saying "no weights" about a file it installed a moment ago.
static MODEL_NAMESPACE_CHANGED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Records that the model namespace holds something different from what it
/// held a moment ago.
///
/// WHY a flag and not a re-probe inside the answer: the probe parses a header at
/// each candidate path, and the answer to a model request is a measurement of
/// the namespace, not of an engine. The service loop re-probes on its next
/// pass, so an install takes effect without the service being restarted --
/// which is the difference between the screen saying "no weights" about a file
/// it installed a moment ago.
pub(crate) fn note_model_namespace_changed() {
    MODEL_NAMESPACE_CHANGED.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// How many times an install answer re-reads the model namespace before it
/// reports what it found.
///
/// WHY a bound: the service that copies the file holds no send authority and
/// cannot acknowledge, so the only sign that bytes arrived is the directory's own
/// listing -- and this service answers every other query from the same loop, so
/// waiting for one install cannot become an unbounded wait.
const INSTALL_WAIT_PASSES: usize = 4096;

/// The generative model the device publishes, and the identity of that
/// publication.
///
/// WHY the probe decides which path: the generative route serves the model
/// whose header parses first in its own candidate order, so a trust decision
/// made about any other file would be a decision about a model nobody is about
/// to run.
///
/// WHY a publication is required: an ordinary file in the model namespace is
/// bytes the kernel never measured, and granting trust to it would be a
/// decision about a payload with no identity to repeat the decision against.
/// The kernel's publication carries exactly that identity.
fn published_generative_model() -> Option<(&'static str, artifact_lifecycle::PublishedArtifact)> {
    let (_header, path) = gguf::probe_generative_model().ok()?;
    let identity = artifact_lifecycle::observe_published(path)?;
    Some((path, identity))
}

/// Asks the storage service to move a model file, then answers with what the
/// model namespace is measured to hold.
///
/// WHY the answer is a measurement rather than a relay: nothing comes back from
/// the storage service, so any reason given here -- no space, permission denied,
/// a bad path -- would be invented. What can be stated is how many bytes the
/// model namespace holds against how many the source file's listing stated, which
/// is the whole difference between "the file is on the device" and "the copy
/// stopped part-way through".
fn install_model_file(sender_task_id: u64, tx_buf: &mut [u8; 1024]) {
    let mut source = [0u8; 96];
    let source_model = gguf::find_installable_model(&mut source);
    let stated_size = source_model.map_or(0, |(_, size)| size);
    let mut stat_buf = [0u8; std::FILE_STAT_BYTES];
    let local_present = std::fs_stat(gguf::PATH_LOCAL_MODEL_DATA, &mut stat_buf).is_ok();
    let before = artifact_lifecycle::observe_published(gguf::PATH_LOCAL_MODEL_DATA);
    // An imported source requests a replacement, so the generation that
    // existed before the request cannot be its acknowledgement. With no source,
    // an already-published local slot is an adoption of that exact generation;
    // an ordinary legacy slot is still a first publication.
    let after_generation = if source_model.is_none() && before.is_some() {
        None
    } else {
        Some(before.map_or(0, |identity| identity.generation))
    };
    // WHY the device's own generative publication is adopted when there is
    // neither an import document nor a local slot: this request is the person's
    // trust decision for the model the generative route will run, and that
    // model is the one the probe names. A device whose generative weights are
    // provisioned in the model namespace already holds a kernel publication of
    // them, and a route that could only ever publish and trust a file moved out
    // of the import trees would answer "nothing to install" about the very
    // model it is about to serve -- leaving the trust gate to refuse it
    // forever, with no request that could ever change the answer.
    //
    // WHY the decision is made here and not in the storage service: there is no
    // file to move, so there is no lifecycle transaction to ask for, and the
    // one thing the request still has to do is name a publication the kernel
    // measured. That naming is what `trust_current_published_artifact` does
    // with the descriptor-bound identity.
    if source_model.is_none() && !local_present {
        if let Some((path, identity)) = published_generative_model() {
            let outcome = if trust_current_published_artifact(
                path,
                (identity.size, identity.payload_id, identity.generation),
            )
            .is_some()
            {
                // WHY the namespace is marked changed: the re-probe is what
                // makes this route's next answer come from the model the person
                // has just trusted instead of the probe it took before the
                // decision existed.
                MODEL_NAMESPACE_CHANGED.store(true, core::sync::atomic::Ordering::Relaxed);
                InstallOutcome::Installed(identity.size)
            } else {
                InstallOutcome::AdoptionRefused
            };
            let mut text = [0u8; 256];
            let (status, message) = install_notice(outcome, path.as_bytes(), &mut text);
            if !stream_answer(sender_task_id, status, MSG_TYPE_INSTALL_CHUNK, message) {
                emit_response_as(sender_task_id, status, MSG_TYPE_INSTALL, message, tx_buf);
            }
            return;
        }
        let mut text = [0u8; 256];
        let (status, message) = install_notice(
            InstallOutcome::NothingToInstall,
            gguf::PATH_LOCAL_MODEL_DATA.as_bytes(),
            &mut text,
        );
        if !stream_answer(sender_task_id, status, MSG_TYPE_INSTALL_CHUNK, message) {
            emit_response_as(sender_task_id, status, MSG_TYPE_INSTALL, message, tx_buf);
        }
        return;
    }

    if std::ipc_send(std::ai::SERVICE_STORAGE_TASK_ID, MSG_TYPE_INSTALL, b"INSL").is_err() {
        let mut text = [0u8; 256];
        let (status, message) = install_notice(
            InstallOutcome::RequestRefused,
            gguf::PATH_LOCAL_MODEL_DATA.as_bytes(),
            &mut text,
        );
        if !stream_answer(sender_task_id, status, MSG_TYPE_INSTALL_CHUNK, message) {
            emit_response_as(sender_task_id, status, MSG_TYPE_INSTALL, message, tx_buf);
        }
        return;
    }

    let mut published = None;
    for _ in 0..INSTALL_WAIT_PASSES {
        if let Some(identity) = artifact_lifecycle::observe_published(gguf::PATH_LOCAL_MODEL_DATA) {
            let is_new_generation = model_ops::publication_satisfies(&identity, after_generation);
            if is_new_generation {
                published = Some(identity);
                break;
            }
        }
        std::yield_now();
    }

    let outcome = match published {
        Some(identity) => {
            // The install is the user's trust decision for this exact kernel
            // publication. A later generation at the same path receives a
            // fresh decision.
            if trust_current_published_artifact(
                gguf::PATH_LOCAL_MODEL_DATA,
                (identity.size, identity.payload_id, identity.generation),
            )
            .is_some()
            {
                MODEL_NAMESPACE_CHANGED.store(true, core::sync::atomic::Ordering::Relaxed);
                InstallOutcome::Installed(identity.size)
            } else {
                InstallOutcome::AdoptionRefused
            }
        }
        None if source_model.is_some() => InstallOutcome::Absent(stated_size),
        None => InstallOutcome::PublicationIncomplete,
    };

    let mut text = [0u8; 256];
    let (status, message) =
        install_notice(outcome, gguf::PATH_LOCAL_MODEL_DATA.as_bytes(), &mut text);
    if !stream_answer(sender_task_id, status, MSG_TYPE_INSTALL_CHUNK, message) {
        emit_response_as(sender_task_id, status, MSG_TYPE_INSTALL, message, tx_buf);
    }
}

/// What an install can honestly say about the model namespace.
#[derive(Clone, Copy)]
enum InstallOutcome {
    /// No source tree holds a readable model and the local slot holds no file.
    NothingToInstall,
    /// The kernel would not deliver the request to the storage service.
    RequestRefused,
    /// The kernel published the artifact and the trust decision names that
    /// exact generation, whether the request moved the file or adopted the
    /// publication the device already held.
    Installed(u64),
    /// No publication was observed for the imported source.
    Absent(u64),
    /// The local slot held an older ordinary file, but no publication of it
    /// completed.
    PublicationIncomplete,
    /// The publication exists, but the trust decision could not name it.
    AdoptionRefused,
}

/// Pairs an install outcome with the status code and sentence it is reported as.
///
/// WHY the pairing is one function: the two numbers it puts next to each other --
/// what the source file's listing stated and what the model namespace now reports
/// -- are the entire claim, and a sentence that said "installed" over a copy that
/// stopped part-way is exactly the lie the Platform Truth Contract forbids.
fn install_notice<'a>(
    outcome: InstallOutcome,
    path: &'a [u8],
    out: &'a mut [u8],
) -> (u32, &'a [u8]) {
    let mut notice = Notice::new(out);
    let status = match &outcome {
        InstallOutcome::NothingToInstall => {
            // WHY the sentence names both: this answer is reached when the
            // device holds no published generative model AND no import
            // document and no local slot. A sentence that mentioned only the
            // folders would leave a reader who has a published model on the
            // device looking for it in the wrong place.
            notice.word(
                b"Nothing to install: no model is published, and the download and incoming folders hold no readable .gguf.",
            );
            std::ai::STATUS_UNAVAILABLE
        }
        InstallOutcome::RequestRefused => {
            notice.word(b"Install refused: the storage service would not take the request.");
            std::ai::STATUS_ERROR
        }
        InstallOutcome::Installed(size) => {
            // WHY the path is named rather than recited: the sentence is the
            // only place the reader learns which file the trust decision
            // covers, and a decision made about the device's own generative
            // model is not the sentence about a file moved out of the import
            // trees. Naming a path the bytes are not at is the lie this notice
            // exists to avoid.
            notice.word(b"Model file published and trusted: ");
            notice.byte_count(*size);
            notice.word(b" bytes at ");
            notice.word(path);
            notice.word(b".");
            std::ai::STATUS_SUCCESS
        }
        InstallOutcome::Absent(stated) => {
            notice.word(b"Install did not reach the device: no model publication of the ");
            notice.byte_count(*stated);
            notice.word(b" source bytes was observed.");
            std::ai::STATUS_ERROR
        }
        InstallOutcome::PublicationIncomplete => {
            notice.word(
                b"Install did not reach the device: the local model slot did not receive a complete kernel publication.",
            );
            std::ai::STATUS_ERROR
        }
        InstallOutcome::AdoptionRefused => {
            notice.word(
                b"Install did not reach the device: the published model could not be bound to the trust decision.",
            );
            std::ai::STATUS_ERROR
        }
    };
    (status, notice.finish())
}

// ---------------------------------------------------------------------------
// The embedding arm's branches: which one runs, and what its reply may claim.
//
// WHY the decision is a function of inputs rather than a chain of `if`s inside
// the arm: the arm used to answer the lexical projection with `status: 0` and a
// caller could not tell it from weights. A status chosen at the point a vector
// is emitted is a status a reader cannot check ahead of time, so the three
// outcomes are named here, the decision that picks between them reads no file
// and makes no syscall, and `host_test_the_branch_selection` proves the mapping
// from inputs to branch. The arm then reports whichever branch it executed.
// ---------------------------------------------------------------------------

/// The longest token-id stream one embedding request is answered with.
///
/// WHY a bound: the streamed run steps the whole graph once per position, so an
/// unbounded stream is an unbounded request -- and `aid` answers every other
/// query from the same loop that request blocks.
///
/// WHY the bound is not also what a caller can send: the ids reach this service in
/// the tail of an IPC message, and the kernel cuts a message at the payload cap in
/// `kernel/src/ipc/mod.rs`; the request header takes the first bytes of that cap, so
/// a caller today delivers ten ids whole and no more, however large the number below
/// is. A request past that point arrives cut and is refused as `InputTruncated`
/// before this ceiling is ever reached. Moving this number therefore says nothing
/// about what the device can actually ask for: it only becomes reachable when the ids
/// travel on the shared-memory pipe the answers already use, and the notice that
/// offers a caller "a token-id stream of your own" is offering the ten the mailbox
/// carries until then.
const EMBED_TOKEN_IDS_MAX: usize = 512;

/// Which of the three answers an embedding request gets.
#[derive(Debug, Clone, Copy, PartialEq)]
enum EmbeddingPlan {
    /// The installed file's tensors, read block by block and run over the token
    /// ids the caller supplied. Answers `STATUS_SUCCESS`.
    RunInstalledFile,
    /// `embedding::compute_embedding_768`, the lexical hash projection. Answers
    /// `STATUS_BASELINE_LEXICAL` -- the status the projection always deserved and
    /// never carried.
    LexicalBaseline,
    /// Nothing runs; the notice names the gap.
    Refuse(EmbeddingGap),
}

/// The gap that stopped an embedding reply.
///
/// WHY no `Eq`: `VocabularyRefused` carries a `TokenizerError`, which carries a
/// `GgufError`, and that enum refuses the derive because a refusal can name a
/// declared float. A gap is compared for the notice a test reads, not used as an
/// equivalence class, so `PartialEq` is the whole of what it needs.
#[derive(Debug, Clone, Copy, PartialEq)]
enum EmbeddingGap {
    /// The caller demanded physical weights and the probe found no file.
    NoWeights,
    /// Weights are on the device, the caller demanded them, and the text-to-id
    /// mapping never produced a stream to run. Until now this was the whole story:
    /// `tokenizer::encode` matched thirty hard-coded subwords at invented ids
    /// against a file stating 262,144 tokens, so the gap was the mapping itself and
    /// the reply said so instead of paying it with a fabricated one.
    ///
    /// The mapping now exists (`tokenizer::FileTokenizer` builds it from the
    /// installed file's own `tokenizer.ggml.tokens`, scores, token types and special
    /// ids), so this variant means the narrower and still real thing: the file was
    /// there, the table was attempted, and it produced nothing. The notice says
    /// which, because "no mapping" and "this file gave no usable mapping" have
    /// different next moves -- install a model, or read the refusal's numbers.
    NoVocabTokenizer,
    /// The table was built and the prompt segmented, but the segmentation is
    /// `needed` positions and the run answers at most `bound`. Carries both numbers
    /// rather than truncating: a cut-off id stream is a different prompt, and the
    /// engine would return a real vector for it under a neural label.
    IdStreamFull(usize, usize),
    /// The table itself refused. Carries the `TokenizerError`, which already names
    /// its own two numbers for every bound it enforces.
    VocabularyRefused(tokenizer::TokenizerError),
    /// The request declared `declared` input bytes and the transport delivered
    /// `arrived`. A message is cut at sixty-four bytes by the kernel's own IPC
    /// payload cap, so a prompt longer than the room left behind the header reaches
    /// this service as a whole header plus a piece of the text.
    ///
    /// WHY this is a refusal rather than an answer from what arrived: the bytes in
    /// front of the arm are then the caller's `model_id`, `target_dim`, `input_len`,
    /// `flags` and `input_offset`, and a vocabulary segments header bytes exactly as
    /// readily as prose. The vector that comes out is real arithmetic over the wrong
    /// bytes, filed under this request -- which is the same harm `IdStreamFull`
    /// exists to stop, one layer down, on the way in rather than in the segmentation.
    /// Both counts go back to the caller because "shorten the prompt" is only
    /// actionable if the caller can see how much room the transport leaves.
    InputTruncated(usize, usize),
    /// The strict-neural flag was set and the request carries neither text nor
    /// token ids: `input_len` zero with no input byte behind the header.
    ///
    /// WHY this is its own gap rather than a case of `NoVocabTokenizer`: that
    /// variant's sentence tells the caller its request "carries text, not token
    /// ids" and offers two next moves -- send a token-id stream, or drop the flag
    /// and take the labelled lexical baseline. A caller that sent nothing can take
    /// neither. The mapping is not the gap here, and neither is the flag: there is
    /// no query for a neural run or for a lexical projection to work on, so the
    /// baseline guidance would be advice to do the same nothing differently. The
    /// refusal names the state the payload is actually in.
    EmptyRequest,
}

/// Do these bytes read as an `AiInferenceRequest`, setting length aside?
///
/// WHY the three are the test: the arm has always had to tell a request header from
/// a raw text query, and it does it by asking whether the fields could have been
/// written by the SDK -- a model id inside the table, a dimension the SDK names, a
/// flag word that fits its own byte. `model_id` is the first four bytes, so any
/// printable text fails it: `b"quer"` read little-endian is 1,919,251,825. The
/// function is the arm's own three clauses, shared with `declared_input_overrun`
/// below so the two cannot drift -- a guard that refused payloads the parse would
/// never have accepted would start refusing prose.
fn payload_is_header_shaped(req: &std::ai::AiInferenceRequest) -> bool {
    (req.model_id <= 16)
        && (req.target_dim == 0 || std::ai::MatryoshkaDim::from_u32(req.target_dim).is_some())
        && (req.flags <= 255)
}

/// Do these bytes read as an `AiInferenceRequest` on the generative route?
///
/// WHY this is not `payload_is_header_shaped`: the two routes ask different
/// questions of a header, and each guard has to answer its own route's. The
/// embedding arm reads `target_dim` and picks a projection width from it, so a
/// dimension the SDK never names means those bytes were not an embedding request;
/// a generation has no output dimension to name, so its parse -- and therefore its
/// guard -- must ask nothing of that field, or a request whose author left a
/// dimension in would go unanswered by a route that has no use for it.
///
/// The two clauses this does share with `extract_prompt_text` are shared by
/// construction: that parse calls this function, so a payload cannot be refused as
/// a cut prompt by a guard and read as prose by the parse, nor the other way round.
fn generative_payload_is_header_shaped(req: &std::ai::AiInferenceRequest) -> bool {
    (req.model_id <= 16) && (req.flags <= 255)
}

/// Was this payload a request whose input did not all arrive, measured by the
/// clauses of the route that is asking?
///
/// `Some((declared, arrived))` for a payload the route reads as a header and which
/// states an input length larger than the bytes holding it. `arrived` is the input
/// region the payload has, which is what the caller can compare against its own
/// prompt; the header is not counted in it.
///
/// WHY a function rather than a clause inside each arm's parse: the parse's answer
/// to an over-long declaration is to ignore the header (embedding) or to clamp to
/// the bytes it has (generation), and both defaults leave a service answering from
/// bytes the caller never sent. The event has to be named, not worked around.
///
/// WHY the shape is the only parameter: the length comparison is the same
/// arithmetic on the same wire layout for both routes, and it is the clause sets
/// that differ. Putting the shared half in one body is what keeps a fix to the
/// comparison from being applied to one route and forgotten on the other.
fn declared_overrun(
    payload: &[u8],
    shape: impl Fn(&std::ai::AiInferenceRequest) -> bool,
) -> Option<(usize, usize)> {
    let hdr = core::mem::size_of::<std::ai::AiInferenceRequest>();
    if payload.len() < hdr {
        return None;
    }
    let req = unsafe {
        core::ptr::read_unaligned(payload.as_ptr() as *const std::ai::AiInferenceRequest)
    };
    let arrived = payload.len() - hdr;
    if shape(&req) && (req.input_len as usize) > arrived {
        Some((req.input_len as usize, arrived))
    } else {
        None
    }
}

/// The embedding arm's cut test, with the embedding arm's clauses.
fn declared_input_overrun(payload: &[u8]) -> Option<(usize, usize)> {
    declared_overrun(payload, payload_is_header_shaped)
}

/// The generative arm's cut test, with the generative arm's clauses.
///
/// WHY a second name rather than a call with an argument at the site: each arm
/// reads the predicate its own parse uses, and a call site that named the shape
/// inline could be pointed at the other route's function without a reader noticing.
fn declared_prompt_overrun(payload: &[u8]) -> Option<(usize, usize)> {
    declared_overrun(payload, generative_payload_is_header_shaped)
}

/// Does this payload claim to be a strict-neural request that carries nothing?
///
/// `true` only for a header this arm's own parse would have trusted, with the
/// strict-neural flag set, an `input_len` of zero and no input byte behind it -- so
/// neither of the two things a strict request can carry (text, token ids) is
/// present. Bytes after the header are the query the parse takes, so a header
/// declaring zero input in a longer buffer is not an empty request; and prose that
/// happens to be twenty-four bytes fails the shape test, exactly as it does in the
/// parse, rather than being refused for a header nobody sent.
///
/// WHY the flag word alone is not enough: with `input_len` zero the parse falls
/// back to the whole payload, and on a buffer that is only the header that leaves
/// `model_id`, `target_dim`, `input_len`, `flags` and `input_offset` as the query.
/// A device holding the installed file segments those bytes with no complaint --
/// they are bytes -- so the request the caller sent as nothing would be answered as
/// a prompt about the request's own header. That is why this is a guard on the
/// payload, placed ahead of the id read and the mapping like
/// `declared_input_overrun`, and not a rewording of a branch the file can overrule.
fn strict_neural_request_is_empty(payload: &[u8]) -> bool {
    let hdr = core::mem::size_of::<std::ai::AiInferenceRequest>();
    if payload.len() != hdr {
        return false;
    }
    let req = unsafe {
        core::ptr::read_unaligned(payload.as_ptr() as *const std::ai::AiInferenceRequest)
    };
    payload_is_header_shaped(&req)
        && (req.flags & std::ai::FLAG_STRICT_NEURAL) != 0
        && req.input_len == 0
}

/// Picks the branch from the inputs, before anything is opened.
///
/// `token_id_count` is `Some(n)` only when the request carried a whole number of
/// little-endian `u32` ids under the token-id flag and the bound accepted them.
fn plan_embedding_run(
    weights_present: bool,
    token_id_count: Option<usize>,
    strict_neural_required: bool,
) -> EmbeddingPlan {
    match (weights_present, token_id_count, strict_neural_required) {
        // Ids the caller owns plus a file the probe read: the engine runs.
        (true, Some(_), _) => EmbeddingPlan::RunInstalledFile,
        // Weights demanded, text supplied, and nothing maps one to the other.
        (true, None, true) => EmbeddingPlan::Refuse(EmbeddingGap::NoVocabTokenizer),
        (false, Some(_), true) => EmbeddingPlan::Refuse(EmbeddingGap::NoWeights),
        (false, None, true) => EmbeddingPlan::Refuse(EmbeddingGap::NoWeights),
        // Nothing demanded weights, so a labelled baseline still answers the
        // query -- which is the difference between refusing and lying.
        _ => EmbeddingPlan::LexicalBaseline,
    }
}

/// What the arm's attempt to map a text to the installed file's ids produced.
///
/// WHY a type rather than an `Option<TokenIds>`: "not attempted", "encoded", "too
/// many positions" and "the file gave no table" are four different answers, and the
/// status a reply carries has to follow whichever one actually happened. Collapsing
/// them to `None` is how a lexical answer keeps a neural label -- the failure this
/// crate's whole status discipline exists to stop.
#[derive(Clone, Copy)]
enum TextIds {
    /// The caller sent its own ids, or sent no text, so no mapping was needed.
    NotAttempted,
    /// The installed file's own table segmented the text; `ids` are its ids.
    ///
    /// WHAT THIS IS EVIDENCE OF, AND WHAT IT IS NOT: the ids came out of a table
    /// built from this file's declared vocabulary, so they address rows the file
    /// has. It is NOT a claim that they are the ids this architecture's reference
    /// tokenizer would have chosen -- `tokenizer.rs` states why that parity is not
    /// measurable on this host, and nothing here says otherwise.
    Encoded { ids: TokenIds },
    /// The segmentation is `needed` positions against a run answering `bound`.
    TooManyIds { needed: usize, bound: usize },
    /// The file refused to yield a table.
    Refused(tokenizer::TokenizerError),
}

impl TextIds {
    fn ids(&self) -> Option<TokenIds> {
        match *self {
            Self::Encoded { ids } => Some(ids),
            _ => None,
        }
    }
}

/// Folds what the mapping produced into the branch the reply will take.
///
/// WHY this is separate from `plan_embedding_run` and pure: the planner picks the
/// branch from inputs a reader can check before anything is opened, and the mapping
/// can only be attempted once a file is opened. Splitting the two keeps the
/// contract gate's rule -- the decision is a function of its named inputs, no file
/// access inside it -- and puts the one input the file can change, the mapping's
/// result, in a function the host can prove from a table too.
///
/// The direction it can move a plan is one-way and it is only ever up-or-sideways
/// from `LexicalBaseline`: an encoded stream earns the file-backed branch, and a
/// refusal costs the strict-neural caller its answer. A caller who did not demand
/// neural weights keeps the labelled baseline, because that is still an honest
/// reply and refusing it would be a worse service, not a truer one.
fn apply_file_vocabulary(plan: EmbeddingPlan, text: &TextIds) -> EmbeddingPlan {
    match (plan, text) {
        // The mapping answered with ids the installed file's own vocabulary
        // declares, so the run it enables is the run both callers wanted: the one
        // that never demanded weights takes it as a better labelled answer, and the
        // one that demanded weights stops being refused for a mapping that no longer
        // has to be invented.
        (EmbeddingPlan::LexicalBaseline, TextIds::Encoded { .. }) => {
            EmbeddingPlan::RunInstalledFile
        }
        (EmbeddingPlan::Refuse(EmbeddingGap::NoVocabTokenizer), TextIds::Encoded { .. }) => {
            EmbeddingPlan::RunInstalledFile
        }

        // The strict caller is refused by the refusal that actually stopped it, with
        // its numbers, instead of by the general "no mapping" the planner could only
        // guess at before the file was opened.
        (
            EmbeddingPlan::Refuse(EmbeddingGap::NoVocabTokenizer),
            TextIds::TooManyIds { needed, bound },
        ) => EmbeddingPlan::Refuse(EmbeddingGap::IdStreamFull(*needed, *bound)),
        (EmbeddingPlan::Refuse(EmbeddingGap::NoVocabTokenizer), TextIds::Refused(error)) => {
            EmbeddingPlan::Refuse(EmbeddingGap::VocabularyRefused(*error))
        }

        // Anything else keeps the branch the inputs chose. A caller who never
        // demanded weights is not deprived of the labelled baseline because this
        // file's table was short, oversized or absent: that refusal would name a gap
        // the caller does not care about and answer nothing where an honest answer
        // was already available.
        (EmbeddingPlan::RunInstalledFile, _) => EmbeddingPlan::RunInstalledFile,
        (EmbeddingPlan::Refuse(gap), _) => EmbeddingPlan::Refuse(gap),
        (EmbeddingPlan::LexicalBaseline, _) => EmbeddingPlan::LexicalBaseline,
    }
}

/// A bounded token-id stream, held on the stack rather than the heap.
#[derive(Clone, Copy)]
struct TokenIds {
    ids: [u32; EMBED_TOKEN_IDS_MAX],
    len: usize,
}

impl TokenIds {
    fn as_slice(&self) -> &[u32] {
        &self.ids[..self.len]
    }
}

/// Maps a text to the installed file's own ids, from a table read out of that file.
///
/// WHY the table is built here and dropped when this returns: `FileTokenizer` holds
/// a vocabulary on the heap -- for the installed file, the five parts priced out of
/// the real bytes in `tokenizer::TOKENIZER_HEAP_BUDGET`'s doc -- and the `aid` loop
/// has no place to keep one between requests without a lock,
/// which the platform's rule says a request path does not take. So the mapping is
/// paid for per request, its cost is bounded by `tokenizer::dynamic_tokenizer_heap_budget`
/// -- which is the guest's own reported free bytes clamped to
/// `tokenizer::TOKENIZER_HEAP_BUDGET`, read again for this request because nothing
/// here holds a table between two -- and its refusal names both numbers instead of
/// half-building a table.
///
/// WHY `NotAttempted` before the file is even opened: the caller's own ids beat
/// anything computed here, and an empty query has nothing to map. Reaching for a
/// vocabulary in either case would open a file to answer a question not asked.
fn encode_with_installed_file(path: &str, text: &[u8]) -> TextIds {
    if path.is_empty() || text.is_empty() {
        return TextIds::NotAttempted;
    }
    let table = match get_or_build_resident_tokenizer(path) {
        Ok(table) => table,
        Err(error) => return TextIds::Refused(error),
    };
    let mut ids = [0u32; EMBED_TOKEN_IDS_MAX];
    match table.encode(text, &mut ids) {
        // `encode` answers `Ok` only for a segmentation that fit the buffer, so no
        // count here can exceed the array it was written into.
        Ok(len) => TextIds::Encoded {
            ids: TokenIds { ids, len },
        },
        Err(tokenizer::EncodeError::BeyondBuffer { needed, bound }) => {
            TextIds::TooManyIds { needed, bound }
        }
    }
}

/// Reads the caller's token ids, or reports that these bytes are not a stream.
///
/// `None` for an empty input, a byte count that is not a whole number of `u32`s,
/// and a stream past `EMBED_TOKEN_IDS_MAX`: all three are refusals to run rather
/// than reasons to invent ids, and none of them is text the arm should tokenize.
fn read_token_ids(input: &[u8]) -> Option<TokenIds> {
    if input.is_empty() || input.len() % 4 != 0 {
        return None;
    }
    let count = input.len() / 4;
    if count > EMBED_TOKEN_IDS_MAX {
        return None;
    }
    let mut ids = [0u32; EMBED_TOKEN_IDS_MAX];
    for slot in 0..count {
        let chunk = &input[slot * 4..slot * 4 + 4];
        ids[slot] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    Some(TokenIds { ids, len: count })
}

/// What one file-backed embedding run measured, so the reply is a measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileEmbedReport {
    /// Hidden dimension of the graph the file's own metadata configured.
    pub(crate) hidden_dim: usize,
    /// Positions stepped.
    pub(crate) positions: usize,
    /// Blocks run across every position.
    pub(crate) blocks_run: usize,
    /// Tensor payloads read for the whole run.
    pub(crate) tensors_read: usize,
    /// Bytes of the file the run read.
    pub(crate) bytes_read: u64,
    /// Whether the file's `dense_2`/`dense_3` pooling head was applied. `false`
    /// means the vector is the pooled pre-head residual stream, which is not the
    /// published model's final embedding and must not be reported as one.
    pub(crate) head_applied: bool,
    /// Whether the applied head was the file's own `output.weight` projection
    /// over a narrower stream, rather than a pooling matrix.
    ///
    /// WHY the notice names the head: two different heads produce two different
    /// vectors from the same blocks, and a reader told only "a head was
    /// applied" cannot tell which one the number came from.
    pub(crate) output_projection: bool,
    /// Milliseconds spent passing the file's metadata to reach its tensor
    /// table, or `None` where there was no clock to measure it with.
    pub(crate) metadata_ms: Option<u64>,
    /// How many times the metadata window touched the file to pass it.
    ///
    /// WHY it is reported: the walk's cost is a count of requests, and a
    /// request is a syscall on the device. The number says what the fix was
    /// worth in requests, which is the unit the platform is charged in.
    pub(crate) metadata_pulls: usize,
    /// Milliseconds spent reading the blocks' weights from the file.
    pub(crate) weights_ms: Option<u64>,
    /// Milliseconds spent multiplying what the file said.
    pub(crate) compute_ms: Option<u64>,
    /// The bytes the run held at once: the block slot, the head, the cache and
    /// the scratch, priced by the engine rather than guessed.
    pub(crate) peak_held_bytes: u64,
    /// The token ids the run stepped, in order, up to the eight the notice
    /// carries.
    ///
    /// WHY the ids travel: the vector is the answer to a question, and the
    /// question is the ids that were stepped. A vector without its ids cannot
    /// be reproduced, so it cannot be checked against another run.
    pub(crate) prompt_ids: [u32; 8],
    /// How many ids the run stepped in all, which may be more than the notice
    /// carries.
    pub(crate) prompt_len: usize,
}

/// Why the installed file did not answer.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum FileEmbedError {
    /// The path the probe read is not openable now.
    Open,
    /// The opened descriptor is not the publication covered by the trust
    /// decision.
    IdentityMismatch,
    /// The engine could not be built from the file's own declaration.
    Config(InferenceError),
    /// The descriptor table or a tensor read refused.
    Load(weights::LoadError),
}

struct ResidentEmbeddingState {
    cache: inference::ResidentTensorCache,
    info: Option<crate::gguf::GgufModelInfo>,
    path: [u8; 128],
    path_len: usize,
}

struct SyncResidentCache {
    state: core::cell::UnsafeCell<ResidentEmbeddingState>,
}

unsafe impl Sync for SyncResidentCache {}

static RESIDENT_EMBEDDING_CACHE: SyncResidentCache = SyncResidentCache {
    state: core::cell::UnsafeCell::new(ResidentEmbeddingState {
        cache: inference::ResidentTensorCache::new(),
        info: None,
        path: [0u8; 128],
        path_len: 0,
    }),
};

pub(crate) fn get_resident_model_cache(path: &str) -> Option<(weights::TensorTable, crate::gguf::GgufModelInfo)> {
    let p_bytes = path.as_bytes();
    unsafe {
        let state = &*RESIDENT_EMBEDDING_CACHE.state.get();
        if state.cache.initialized
            && state.path_len == p_bytes.len()
            && &state.path[..state.path_len] == p_bytes
        {
            if let Some(info) = state.info {
                let table = weights::TensorTable::from_resident_cache(&state.cache);
                return Some((table, info));
            }
        }
    }
    None
}

/// Announces the identity the file's own metadata declares.
///
/// WHY the EmbeddingGemma claim is gated on `general.architecture`: the probe
/// only reads a GGUF header, and the install slot is a candidate for both model
/// families, so any file written there would otherwise be announced as
/// EmbeddingGemma 2. The published artifact declares `gemma-embedding2`;
/// `gemma-embedding` is the family's other spelling, and the file that
/// declares it is the predecessor this platform's own catalogue names
/// separately. A file declaring anything else is reported as what it says it
/// is, and a file whose architecture the walk could not read is reported as
/// unestablished.
///
/// WHY the announcement names the architecture and not the model: the header
/// says which architecture the file was written for, and two artifacts of this
/// family share one architecture string. The catalogue says which published
/// artifact this platform accepts, and a claim the header cannot make would
/// be the platform making it for the file.
fn log_declared_model_identity(info: &gguf::GgufModelInfo) {
    let mut buf = [0u8; 256];
    let mut notice = Notice::new(&mut buf);
    match info.architecture() {
        Some(arch) if arch == "gemma-embedding" || arch == "gemma-embedding2" => {
            notice.word(b"[aid] model file declares general.architecture ");
            notice.word(arch.as_bytes());
            notice.word(b"; the catalogue names which published artifact this file is.");
        }
        Some(arch) => {
            notice.word(b"[aid] model file declares general.architecture ");
            notice.word(arch.as_bytes());
            notice.word(b"; it is not an embedding model.");
        }
        None => {
            notice.word(b"[aid] model file identity unestablished: no readable general.architecture declaration.");
        }
    }
    if let Ok(text) = core::str::from_utf8(notice.finish()) {
        let _ = std::log(text);
    }
}

pub(crate) fn set_resident_model_cache(path: &str, table: &weights::TensorTable, info: &crate::gguf::GgufModelInfo) -> bool {
    let p_bytes = path.as_bytes();
    let len = p_bytes.len().min(128);
    let whole;
    unsafe {
        let state = &mut *RESIDENT_EMBEDDING_CACHE.state.get();
        whole = table.populate_resident_cache(&mut state.cache);
        // WHY the path and the identity are written only for a whole table: the
        // cache is the device's answer to "which file is this table for", and a
        // table that is a prefix of the file's is no answer at all.
        if whole {
            state.info = Some(*info);
            state.path[..len].copy_from_slice(&p_bytes[..len]);
            state.path_len = len;
        }
    }
    log_declared_model_identity(info);
    whole
}

struct ResidentTokenizerState {
    path: [u8; 128],
    path_len: usize,
    tokenizer: Option<tokenizer::FileTokenizer>,
}

struct SyncResidentTokenizerCache {
    state: core::cell::UnsafeCell<ResidentTokenizerState>,
}

unsafe impl Sync for SyncResidentTokenizerCache {}

static RESIDENT_TOKENIZER_CACHE: SyncResidentTokenizerCache = SyncResidentTokenizerCache {
    state: core::cell::UnsafeCell::new(ResidentTokenizerState {
        path: [0u8; 128],
        path_len: 0,
        tokenizer: None,
    }),
};

pub(crate) fn get_or_build_resident_tokenizer(
    path: &str,
) -> Result<&'static tokenizer::FileTokenizer, tokenizer::TokenizerError> {
    let p_bytes = path.as_bytes();
    unsafe {
        let state = &mut *RESIDENT_TOKENIZER_CACHE.state.get();
        if state.tokenizer.is_some()
            && state.path_len == p_bytes.len()
            && &state.path[..state.path_len] == p_bytes
        {
            return Ok(state.tokenizer.as_ref().unwrap());
        }

        let built = tokenizer::FileTokenizer::build_from_file(path)?;
        state.tokenizer = Some(built);
        let len = p_bytes.len().min(128);
        state.path[..len].copy_from_slice(&p_bytes[..len]);
        state.path_len = len;
        Ok(state.tokenizer.as_ref().unwrap())
    }
}

pub fn invalidate_resident_tokenizer_cache() {
    unsafe {
        let state = &mut *RESIDENT_TOKENIZER_CACHE.state.get();
        state.tokenizer = None;
        state.path_len = 0;
    }
}

static AUTH_EPOCH: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
static AUTH_OBSERVER: TicketSpinLock<Option<(u32, bool)>> = TicketSpinLock::new(None);

/// Returns the current authentication epoch. Incremented on every lock,
/// logout, user switch, or explicit KV cache invalidation.
pub fn current_auth_epoch() -> u64 {
    AUTH_EPOCH.load(core::sync::atomic::Ordering::SeqCst)
}

/// Increments `AUTH_EPOCH`, invalidating any in-flight generation or cached
/// KV owner captured before the transition.
pub fn advance_auth_epoch() -> u64 {
    AUTH_EPOCH.fetch_add(1, core::sync::atomic::Ordering::SeqCst) + 1
}

/// Observes a `(active_uid, lock_state)` snapshot and advances `AUTH_EPOCH`
/// (and zeroes `RESIDENT_KV_CACHE`) whenever the foreground user or unlock
/// state changes (lock, unlock, logout, or user switch).
fn observe_auth_state_snapshot(
    active_uid: u32,
    lock_state: Option<std::UserLockState>,
) -> u64 {
    let unlocked_now = active_uid != 0 && matches!(lock_state, Some(std::UserLockState::Unlocked));
    let transitioned = {
        let mut guard = AUTH_OBSERVER.lock();
        match *guard {
            Some((prev_uid, prev_unlocked))
                if prev_uid != active_uid || prev_unlocked != unlocked_now =>
            {
                *guard = Some((active_uid, unlocked_now));
                true
            }
            None => {
                *guard = Some((active_uid, unlocked_now));
                false
            }
            Some(_) => false,
        }
    };
    if transitioned {
        invalidate_resident_kv_cache();
    }
    current_auth_epoch()
}

/// Explicitly signals a lock, logout, or user-switch transition, incrementing
/// `AUTH_EPOCH` and zeroing any resident KV cache.
pub fn notify_auth_state_invalidated() {
    invalidate_resident_kv_cache();
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct KvCacheOwner {
    model_handle: u64,
    user_id: u32,
    principal_id: u64,
    task_id: u64,
    auth_epoch: u64,
}

struct ResidentKvState {
    owner: Option<KvCacheOwner>,
    cache: Option<inference::KvCache>,
    active_owner: Option<KvCacheOwner>,
}

static RESIDENT_KV_CACHE: TicketSpinLock<ResidentKvState> = TicketSpinLock::new(ResidentKvState {
    owner: None,
    cache: None,
    active_owner: None,
});

/// Returns whether `owner`'s task still exists under the exact same
/// `(user_id, principal_id)` security identity.
fn owner_task_is_live(owner: KvCacheOwner) -> bool {
    match std::task_identity_query(owner.task_id) {
        Ok(id) => id.user_id == owner.user_id && id.principal_id == owner.principal_id,
        Err(_) => false,
    }
}

/// Checks if an idle cached KV owner has exited or changed identity, and
/// reaps/invalidates it if so.
fn prune_exited_kv_cache_owner() {
    let cached_owner = {
        let guard = RESIDENT_KV_CACHE.lock();
        guard.owner
    };
    if let Some(owner) = cached_owner {
        if !owner_task_is_live(owner) {
            reap_process(owner.task_id);
        }
    }
}

fn cancel_active_generation_session() {
    let active_sess = ACTIVE_SESSION_ID.load(core::sync::atomic::Ordering::SeqCst);
    if active_sess != 0 {
        ACTIVE_SESSION_CANCELLED.store(active_sess, core::sync::atomic::Ordering::SeqCst);
    }
}

/// Zeroes and drops any cached key/value state held across generation turns.
pub fn invalidate_resident_kv_cache() {
    advance_auth_epoch();
    cancel_active_generation_session();
    let mut guard = RESIDENT_KV_CACHE.lock();
    if let Some(mut cache) = guard.cache.take() {
        cache.reset_zeroing();
    }
    guard.owner = None;
    guard.active_owner = None;
}

/// Zeroes and drops any cached key/value state bound to `model_handle`.
pub fn invalidate_resident_kv_cache_for(model_handle: u64) {
    let mut guard = RESIDENT_KV_CACHE.lock();
    let owner_matches = guard.owner.map(|o| o.model_handle) == Some(model_handle);
    let active_matches = guard.active_owner.map(|o| o.model_handle) == Some(model_handle);
    if owner_matches || active_matches {
        advance_auth_epoch();
        if active_matches {
            cancel_active_generation_session();
            guard.active_owner = None;
        }
        if owner_matches {
            if let Some(mut cache) = guard.cache.take() {
                cache.reset_zeroing();
            }
            guard.owner = None;
        }
    }
}

/// Zeroes and drops any cached key/value state bound to `user_id`.
pub fn invalidate_resident_kv_cache_for_user(user_id: u32) {
    let mut guard = RESIDENT_KV_CACHE.lock();
    let owner_matches = guard.owner.map(|o| o.user_id) == Some(user_id);
    let active_matches = guard.active_owner.map(|o| o.user_id) == Some(user_id);
    if owner_matches || active_matches {
        advance_auth_epoch();
        if active_matches {
            cancel_active_generation_session();
            guard.active_owner = None;
        }
        if owner_matches {
            if let Some(mut cache) = guard.cache.take() {
                cache.reset_zeroing();
            }
            guard.owner = None;
        }
    }
}

/// Zeroes and drops any cached key/value state bound to `task_id`.
pub fn invalidate_resident_kv_cache_for_task(task_id: u64) {
    let mut guard = RESIDENT_KV_CACHE.lock();
    let owner_matches = guard.owner.map(|o| o.task_id) == Some(task_id);
    let active_matches = guard.active_owner.map(|o| o.task_id) == Some(task_id);
    let gen_task_matches =
        task_id != 0 && ACTIVE_GENERATION_TASK.load(core::sync::atomic::Ordering::SeqCst) == task_id;
    if owner_matches || active_matches || gen_task_matches {
        advance_auth_epoch();
        if active_matches || gen_task_matches {
            cancel_active_generation_session();
        }
        if active_matches {
            guard.active_owner = None;
        }
        if owner_matches {
            if let Some(mut cache) = guard.cache.take() {
                cache.reset_zeroing();
            }
            guard.owner = None;
        }
    }
}

fn resolve_kv_cache_owner(model_handle: u64, sender_task_id: u64) -> Option<KvCacheOwner> {
    let epoch_before = current_auth_epoch();
    let id = match std::task_identity_query(sender_task_id) {
        Ok(id) => id,
        Err(_) => {
            invalidate_resident_kv_cache();
            return None;
        }
    };
    if !bound_user_unlocked(id.user_id) {
        invalidate_resident_kv_cache();
        return None;
    }
    let epoch_after = current_auth_epoch();
    if epoch_after != epoch_before {
        invalidate_resident_kv_cache();
        return None;
    }
    Some(KvCacheOwner {
        model_handle,
        user_id: id.user_id,
        principal_id: id.principal_id,
        task_id: sender_task_id,
        auth_epoch: epoch_after,
    })
}

fn take_or_alloc_resident_kv_cache(
    owner: Option<KvCacheOwner>,
    unlocked: bool,
    config: &inference::ModelConfig,
) -> Result<(inference::KvCache, bool), weights::LoadError> {
    let existing = {
        let mut guard = RESIDENT_KV_CACHE.lock();
        let taken = guard.cache.take();
        let prev_owner = guard.owner.take();
        guard.active_owner = match owner {
            Some(o) if unlocked && o.auth_epoch == current_auth_epoch() => Some(o),
            _ => None,
        };
        (prev_owner, taken)
    };
    if let (Some(prev_owner), Some(mut cache)) = existing {
        if unlocked
            && owner == Some(prev_owner)
            && prev_owner.auth_epoch == current_auth_epoch()
            && cache.matches_config(config)
        {
            return Ok((cache, true));
        }
        cache.reset_zeroing();
    }
    Ok((inference::KvCache::new(config)?, false))
}

fn clear_active_kv_owner_if_matching(owner: Option<KvCacheOwner>) {
    let Some(owner) = owner else {
        return;
    };
    let mut guard = RESIDENT_KV_CACHE.lock();
    if guard.active_owner == Some(owner) {
        guard.active_owner = None;
    }
}

fn store_resident_kv_cache(
    owner: Option<KvCacheOwner>,
    unlocked: bool,
    mut cache: inference::KvCache,
) {
    if !unlocked {
        cache.reset_zeroing();
        invalidate_resident_kv_cache();
        return;
    }
    let Some(owner) = owner else {
        cache.reset_zeroing();
        invalidate_resident_kv_cache();
        return;
    };
    if owner.auth_epoch != current_auth_epoch() {
        cache.reset_zeroing();
        invalidate_resident_kv_cache();
        return;
    }
    let mut guard = RESIDENT_KV_CACHE.lock();
    if guard.active_owner == Some(owner) {
        guard.active_owner = None;
    }
    if owner.auth_epoch != current_auth_epoch() {
        cache.reset_zeroing();
        if let Some(mut old) = guard.cache.take() {
            old.reset_zeroing();
        }
        guard.owner = None;
        return;
    }
    if let Some(mut old) = guard.cache.take() {
        old.reset_zeroing();
    }
    guard.owner = Some(owner);
    guard.cache = Some(cache);
}

#[derive(Clone, Copy)]
struct ActiveGenerationAuth {
    owner: Option<KvCacheOwner>,
    captured_auth_epoch: u64,
}

impl ActiveGenerationAuth {
    fn new(owner: Option<KvCacheOwner>, captured_auth_epoch: u64) -> Self {
        Self {
            owner,
            captured_auth_epoch,
        }
    }

    fn is_valid(&self, unlocked_now: bool) -> bool {
        match self.owner {
            Some(o) => {
                unlocked_now
                    && o.auth_epoch == self.captured_auth_epoch
                    && current_auth_epoch() == self.captured_auth_epoch
            }
            None => false,
        }
    }

    fn finish_kv_and_authorize_delivery(
        &self,
        res_ok: bool,
        unlocked_now: bool,
        mut kv_cache: inference::KvCache,
        generated_bytes: &mut alloc::vec::Vec<u8>,
    ) -> bool {
        clear_active_kv_owner_if_matching(self.owner);
        if res_ok && self.is_valid(unlocked_now) {
            store_resident_kv_cache(self.owner, true, kv_cache);
            if self.is_valid(unlocked_now) {
                return true;
            }
            invalidate_resident_kv_cache();
            generated_bytes.fill(0);
            return false;
        }
        kv_cache.reset_zeroing();
        if !self.is_valid(unlocked_now) {
            invalidate_resident_kv_cache();
        }
        generated_bytes.fill(0);
        false
    }
}

/// The SHA-256 of some bytes, as lower-case hex.
///
/// WHY the service has one of these: a commitment to a set of bytes is how a
/// result can be compared across machines without the bytes themselves being
/// printed anywhere. The device's own answer is one of those commitments.
pub(crate) fn sha256_hex(bytes: &[u8]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = std::crypto::Sha256::digest(bytes);
    let mut out = [0u8; 64];
    for (index, byte) in digest.iter().enumerate() {
        out[index * 2] = HEX[(byte >> 4) as usize];
        out[index * 2 + 1] = HEX[(byte & 0x0f) as usize];
    }
    out
}

/// A running SHA-256 commitment to the bytes handed to it so far.
///
/// WHY the state is carried instead of recomputed per token: the redacted token
/// log commits to every byte of the answer emitted so far, and a commitment
/// taken by re-hashing the whole answer each time is quadratic in the token
/// count -- an answer of N tokens is hashed N(N+1)/2 times. SHA-256 is a state
/// machine, so the same value is reached by feeding each token's bytes once.
///
/// WHY the value is not redefined: this digest is what an acceptance run
/// compares the device's answer by, and it means exactly what
/// `sha256_hex(answer)` means -- the SHA-256 of the bytes emitted so far. The
/// state is only a different way of arriving at the identical 32 bytes.
pub(crate) struct RunningAnswerDigest {
    hasher: std::crypto::Sha256,
    bytes_fed: usize,
}

impl RunningAnswerDigest {
    /// A commitment with no bytes in it, which is the SHA-256 of nothing.
    pub const fn new() -> Self {
        Self {
            hasher: std::crypto::Sha256::new(),
            bytes_fed: 0,
        }
    }

    /// Absorbs a piece of the answer into the commitment.
    #[inline]
    pub fn absorb(&mut self, bytes: &[u8]) {
        self.hasher.update(bytes);
        self.bytes_fed = self.bytes_fed.saturating_add(bytes.len());
    }

    /// How many bytes of the answer this commitment has absorbed.
    #[inline]
    pub fn len(&self) -> usize {
        self.bytes_fed
    }

    /// The commitment so far, as lower-case hex.
    pub fn hex(&self) -> [u8; 64] {
        let digest = self.hasher.finalize();
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = [0u8; 64];
        for (index, byte) in digest.iter().enumerate() {
            out[index * 2] = HEX[(byte >> 4) as usize];
            out[index * 2 + 1] = HEX[(byte & 0x0f) as usize];
        }
        out
    }
}

/// Reports one generated token without printing the token's text.
///
/// WHY the text is redacted: the console is a development channel, and the
/// words a model produced are the person's words. A console that printed them
/// would put every answer the device ever gave into a log file that outlives
/// the conversation.
///
/// WHY a digest is printed instead of nothing: a redacted answer can still be
/// *proved*. The engine is deterministic, so the same prompt over the same
/// bytes has one right answer, and an acceptance run on another machine has to
/// be able to say whether the device produced that answer without the device
/// printing it. A digest of the answer so far commits to those bytes exactly
/// -- a different sentence is a different digest -- and reveals nothing about
/// what the sentence says. The digest is of the answer alone, so it says
/// nothing about the prompt, the weights or the person.
fn format_redacted_token_log(
    token_index: usize,
    byte_len: usize,
    digest: &[u8; 64],
) -> alloc::string::String {
    alloc::format!(
        "[aid] transformer: token {} is generated: [redacted; {} bytes; answer digest sha256:{}]",
        token_index,
        byte_len,
        core::str::from_utf8(digest).unwrap_or("<not hex>"),
    )
}

pub fn invalidate_resident_model_cache() {
    GENERATIVE_STREAMED_READY.store(false, core::sync::atomic::Ordering::SeqCst);
    invalidate_resident_tokenizer_cache();
    invalidate_resident_kv_cache();
    unsafe {
        let state = &mut *RESIDENT_EMBEDDING_CACHE.state.get();
        state.cache.initialized = false;
        state.cache.count = 0;
        state.info = None;
        state.path_len = 0;
    }
}

/// Reads the installed file one block at a time and runs it over `tokens`.
///
/// This is the hop the service had never taken on the device: `weights` had been
/// called from nowhere but its own `#[cfg(test)]` block. Everything below is the
/// loader's own code path, driven through `weights::ModelFileDescriptor` and the
/// kernel `fs_read_at` the guest answers, not through the host's `File`.
pub(crate) fn run_installed_embedding(
    path: &str,
    tokens: &[u32],
    out: &mut [f32],
) -> Result<FileEmbedReport, FileEmbedError> {
    let fd = std::fs_open(path, std::FS_READ).map_err(|_| FileEmbedError::Open)?;
    run_installed_embedding_with_fd(path, fd, tokens, out)
}

/// Runs the embedding over one already-open descriptor.
///
/// WHY the descriptor is supplied by the caller: a caller that already checked
/// the kernel publication identity must read through that same descriptor. A
/// second open would leave a window in which a replacement could redirect the
/// run to bytes the earlier check did not name.
pub(crate) fn run_installed_embedding_with_fd(
    path: &str,
    fd: u32,
    tokens: &[u32],
    out: &mut [f32],
) -> Result<FileEmbedReport, FileEmbedError> {
    // WHY a trust record makes this descriptor check mandatory: the trust gate
    // and this open are separate operations, so a publication can change
    // between them. When this process has made a trust decision, the exact
    // descriptor that will be read must still name that generation. A service
    // with no trust record (the search service's corpus builder) keeps its
    // legacy path and cannot turn this check into ambient model authority.
    let has_trust_record = PROVISIONED_MODELS.lock().trust_state(path).is_some();
    if has_trust_record && verified_open_model(path, fd).is_none() {
        let _ = std::fs_close(fd);
        let _ = revoke_model_trust(path);
        return Err(FileEmbedError::IdentityMismatch);
    }
    let source = weights::ModelFileDescriptor { fd };

    // The metadata phase's cost, when there was a clock to measure it with and
    // when the walk was not already cached from an earlier request.
    let mut metadata_ms: Option<(u64, u64)> = None;
    let (table, info) = if let Some((cached_table, cached_info)) = get_resident_model_cache(path) {
        (cached_table, cached_info)
    } else {
        // The time to pass the file's metadata, counted where it is spent.
        //
        // WHY it is counted separately from the run: on the published file the
        // metadata is a 262,144-entry vocabulary in front of the tensor table,
        // and the walk's cost is a count of requests into the platform. A
        // report that quoted only the run's total could not say whether the
        // time had gone into passing the file or into computing with it.
        let metadata_started = monotonic_ms();
        let walked = {
            let mut stream = GgufStream::buffered_from_file(fd);
            weights::TensorTable::walk(&mut stream)
        };
        let table = match walked {
            Ok(table) => table,
            Err(error) => {
                let _ = std::fs_close(fd);
                return Err(FileEmbedError::Load(error));
            }
        };

        let read = {
            let mut stream = GgufStream::buffered_from_file(fd);
            gguf::read_model_info_stream(&mut stream)
        };
        let mut info = match read {
            Ok(info) => info,
            Err(error) => {
                let _ = std::fs_close(fd);
                return Err(FileEmbedError::Load(weights::LoadError::Reader(error)));
            }
        };
        // WHY the identity is folded in here: the walk that reached the tensor
        // table already passed the keys the file states after its vocabulary,
        // and the resident description of a file is what the platform knows
        // about it.
        info.merge_identity(&table.identity);
        // The metadata phase is over: the table is reached and the keys are read.
        if let Some(started) = metadata_started {
            metadata_ms = Some((started, monotonic_ms().unwrap_or(started)));
        }
        // WHY the cache's refusal does not stop the run: the table this route
        // walked is the file's whole table, and the cache is the device's fast
        // path to it. A file whose table is longer than the cache holds is
        // walked again on the next request, which is slower and not wrong.
        if !set_resident_model_cache(path, &table, &info) {
            let _ = std::log(
                "[aid] the model's tensor table is longer than the device's resident cache holds; this run uses the table it walked.",
            );
        }
        (table, info)
    };
    let mut config = match ModelConfig::from_gguf(&info) {
        Ok(config) => config,
        Err(error) => {
            let _ = std::fs_close(fd);
            return Err(FileEmbedError::Config(error));
        }
    };
    // WHY the depth is cut here and not in the geometry reader: the context a
    // file declares is what it was trained to address, and the depth a device
    // holds is what its budget can carry. The embedding models declare a
    // context far past what any device holds, and a cache cut to the file's
    // own number is a refusal for a model this device can run at a shorter
    // depth. The cut changes no other dimension.
    if let Err(error) = config.clamp_seq_len_to_budget(inference::dynamic_scratch_byte_budget()) {
        let _ = std::fs_close(fd);
        return Err(FileEmbedError::Config(error));
    }
    // WHY the depth is cut to the work and not left at the ceiling the budget
    // allows: the depth prices the key/value cache, and this run attends only
    // over the positions its own tokens name. A cache sized for the ceiling
    // maps a quarter of a gigabyte for a question a dozen tokens long, and the
    // mapping is charged against the service's address space -- which is how a
    // service that may run the engine still answers "the heap refused the
    // scratch". The cut changes no dimension of the answer: the host parity
    // case proves that the depth the budget allows is not part of the vector.
    let visited = tokens.len().max(1);
    if config.seq_len > visited {
        config.seq_len = visited;
    }
    if config.seq_len < config.declared_seq_len {
        // WHY a fixed buffer and not `format!`: this route is also the search
        // service's route, and a service whose heap is exhausted must still be
        // able to say what it did.
        let mut line = LogLine::<160>::new();
        {
            use core::fmt::Write;
            let _ = writeln!(
                line,
                "[aid] embedding route: the run holds {} position(s) of the {} the file declared.",
                config.seq_len,
                config.declared_seq_len
            );
        }
        let _ = std::log(line.as_str());
    }
    // The width the file's own output head produces. A file that declares
    // `embedding_length_out` answers in that width over a narrower stream, and
    // the buffer the caller holds has to be that wide or the run is refused
    // rather than quietly truncated.
    let out_width = config.embedding_length_out.unwrap_or(config.hidden_dim);
    if out_width > out.len() {
        let _ = std::fs_close(fd);
        return Err(FileEmbedError::Config(InferenceError::BufferTooSmall));
    }

    // The walk's request count, taken before the table is handed to the reader
    // that owns it.
    let metadata_pulls = table.window_pulls;
    let mut reader = weights::WeightReader::new(table, source);
    let final_norm = match reader.load_final_norm(config.hidden_dim) {
        Ok(norm) => norm,
        Err(error) => {
            let _ = std::fs_close(fd);
            return Err(FileEmbedError::Load(error));
        }
    };
    let mut scratch = match Scratch::new(&config) {
        Ok(scratch) => scratch,
        Err(error) => {
            let _ = std::fs_close(fd);
            return Err(FileEmbedError::Config(error));
        }
    };
    let mut kv_cache = match KvCache::new(&config) {
        Ok(cache) => cache,
        Err(error) => {
            let _ = std::fs_close(fd);
            return Err(FileEmbedError::Config(error));
        }
    };
    let mut row = alloc::vec::Vec::new();
    let ran = weights::run_streamed_embedding(
        &mut reader,
        &config,
        tokens,
        &mut scratch,
        &mut kv_cache,
        &final_norm,
        &mut row,
        &mut out[..out_width],
    );
    let _ = std::fs_close(fd);

    match ran {
        Ok((run, head_applied)) => {
            let mut prompt_ids = [0u32; 8];
            for (slot, id) in prompt_ids.iter_mut().zip(tokens.iter()) {
                *slot = *id;
            }
            Ok(FileEmbedReport {
                hidden_dim: out_width,
                positions: run.positions,
                blocks_run: run.blocks_run,
                tensors_read: run.tensors_read,
                bytes_read: run.bytes_read,
                head_applied,
                output_projection: config.embedding_length_out.is_some(),
                metadata_ms: metadata_ms.map(|(started, ended)| ended.saturating_sub(started)),
                metadata_pulls,
                weights_ms: if run.timed { Some(run.weights_ms) } else { None },
                compute_ms: if run.timed { Some(run.compute_ms) } else { None },
                peak_held_bytes: run.peak_held_bytes,
                prompt_ids,
                prompt_len: tokens.len(),
            })
        }
        Err(error) => Err(FileEmbedError::Load(error)),
    }
}

/// The words and the status that say why the installed file did not answer.
///
/// WHY one function returns both: a status chosen apart from the sentence that
/// explains it is a second mapping for the same refusal, and the two drift. Each
/// arm below names the fact, the number that proves it, and the code a reader
/// branches on, together.
///
/// WHY the codes differ at all: "this file quantises a dtype the engine has no
/// layout for", "the heap refused the cache" and "the copy stopped mid-tensor"
/// are three different facts with three different next moves -- change the file,
/// resize the run, re-install -- and a reader handed one code for all three
/// cannot tell which would help.
///
/// Pure over the refusal: it reads no file and makes no syscall, so the mapping
/// is testable from a `LoadError` value alone.
fn file_embed_notice<'a>(error: &FileEmbedError, buf: &'a mut [u8]) -> (u32, &'a [u8]) {
    let mut notice = Notice::new(buf);
    let status = match error {
        FileEmbedError::Open => {
            notice.word(
                b"Embedding refused: the probed model file could not be opened since the probe ran.",
            );
            STATUS_UNAVAILABLE
        }
        FileEmbedError::IdentityMismatch => {
            notice.word(
                b"Embedding refused: the opened model publication is not the generation covered by the trust decision.",
            );
            STATUS_UNAVAILABLE
        }
        FileEmbedError::Load(weights::LoadError::UnsupportedDtype(name, dtype)) => {
            notice.word(b"Embedding refused: the file's tensor ");
            notice.word(name.as_bytes());
            notice.word(b" declares quantisation ");
            notice.number(*dtype);
            notice.word(b", a dtype this engine has no row layout for.");
            STATUS_UNSUPPORTED
        }
        FileEmbedError::Load(weights::LoadError::MixedBlockDtype(name, a, b)) => {
            notice.word(b"Embedding refused: the tensor at ");
            notice.word(name.as_bytes());
            notice.word(b" splits its own family across quantisations ");
            notice.number(*a);
            notice.word(b" and ");
            notice.number(*b);
            notice.word(b", and one family is read with one type.");
            STATUS_UNSUPPORTED
        }
        FileEmbedError::Load(weights::LoadError::TensorAbsent(name, _)) => {
            notice.word(b"Embedding refused: the file holds no tensor named ");
            notice.word(name.as_bytes());
            notice.word(b", so this is not a graph the loader can build.");
            STATUS_UNSUPPORTED
        }
        FileEmbedError::Load(weights::LoadError::BadShape(name, stated, wanted)) => {
            notice.word(b"Embedding refused: the tensor ");
            notice.word(name.as_bytes());
            notice.word(b" declares ");
            notice.byte_count(*stated);
            notice.word(b" where the graph needs ");
            notice.byte_count(*wanted);
            notice.word(b".");
            STATUS_UNSUPPORTED
        }
        FileEmbedError::Load(weights::LoadError::BadAlignment(value)) => {
            notice.word(b"Embedding refused: the file states alignment ");
            notice.byte_count(*value);
            notice.word(b", which no GGUF file can place tensors with.");
            STATUS_UNSUPPORTED
        }
        FileEmbedError::Load(weights::LoadError::ShortRead(position, asked, got)) => {
            notice.word(b"Embedding refused: a positioned read at byte ");
            notice.byte_count(*position);
            notice.word(b" came back with ");
            notice.number(*got as u32);
            notice.word(b" of the ");
            notice.number(*asked as u32);
            notice.word(b" bytes the descriptor states -- an install that stopped part-way.");
            STATUS_ERROR
        }
        FileEmbedError::Load(weights::LoadError::ReadRefused(position, asked, errno)) => {
            notice.word(b"Embedding refused: the platform refused a read of ");
            notice.byte_count(*asked as u64);
            notice.word(b" bytes at byte ");
            notice.byte_count(*position);
            notice.word(b" with code ");
            if *errno < 0 {
                notice.word(b"-");
            }
            notice.number(u32::try_from(errno.unsigned_abs()).unwrap_or(u32::MAX));
            notice.word(b", which is the call saying no to a bounded request and not a");
            notice.word(b" file that ran short -- re-install is the wrong next move.");
            STATUS_ERROR
        }
        FileEmbedError::Load(weights::LoadError::OverDeliveredChunk(
            position,
            window,
            claimed,
        )) => {
            notice.word(b"Embedding refused: a read at byte ");
            notice.byte_count(*position);
            notice.word(b" answered with ");
            notice.byte_count(*claimed as u64);
            notice.word(b" bytes for a ");
            notice.byte_count(*window as u64);
            notice.word(b"-byte window, so the loader stopped rather than trust the");
            notice.word(b" count and leave the rest of the tensor as it found it.");
            STATUS_ERROR
        }
        FileEmbedError::Config(InferenceError::ScratchTooLarge(needed, budget)) => {
            notice.word(b"Embedding refused: this model needs ");
            notice.byte_count(*needed as u64);
            notice.word(b" bytes of scratch against a budget of ");
            notice.byte_count(*budget as u64);
            notice.word(b".");
            STATUS_UNAVAILABLE
        }
        FileEmbedError::Config(InferenceError::ScratchUnavailable) => {
            notice.word(
                b"Embedding refused: the service heap refused the scratch this shape prices.",
            );
            STATUS_UNAVAILABLE
        }
        FileEmbedError::Config(InferenceError::ModelDeclaration(key, stated, limit)) => {
            notice.word(b"Embedding refused: the file declares ");
            notice.word(key.as_bytes());
            notice.word(b" as ");
            match stated {
                Some(value) => notice.byte_count(*value as u64),
                None => notice.word(b"nothing"),
            }
            notice.word(b" where the engine is bounded at ");
            notice.byte_count(*limit as u64);
            notice.word(b".");
            STATUS_UNSUPPORTED
        }
        FileEmbedError::Config(other) => {
            notice.word(b"Embedding refused: the engine could not be built from this file (");
            notice.word(inference_error_word(other));
            notice.word(b").");
            STATUS_UNSUPPORTED
        }
        FileEmbedError::Load(weights::LoadError::Reader(error)) => {
            notice.word(b"Embedding refused: the file's descriptors did not parse (");
            notice.word(gguf_error_word(error));
            notice.word(b").");
            STATUS_ERROR
        }
        FileEmbedError::Load(weights::LoadError::Graph(error)) => {
            notice.word(b"Embedding refused: the graph stopped (");
            notice.word(inference_error_word(error));
            notice.word(b").");
            STATUS_ERROR
        }
        FileEmbedError::Load(weights::LoadError::Arithmetic) => {
            notice.word(
                b"Embedding refused: a tensor's size did not fit this device's address width.",
            );
            STATUS_ERROR
        }
    };
    (status, notice.finish())
}

/// Why a generative run stopped, in the words the caller reads.
///
/// WHY the generative route maps its own refusals instead of borrowing the
/// embedding route's: the two routes answer different readers with different
/// next moves -- an embedding that cannot be read is re-installed, while a
/// generation that cannot be read may be the engine's own limit rather than
/// the file's -- and the embedding route's arms are pinned where they stand.
///
/// WHY the status and the sentence are written together: a code chosen apart
/// from the fact that earns it is a second mapping for the same refusal, and
/// the two drift apart as the engine changes.
fn generation_load_notice<'a>(error: &weights::LoadError, buf: &'a mut [u8]) -> (u32, &'a [u8]) {
    let mut notice = Notice::new(buf);
    let status = match error {
        weights::LoadError::UnsupportedDtype(name, dtype) => {
            notice.word(b"Generation refused: the file's tensor ");
            notice.word(name.as_bytes());
            notice.word(b" declares quantisation ");
            notice.number(*dtype);
            notice.word(b", a dtype this engine has no row layout for.");
            STATUS_UNSUPPORTED
        }
        weights::LoadError::MixedBlockDtype(name, a, b) => {
            notice.word(b"Generation refused: the tensor at ");
            notice.word(name.as_bytes());
            notice.word(b" splits its own family across quantisations ");
            notice.number(*a);
            notice.word(b" and ");
            notice.number(*b);
            notice.word(b", and one family is read with one type.");
            STATUS_UNSUPPORTED
        }
        weights::LoadError::TensorAbsent(name, _) => {
            notice.word(b"Generation refused: the file holds no tensor named ");
            notice.word(name.as_bytes());
            notice.word(b", so this is not a graph the loader can build.");
            STATUS_UNSUPPORTED
        }
        weights::LoadError::BadShape(name, stated, wanted) => {
            notice.word(b"Generation refused: the tensor ");
            notice.word(name.as_bytes());
            notice.word(b" declares ");
            notice.byte_count(*stated);
            notice.word(b" where the graph needs ");
            notice.byte_count(*wanted);
            notice.word(b".");
            STATUS_UNSUPPORTED
        }
        weights::LoadError::BadAlignment(value) => {
            notice.word(b"Generation refused: the file states alignment ");
            notice.byte_count(*value);
            notice.word(b", which no GGUF file can place tensors with.");
            STATUS_UNSUPPORTED
        }
        weights::LoadError::ShortRead(position, asked, got) => {
            notice.word(b"Generation refused: a positioned read at byte ");
            notice.byte_count(*position);
            notice.word(b" came back with ");
            notice.number(*got as u32);
            notice.word(b" of the ");
            notice.number(*asked as u32);
            notice.word(b" bytes the descriptor states -- an install that stopped part-way.");
            STATUS_ERROR
        }
        weights::LoadError::ReadRefused(position, asked, errno) => {
            notice.word(b"Generation refused: the platform refused a read of ");
            notice.byte_count(*asked as u64);
            notice.word(b" bytes at byte ");
            notice.byte_count(*position);
            notice.word(b" with code ");
            if *errno < 0 {
                notice.word(b"-");
            }
            notice.number(u32::try_from(errno.unsigned_abs()).unwrap_or(u32::MAX));
            notice.word(b", which is the call saying no to a bounded request and not a");
            notice.word(b" file that ran short -- re-install is the wrong next move.");
            STATUS_ERROR
        }
        weights::LoadError::OverDeliveredChunk(position, window, claimed) => {
            notice.word(b"Generation refused: a read at byte ");
            notice.byte_count(*position);
            notice.word(b" answered with ");
            notice.byte_count(*claimed as u64);
            notice.word(b" bytes for a ");
            notice.byte_count(*window as u64);
            notice.word(b"-byte window, so the loader stopped rather than trust the");
            notice.word(b" count and leave the rest of the tensor as it found it.");
            STATUS_ERROR
        }
        weights::LoadError::Reader(error) => {
            notice.word(b"Generation refused: the file's descriptors did not parse (");
            notice.word(gguf_error_word(error));
            notice.word(b").");
            STATUS_ERROR
        }
        weights::LoadError::Arithmetic => {
            notice.word(
                b"Generation refused: a tensor's size did not fit this device's address width.",
            );
            STATUS_ERROR
        }
        weights::LoadError::Graph(InferenceError::ScratchTooLarge(needed, budget)) => {
            notice.word(b"Generation unavailable: this model needs ");
            notice.byte_count(*needed as u64);
            notice.word(b" bytes of scratch against a budget of ");
            notice.byte_count(*budget as u64);
            notice.word(b".");
            STATUS_UNAVAILABLE
        }
        weights::LoadError::Graph(InferenceError::ScratchUnavailable) => {
            notice.word(
                b"Generation unavailable: the service heap refused the scratch this shape prices.",
            );
            STATUS_UNAVAILABLE
        }
        weights::LoadError::Graph(InferenceError::ModelUnavailable) => {
            notice.word(
                b"Generation unavailable: the model itself was not available to the run.",
            );
            STATUS_UNAVAILABLE
        }
        weights::LoadError::Graph(InferenceError::ModelDeclaration(key, stated, limit)) => {
            notice.word(b"Generation refused: the file declares ");
            notice.word(key.as_bytes());
            notice.word(b" as ");
            match stated {
                Some(value) => notice.byte_count(*value as u64),
                None => notice.word(b"nothing"),
            }
            notice.word(b" where the engine is bounded at ");
            notice.byte_count(*limit as u64);
            notice.word(b".");
            STATUS_UNSUPPORTED
        }
        weights::LoadError::Graph(InferenceError::UnsupportedQuantization(dtype)) => {
            notice.word(b"Generation refused: the file declares quantisation ");
            notice.number(*dtype);
            notice.word(b", which this engine does not decode.");
            STATUS_UNSUPPORTED
        }
        weights::LoadError::Graph(InferenceError::ContextLengthExceeded) => {
            notice.word(
                b"Generation refused: the prompt reached past the context this model holds.",
            );
            STATUS_UNSUPPORTED
        }
        weights::LoadError::Graph(InferenceError::TokenOutOfVocabulary(token, vocab)) => {
            notice.word(b"Generation refused: token id ");
            notice.number(*token);
            notice.word(b" lies outside the vocabulary of ");
            notice.number(*vocab as u32);
            notice.word(b" the file declares.");
            STATUS_ERROR
        }
        weights::LoadError::Graph(InferenceError::Cancelled) => {
            notice.word(
                b"Generation unavailable: the run was cancelled before it produced a token.",
            );
            STATUS_UNAVAILABLE
        }
        weights::LoadError::Graph(InferenceError::CorruptedWeights) => {
            notice.word(
                b"Generation refused: the weights did not match the shape the graph read.",
            );
            STATUS_ERROR
        }
        weights::LoadError::Graph(InferenceError::BufferTooSmall) => {
            notice.word(
                b"Generation refused: a buffer was too small for the shape the graph read.",
            );
            STATUS_ERROR
        }
    };
    (status, notice.finish())
}

/// A short name for an engine failure the loader surfaced whole.
fn inference_error_word(error: &InferenceError) -> &'static [u8] {
    match error {
        InferenceError::BufferTooSmall => b"buffer too small",
        InferenceError::CorruptedWeights => b"corrupted weights",
        InferenceError::ScratchUnavailable => b"scratch unavailable",
        _ => b"unsupported configuration",
    }
}

/// A short name for a reader failure the loader surfaced whole.
fn gguf_error_word(error: &crate::gguf::GgufError) -> &'static [u8] {
    use crate::gguf::GgufError as E;
    match error {
        E::BufferTooShort => b"buffer too short",
        E::InvalidMagic => b"not a GGUF file",
        E::UnsupportedVersion(_) => b"unsupported GGUF version",
        E::FileNotFound => b"file not found",
        E::ReadFailed => b"read failed",
        E::NoModelsFound => b"no model found",
        E::InvalidMetadata => b"invalid metadata",
        E::ArithmeticOverflow => b"arithmetic overflow",
        E::CorruptedTensor => b"corrupted tensor",
        E::InvalidAlignment(_) => b"invalid alignment",
        E::MissingMetadata(..) => b"missing metadata",
    }
}

/// The engine's documented deterministic decode mode: `inference::sample_token`
/// takes the argmax below 1e-4. This selects greedy decoding; it is not a
/// sampling temperature, because neither the request ABI nor the metadata
/// reader carries one, and a sampled value nobody supplied would be invented.
const DETERMINISTIC_DECODE_TEMPERATURE: f32 = 0.0;

/// Reads the installed generative model and runs token generation over the prompt.
fn run_installed_generation(
    path: &str,
    payload: &[u8],
    sender_task_id: u64,
    session_id: u64,
    tx_buf: &mut [u8; 1024],
) -> bool {
    {
        let active_uid = std::user_get_current();
        let lock_state = std::user_get_lock_state(active_uid).ok();
        let _ = observe_auth_state_snapshot(active_uid, lock_state);
    }
    let captured_auth_epoch = current_auth_epoch();
    // WHY the route announces itself: a request that reaches the service and
    // then produces no answer at all looks the same as a request that never
    // arrived, and only the device's own words can tell the two apart. The
    // announcement comes before the gate so that a refused request is seen to
    // have been served by this route rather than swallowed.
    let _ = std::log(&alloc::format!(
        "[aid] generative route: serving task {} from {}.",
        sender_task_id,
        path
    ));
    // WHY the route names its stages: a request that stops between two stages
    // leaves a console that says only "the route began", and the stage that
    // is missing is the only thing that says where the work stopped. Each
    // stage is named after the work it finished, not after the line it sits
    // on, so the sequence reads as the route's own account of itself.
    let stage = |name: &str| {
        let _ = std::log(&alloc::format!("[aid] generative route stage: {}.", name));
    };
    // WHY the gate comes before the open: a model the user has not trusted must
    // not have its bytes read at all, so the refusal is decided from the
    // registry alone -- and the reply is the caller's only evidence of it.
    if let Some(refusal) = model_trust_refusal(path) {
        let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
        let (status, notice) = trust_refusal_notice(b"Generation", path, refusal, &mut scratch);
        reply_with_answer(sender_task_id, status, notice, tx_buf);
        return true;
    }
    stage("the trust gate is passed");
    // WHY the open is announced before it as well as after it: the open is the
    // one call between the gate and the walk, and a run that stops with the
    // gate passed and no stage after it is a run stopped inside the open. The
    // line before it says the open began; the line after it says it returned.
    stage("the model file is being opened");
    // WHY the open names its error: the route's caller reads the console, and a
    // bare "could not read the weights" is the same sentence for a file that is
    // absent, a file the device will not open, and a file whose bytes are
    // unreadable. The three need three different repairs, so the device says
    // which one it found.
    let fd = match std::fs_open(path, std::FS_READ) {
        Ok(fd) => fd,
        Err(err) => {
            let _ = std::log(&alloc::format!(
                "[aid] generative route could not open {}: {:?}.",
                path,
                err
            ));
            return false;
        }
    };
    stage("the model file is open");
    let Some((artifact_bytes, sha256, artifact_generation)) = verified_open_model(path, fd) else {
        let _ = std::fs_close(fd);
        invalidate_resident_model_cache();
        let _ = revoke_model_trust(path);
        reply_with_answer(sender_task_id, std::ai::STATUS_UNAVAILABLE,
            b"Generation refused: the opened artifact does not match its trusted bytes.", tx_buf);
        return true;
    };
    let source = weights::ModelFileDescriptor { fd };

    let (table, info) = if let Some((cached_table, cached_info)) = get_resident_model_cache(path) {
        (cached_table, cached_info)
    } else {
        // WHY the walk names itself: the table is read through the device's own
        // file path, and on an emulated phone that read is minutes long. A
        // console that says nothing until it ends cannot tell a slow read from
        // a stuck one, so the walk is announced before it and after it.
        stage("the tensor table is being walked");
        let walked = {
            let mut stream = GgufStream::buffered_from_file(fd);
            weights::TensorTable::walk(&mut stream)
        };
        let table = match walked {
            Ok(table) => table,
            Err(err) => {
                let _ = std::fs_close(fd);
                let _ = std::log(&alloc::format!(
                    "[aid] generative route could not walk the tensor table of {}: {:?}.",
                    path,
                    err
                ));
                return false;
            }
        };
        stage("the tensor table is walked");

        stage("the file's metadata is being read");
        let read = {
            let mut stream = GgufStream::buffered_from_file(fd);
            gguf::read_model_info_stream(&mut stream)
        };
        let mut info = match read {
            Ok(info) => info,
            Err(err) => {
                let _ = std::fs_close(fd);
                let _ = std::log(&alloc::format!(
                    "[aid] generative route could not read the metadata of {}: {:?}.",
                    path,
                    err
                ));
                return false;
            }
        };
        stage("the file's metadata is read");
        // WHY the identity is folded in here: the walk that reached the tensor
        // table already passed the keys the file states after its vocabulary,
        // and a file that names its own type after its vocabulary is a file
        // whose quantisation the backend has to know before it can say whether
        // it can run it.
        info.merge_identity(&table.identity);
        // WHY the cache's refusal does not stop the run: the table this route
        // walked is the file's whole table, and the cache is the device's fast
        // path to it. A file whose table is longer than the cache holds is
        // walked again on the next request, which is slower and not wrong.
        if !set_resident_model_cache(path, &table, &info) {
            let _ = std::log(
                "[aid] the model's tensor table is longer than the device's resident cache holds; this run uses the table it walked.",
            );
        }
        (table, info)
    };

    let mut config = match ModelConfig::streamed_from_gguf(&info) {
        Ok(config) => config,
        Err(err) => {
            // WHY the geometry error is named here: this arm is the route's
            // last silent exit, and its caller can only report that the weights
            // were unreadable. The error says which declaration the engine
            // could not size, which is the fact a reader has to act on.
            let _ = std::fs_close(fd);
            let _ = std::log(&alloc::format!(
                "[aid] generative route could not size {}: {:?}.",
                path,
                err
            ));
            return false;
        }
    };
    // WHY the depth is cut here and not in the geometry reader: the context a
    // file declares is what it was trained to address, and the depth a device
    // holds is what its budget can carry. The two are different facts, and the
    // service keeps the file's own number beside the one it built so the cut is
    // reported rather than presented as the model's context. The cut changes
    // no other dimension: the widths, the head counts and the block count are
    // the file's own.
    if let Err(err) = config.clamp_seq_len_to_budget(inference::dynamic_scratch_byte_budget()) {
        let _ = std::fs_close(fd);
        let _ = std::log(&alloc::format!(
            "[aid] generative route could not hold {}: {:?}.",
            path, err
        ));
        reply_with_answer(
            sender_task_id,
            std::ai::STATUS_UNAVAILABLE,
            b"Generation unavailable: this model's geometry does not fit the device's run budget at a single position.",
            tx_buf,
        );
        return true;
    }
    if config.seq_len < config.declared_seq_len {
        let _ = std::log(&alloc::format!(
            "[aid] generative route: the context was cut to {} positions of the {} the file declared.",
            config.seq_len, config.declared_seq_len
        ));
    }
    stage("the model file is open and its geometry is known");

    // A generative model must hold an output head before it is admitted. Refuse
    // here, before any model slot or session is created, so a headless GGUF is
    // never loaded as an active generative model.
    //
    // WHY the head may be the token embedding table: the published Gemma
    // checkpoints ship no `output.weight` of their own and share the token
    // embedding with the projection back to the vocabulary, so a file with no
    // output tensor is not headless when its architecture says it ties one.
    //
    // WHY the reader exists here and not after admission: the streamed run's
    // own read budget is priced from the reader's knowledge of the file (the
    // head's row width fixes one read's size), and the estimate the ledger
    // checks has to carry the bytes the run will hold -- so the reader is
    // built before the estimate, and the budget it is handed before the run
    // is the budget the estimate charged.
    let mut reader = weights::WeightReader::new(table, source);
    if reader.output_head_source(&config).is_none() {
        let _ = std::fs_close(fd);
        reply_with_answer(
            sender_task_id,
            std::ai::STATUS_UNSUPPORTED,
            b"Generation refused: the installed model declares no output tensor and its architecture does not tie one to the token embedding, so it cannot generate tokens.",
            tx_buf,
        );
        // WHY the route stops here and does not fall through: the answer above
        // is the caller's answer, and the declaration-only report below would
        // be a second answer to the same request -- one that claims the reply
        // read none of the file's tensors, which is not what happened.
        return true;
    }

    // Admission is based on memory available now, not total RAM and not a
    // model-name table. The native backend prices geometry parsed from this
    // file and leaves a scaled reserve for the foreground OS workload.
    let _telemetry = match std::memory_telemetry() {
        Ok(telemetry) => telemetry,
        Err(_) => {
            let _ = std::fs_close(fd);
            let _ = std::log(
                "[aid] generative route stopped: the platform gave no physical-memory reading.",
            );
            reply_with_answer(
                sender_task_id,
                std::ai::STATUS_UNAVAILABLE,
                b"Generation unavailable: the platform did not provide a physical-memory reading for resource admission.",
                tx_buf,
            );
            return true;
        }
    };
    // The streamed run's read budget comes from the same reading admission
    // uses: a bounded share of the free RAM the platform reported, capped at
    // the ceilings the service's own discipline states. The cache this buys
    // is bytes the run keeps across tokens so the device does not re-read
    // them, and the head batch is the width of one logits pass's reads; both
    // are charged into the estimate below, so a device that cannot afford
    // them is refused here rather than failing mid-answer.
    let read_budget = weights::StreamedReadBudget::from_free_bytes(_telemetry.free_bytes);
    reader.set_budget(read_budget);
    let _ = std::log(&alloc::format!(
        "[aid] generative route: this run may keep up to {} bytes of block payloads resident ({} of {} blocks selected) and read the output head in batches of up to {} bytes; both are charged to admission.",
        read_budget.block_cache_bytes,
        reader.read_stats().cache.blocks_selected,
        reader.table().blocks_stated(),
        read_budget.head_read_bytes,
    ));
    let mut estimate = match backend::native_generation_resources(&config) {
        Ok(estimate) => estimate,
        Err(_) => {
            let _ = std::fs_close(fd);
            let _ = std::log(
                "[aid] generative route stopped: the backend could not price this geometry.",
            );
            reply_with_answer(
                sender_task_id,
                std::ai::STATUS_UNSUPPORTED,
                b"Generation refused: the native Rust backend could not price this model's declared geometry.",
                tx_buf,
            );
            return true;
        }
    };
    // WHY the budget lands in `scratch`: the estimate's own fields price what
    // the backend allocates by geometry alone. The read budget is on top of
    // that -- bytes the streamed run holds so it does not re-read them -- and
    // the honest place for them is the scratch bucket the admission checks,
    // not hidden inside a weight number the backend did not allocate.
    estimate.scratch = estimate
        .scratch
        .saturating_add(reader.streamed_extra_scratch_bytes(&config) as u64);
    // WHY admission is checked before the model is loaded and recorded after:
    // the ledger charges a model's resident bytes to the handle that owns them,
    // and the handle does not exist until the backend has loaded the model. The
    // check is what refuses a request the device could not hold; the
    // reservation is what makes the model's bytes reclaimable.
    stage("the request is being admitted against the device's free memory");
    match with_broker_ledger(|ledger| ledger.admit_operation(estimate)) {
        Ok(()) => {}
        Err(backend::AdmissionError::InsufficientRam) => {
            let _ = std::fs_close(fd);
            reply_with_answer(
                sender_task_id,
                std::ai::STATUS_UNAVAILABLE,
                b"Generation unavailable: the backend working set plus the foreground OS reserve exceeds RAM available now.",
                tx_buf,
            );
            return true;
        }
        Err(_) => {
            let _ = std::fs_close(fd);
            reply_with_answer(
                sender_task_id,
                std::ai::STATUS_UNAVAILABLE,
                b"Generation unavailable: resource admission rejected request.",
                tx_buf,
            );
            return true;
        }
    }

    let architecture = info.architecture();

    // The handle the ledger charges is the handle the backend hands back, so the
    // backend's own work is done in one scope and the ledger's in another: two
    // locks are never held at once, and no refusal is answered from inside a
    // scope that holds one.
    enum ModelLoad {
        Ready { handle: u64, loaded_here: bool },
        Changed { handle: u64 },
        Unsupported,
    }
    let load = {
        let mut backend = NATIVE_GGUF_BACKEND.lock();
        // Detect a changed publication: an already-loaded model from this path
        // whose digest, size, or kernel generation differs from the descriptor
        // admitted now is unloaded and refused.
        match backend.active_model_by_path(path) {
            Some((handle, bound_sha, bound_len, bound_generation)) => {
                if bound_sha != sha256
                    || bound_len != artifact_bytes
                    || bound_generation != artifact_generation
                {
                    backend.unload_active_model(handle);
                    ModelLoad::Changed { handle }
                } else {
                    ModelLoad::Ready {
                        handle,
                        loaded_here: false,
                    }
                }
            }
            None => {
                let manifest = backend::installed_generative_manifest(
                    architecture,
                    info.file_type,
                    path,
                    artifact_bytes,
                    sha256,
                    estimate,
                );
                match backend.load_model(&manifest) {
                    Ok(handle)
                        if backend.bind_active_model_generation(handle, artifact_generation) =>
                    {
                        ModelLoad::Ready {
                            handle,
                            loaded_here: true,
                        }
                    }
                    Ok(handle) => {
                        backend.unload_active_model(handle);
                        ModelLoad::Unsupported
                    }
                    Err(_) => ModelLoad::Unsupported,
                }
            }
        }
    };
    let (model_handle, model_loaded_here) = match load {
        ModelLoad::Ready { handle, loaded_here } => (handle, loaded_here),
        ModelLoad::Changed { handle } => {
            GENERATIVE_STREAMED_READY.store(false, core::sync::atomic::Ordering::SeqCst);
            // The resident table and tokenizer may still describe the previous
            // generation. Reclaim them together with the backend model, its
            // ledger reservation, and every session bound to that handle.
            invalidate_resident_model_cache();
            let _ = unload_model_everywhere(handle);
            let _ = std::fs_close(fd);
            reply_with_answer(
                sender_task_id,
                std::ai::STATUS_UNAVAILABLE,
                b"Generation refused: the installed model file changed since it was loaded; it must be re-verified before use.",
                tx_buf,
            );
            return true;
        }
        ModelLoad::Unsupported => {
            GENERATIVE_STREAMED_READY.store(false, core::sync::atomic::Ordering::SeqCst);
            let _ = std::fs_close(fd);
            reply_with_answer(
                sender_task_id,
                std::ai::STATUS_UNSUPPORTED,
                b"Generation refused: the installed model is not a supported generative GGUF (architecture, quantization or tokenizer unsupported).",
                tx_buf,
            );
            return true;
        }
    };

    // The model's resident bytes are charged to its handle, and the session that
    // runs it is bound to that handle, so an unload reclaims both.
    stage("the model is being loaded and its bytes are reserved");
    let reservation = with_broker_ledger(|ledger| {
        if ledger.model_resident_bytes(model_handle).is_some() {
            // A model that was already loaded keeps the reservation it was
            // given; charging it twice would double-count the bytes it holds.
            Ok(())
        } else {
            ledger.reserve_resident_for(model_handle, estimate)
        }
    });
    if let Err(error) = reservation {
        // A model that cannot be accounted for is not left loaded: the bytes it
        // holds would sit outside the ledger's accounting.
        if model_loaded_here {
            unload_model_everywhere(model_handle);
        }
        let _ = std::fs_close(fd);
        match error {
            backend::AdmissionError::ModelCapacity => {
                reply_with_answer(
                    sender_task_id,
                    std::ai::STATUS_UNAVAILABLE,
                    b"Generation unavailable: maximum loaded model capacity reached.",
                    tx_buf,
                );
            }
            backend::AdmissionError::InsufficientRam => {
                reply_with_answer(
                    sender_task_id,
                    std::ai::STATUS_UNAVAILABLE,
                    b"Generation unavailable: the backend working set plus the foreground OS reserve exceeds RAM available now.",
                    tx_buf,
                );
            }
            _ => {
                reply_with_answer(
                    sender_task_id,
                    std::ai::STATUS_UNAVAILABLE,
                    b"Generation unavailable: resource admission rejected request.",
                    tx_buf,
                );
            }
        }
        return true;
    }

    let ledger_session_res = with_broker_ledger(|ledger| {
        ledger.create_session_for_model(sender_task_id, 1, model_handle, estimate)
    });
    let ledger_session_id = match ledger_session_res {
        Ok(id) => id,
        Err(backend::AdmissionError::InsufficientRam) => {
            let _ = std::fs_close(fd);
            reply_with_answer(
                sender_task_id,
                std::ai::STATUS_UNAVAILABLE,
                b"Generation unavailable: the backend working set plus the foreground OS reserve exceeds RAM available now.",
                tx_buf,
            );
            return true;
        }
        Err(backend::AdmissionError::SessionCapacity) => {
            let _ = std::fs_close(fd);
            reply_with_answer(
                sender_task_id,
                std::ai::STATUS_UNAVAILABLE,
                b"Generation unavailable: maximum active AI session capacity reached.",
                tx_buf,
            );
            return true;
        }
        Err(_) => {
            let _ = std::fs_close(fd);
            reply_with_answer(
                sender_task_id,
                std::ai::STATUS_UNAVAILABLE,
                b"Generation unavailable: resource admission rejected request.",
                tx_buf,
            );
            return true;
        }
    };

    // Reclaim the broker-ledger session on EVERY exit from here on. Constructing
    // the guard immediately after the reservation is what makes a failed
    // admission release its reservation instead of leaking it.
    struct SessionGuard {
        owner: u64,
        ledger_session_id: u64,
        backend_session_id: Option<u64>,
    }
    impl Drop for SessionGuard {
        fn drop(&mut self) {
            // WHY the ids are cleared before the sessions are destroyed: a
            // cancel that arrives during teardown must not name a session that
            // is on its way out. WHY the compare-exchange: a session that ends
            // must not clear the ids of a session that started after it, so
            // only the holder of an id may withdraw it.
            let _ = ACTIVE_LEDGER_SESSION_ID.compare_exchange(
                self.ledger_session_id,
                0,
                core::sync::atomic::Ordering::SeqCst,
                core::sync::atomic::Ordering::SeqCst,
            );
            if let Some(bsid) = self.backend_session_id {
                let _ = ACTIVE_BACKEND_SESSION_ID.compare_exchange(
                    bsid,
                    0,
                    core::sync::atomic::Ordering::SeqCst,
                    core::sync::atomic::Ordering::SeqCst,
                );
                let mut backend = NATIVE_GGUF_BACKEND.lock();
                let _ = backend.destroy_session(bsid);
            }
            with_broker_ledger(|ledger| {
                let _ = ledger.destroy_session(self.owner, self.ledger_session_id);
            });
        }
    }
    let mut session_guard = SessionGuard {
        owner: sender_task_id,
        ledger_session_id,
        backend_session_id: None,
    };
    // WHY the ledger id is published here: a cancel that arrives while the
    // transformer runs has to name the session the ledger knows about, and
    // the ledger's id is only known once the session exists.
    ACTIVE_LEDGER_SESSION_ID.store(ledger_session_id, core::sync::atomic::Ordering::SeqCst);

    let backend_session_id = {
        let mut backend = NATIVE_GGUF_BACKEND.lock();
        backend.create_session(model_handle, sender_task_id)
    };
    stage("the backend session is open");
    match backend_session_id {
        Ok(sid) => {
            session_guard.backend_session_id = Some(sid);
            // WHY the backend id is published here: the backend numbers its own
            // sessions, so a cancel that names the ledger's id would ask the
            // backend to cancel a session it never created.
            ACTIVE_BACKEND_SESSION_ID.store(sid, core::sync::atomic::Ordering::SeqCst);
            GENERATIVE_STREAMED_READY.store(true, core::sync::atomic::Ordering::SeqCst);
        }
        Err(_) => {
            let _ = std::fs_close(fd);
            reply_with_answer(
                sender_task_id,
                std::ai::STATUS_UNAVAILABLE,
                b"Generation unavailable: a session could not be created for the installed model.",
                tx_buf,
            );
            return true;
        }
    }

    let prompt_text = extract_prompt_text(payload);
    if prompt_text.is_empty() {
        let _ = std::fs_close(fd);
        reply_with_answer(
            sender_task_id,
            std::ai::STATUS_UNSUPPORTED,
            b"Generation refused: this request carries no prompt text. An empty prompt is not a question, and no token was invented to stand in for one.",
            tx_buf,
        );
        return true;
    }

    let tokenizer = match get_or_build_resident_tokenizer(path) {
        Ok(tokenizer) => tokenizer,
        Err(error) => {
            let _ = std::fs_close(fd);
            let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
            let mut notice = Notice::new(&mut scratch);
            notice.word(b"Generation refused: the installed file yielded no vocabulary table -- ");
            tokenizer_refusal_words(error, &mut notice);
            notice.word(b" No ids were invented from the prompt's bytes.");
            reply_with_answer(sender_task_id, std::ai::STATUS_UNSUPPORTED, notice.finish(), tx_buf);
            return true;
        }
    };

    // WHY the id buffer is the file's declared context and not a fixed guess:
    // `encode` refuses a segmentation longer than the buffer with both counts,
    // so a prompt the model cannot address is named rather than truncated.
    let mut prompt_ids = alloc::vec::Vec::new();
    if prompt_ids.try_reserve_exact(config.seq_len).is_err() {
        let _ = std::fs_close(fd);
        reply_with_answer(
            sender_task_id,
            std::ai::STATUS_UNAVAILABLE,
            b"Generation unavailable: the device could not reserve an id buffer for the model's declared context length.",
            tx_buf,
        );
        return true;
    }
    prompt_ids.resize(config.seq_len, 0u32);
    let num_ids = match tokenizer.encode(prompt_text, &mut prompt_ids) {
        Ok(n) => n,
        Err(tokenizer::EncodeError::BeyondBuffer { needed, bound }) => {
            let _ = std::fs_close(fd);
            let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
            let mut notice = Notice::new(&mut scratch);
            notice.word(b"Generation refused: this prompt segments into ");
            notice.byte_count(needed as u64);
            notice.word(b" token ids against the model's declared context of ");
            notice.byte_count(bound as u64);
            notice.word(b" positions. Nothing was truncated -- a cut-off prompt is a different question. Send a shorter prompt.");
            reply_with_answer(sender_task_id, std::ai::STATUS_UNSUPPORTED, notice.finish(), tx_buf);
            return true;
        }
    };
    let tokens = &prompt_ids[..num_ids];
    stage("the prompt is tokenized");

    // WHY the run length is computed from the file: the positions the model
    // declares minus the prompt's own is the room it has for new tokens. A
    // prompt that fills the context leaves none, and the reply says so instead
    // of running past the cache the file sized.
    let max_new_tokens = config.seq_len.saturating_sub(num_ids);
    if max_new_tokens == 0 {
        let _ = std::fs_close(fd);
        let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
        let mut notice = Notice::new(&mut scratch);
        notice.word(b"Generation unavailable: this prompt fills the model's declared context of ");
        notice.byte_count(config.seq_len as u64);
        notice.word(b" positions, leaving no room for a new token.");
        reply_with_answer(sender_task_id, std::ai::STATUS_UNAVAILABLE, notice.finish(), tx_buf);
        return true;
    }
    let temperature = DETERMINISTIC_DECODE_TEMPERATURE;
    let mut generated_bytes = alloc::vec::Vec::new();
    // WHY the token count is kept here and not in the engine: the engine counts
    // the tokens it sampled, and this route counts the tokens it decoded. The
    // two are the same only while the file's vocabulary can read every token,
    // and the progress line below is the one that says which of the two it is
    // reporting.
    let mut tokens_decoded = 0usize;
    // WHY the digest is carried as state: the token log commits to every byte of
    // the answer emitted so far, and re-hashing the whole answer per token is
    // quadratic in the token count. The value is unchanged -- see
    // `RunningAnswerDigest`.
    let mut answer_digest = RunningAnswerDigest::new();
    // WHY the reader's piece bound and not a narrower guess: `decode_token`
    // cuts silently at the buffer's edge, and the reader refuses any piece
    // wider than this bound, so it is the widest piece the file can declare.
    let mut decode_buf = [0u8; tokenizer::MAX_PIECE_BYTES];

    let kv_owner = resolve_kv_cache_owner(model_handle, sender_task_id);
    let active_auth = ActiveGenerationAuth::new(kv_owner, captured_auth_epoch);
    let auth_revoked = core::cell::Cell::new(false);
    struct ActiveGenerationOwnerGuard(Option<KvCacheOwner>);
    impl Drop for ActiveGenerationOwnerGuard {
        fn drop(&mut self) {
            clear_active_kv_owner_if_matching(self.0);
        }
    }
    let _active_owner_guard = ActiveGenerationOwnerGuard(kv_owner);
    let is_cancelled = || {
        let unlocked_now = active_auth
            .owner
            .map(|o| bound_user_unlocked(o.user_id) && owner_task_is_live(o))
            .unwrap_or(false);
        if !active_auth.is_valid(unlocked_now) {
            auth_revoked.set(true);
            if let Some(o) = active_auth.owner {
                invalidate_resident_kv_cache_for_task(o.task_id);
            } else {
                invalidate_resident_kv_cache();
            }
            return true;
        }
        if ACTIVE_SESSION_CANCELLED.load(core::sync::atomic::Ordering::SeqCst) == session_id
            || with_broker_ledger(|l| l.is_cancelled(ledger_session_id))
        {
            invalidate_resident_kv_cache_for_task(sender_task_id);
            return true;
        }
        let mut poll_buf = [0u8; 1024];
        while let Ok((sender, msg_type, len)) = std::ipc::receive_any(&mut poll_buf) {
            if msg_type == std::ai::MSG_TYPE_CANCEL {
                let is_admin = sender == 1 || std::task_identity_query(sender).map(|id| id.is_system != 0).unwrap_or(false);
                if sender == sender_task_id || is_admin {
                    ACTIVE_SESSION_CANCELLED.store(session_id, core::sync::atomic::Ordering::SeqCst);
                    with_broker_ledger(|ledger| {
                        let _ = ledger.cancel(sender_task_id, ledger_session_id);
                    });
                    if let Some(bsid) = session_guard.backend_session_id {
                        let mut backend = NATIVE_GGUF_BACKEND.lock();
                        let _ = backend.cancel(bsid);
                    }
                    invalidate_resident_kv_cache_for_task(sender_task_id);
                    let _ = std::log("[aid] cancellation requested via IPC during generation");
                    let mut cancel_tx = [0u8; 1024];
                    emit_inference_response(
                        sender,
                        std::ai::STATUS_SUCCESS,
                        b"[Cancellation acknowledged]",
                        &mut cancel_tx,
                    );
                    return true;
                } else {
                    let mut rej_tx = [0u8; 1024];
                    emit_inference_response(
                        sender,
                        std::ai::STATUS_ERROR,
                        CANCELLATION_REJECTED_NOTICE,
                        &mut rej_tx,
                    );
                }
            } else if msg_type == MSG_TYPE_GENERATE
                || msg_type == MSG_TYPE_GENERATE_ALT
            {
                let mut busy_tx = [0u8; 1024];
                // WHY the refusal travels under the request's own type: a
                // caller correlates a reply with the request it sent by the
                // reply's type, and a GENERATE_ALT request refused under
                // GENERATE's type reads as an answer to a different request.
                emit_response_as(
                    sender,
                    std::ai::STATUS_UNAVAILABLE,
                    msg_type,
                    b"Inference service busy: active generation in progress",
                    &mut busy_tx,
                );
            } else {
                // WHY the disposition is a shared decision: this loop takes the
                // message out of the kernel's mailbox, and the mailbox is a
                // queue -- a message that is consumed and neither held nor
                // answered is a caller left waiting on a reply that was never
                // sent. A caller's request is held for the service loop when
                // the ring can take it, and refused when it cannot, or when no
                // bytes and no verb would let the loop answer it either.
                let facts = UnservedIpcFacts {
                    msg_type,
                    len,
                    deferral_is_drained_here: true,
                    ring_has_room: deferred_ring_has_room(),
                    // The generation owner already answered for itself above;
                    // every other sender here is a caller with no generation to
                    // cancel, which is exactly the case that used to vanish.
                    sender_is_authorized: sender != 0,
                };
                let reason = if ipc_message_carries_a_request(facts.len, facts.msg_type) {
                    UNANSWERED_DURING_GENERATION
                } else {
                    UNANSWERED_NO_REQUEST
                };
                match unserved_ipc_action(&facts) {
                    UnservedIpcAction::Defer => {
                        if !push_deferred_ipc(sender, msg_type, &poll_buf[..len]) {
                            // WHY the caller is answered when the ring cannot
                            // take the message: the receive above consumed the
                            // caller's request, so a push that failed and was
                            // ignored is a caller waiting on a reply that was
                            // never sent. The refusal is the same shape the
                            // ring-full path already gives.
                            let mut busy_tx = [0u8; 1024];
                            refuse_unserved_ipc(
                                sender,
                                msg_type,
                                STATUS_UNAVAILABLE,
                                UNANSWERED_DURING_GENERATION,
                                &mut busy_tx,
                            );
                        }
                    }
                    UnservedIpcAction::Refuse => {
                        let mut busy_tx = [0u8; 1024];
                        let _ = std::log("[aid] refused a message that arrived during a generation rather than dropping it.");
                        refuse_unserved_ipc(
                            sender,
                            msg_type,
                            STATUS_UNAVAILABLE,
                            reason,
                            &mut busy_tx,
                        );
                    }
                }
            }
        }
        false
    };

    stage("the transformer is running");
    // WHY the device measures its own run: a speed claim about a phone is only
    // worth what the phone measured. The host's number comes from the
    // development machine's memory and cores; these are the device's own
    // ticks, its own bytes read from its own storage, and its own session
    // footprint.
    let run_started_ms = std::get_ticks().unwrap_or(0);
    let mut first_token_ms: Option<u64> = None;
    let params = inference::SamplingParams::from_temperature(temperature);
    let eos_id = tokenizer.eos_id();
    let eot_id = tokenizer.eot_id();
    let kv_unlocked_before = active_auth
        .owner
        .map(|o| bound_user_unlocked(o.user_id) && owner_task_is_live(o))
        .unwrap_or(false);
    if !active_auth.is_valid(kv_unlocked_before) {
        let _ = std::fs_close(fd);
        invalidate_resident_kv_cache();
        if active_auth.owner.map(owner_task_is_live).unwrap_or(false) {
            reply_with_answer(
                sender_task_id,
                std::ai::STATUS_UNAVAILABLE,
                b"Generation refused: user session locked or revoked before execution.",
                tx_buf,
            );
        }
        return true;
    }
    let mut delivery_authorized = false;
    let ran = match take_or_alloc_resident_kv_cache(kv_owner, kv_unlocked_before, &config) {
        Err(err) => Err(err),
        Ok((mut kv_cache, _reused)) => {
            let res = weights::run_generative_model_with_kv_cache_sampled(
                &mut reader,
                &config,
                tokens,
                &mut kv_cache,
                max_new_tokens,
                &params,
                &is_cancelled,
                |token_id, measurement| {
                    if Some(token_id) == eos_id || Some(token_id) == eot_id {
                        return false;
                    }
                    if let Ok(tokenizer) = get_or_build_resident_tokenizer(path) {
                        let n = tokenizer.decode_token(token_id, &mut decode_buf);
                        if n > 0 {
                            generated_bytes.extend_from_slice(&decode_buf[..n]);
                            tokens_decoded += 1;
                            if first_token_ms.is_none() {
                                first_token_ms = Some(std::get_ticks().unwrap_or(run_started_ms));
                            }
                            answer_digest.absorb(&decode_buf[..n]);
                            let _ = std::log(&format_redacted_token_log(
                                tokens_decoded,
                                n,
                                &answer_digest.hex(),
                            ));
                            let measured_at_ms = std::get_ticks().unwrap_or(run_started_ms);
                            let _ = std::log(&alloc::format!(
                                "[aid] device measurement: token {} of the run so far; first token after {} ms; the run has taken {} ms; {} bytes read across {} tensor(s) ({} block bytes across {} positioned block reads, {} head bytes across {} positioned head reads); the widest block slot held {} bytes; the session reserved {} bytes of key/value cache.",
                                tokens_decoded,
                                first_token_ms
                                    .map(|at| at.saturating_sub(run_started_ms))
                                    .unwrap_or(0),
                                measured_at_ms.saturating_sub(run_started_ms),
                                measurement.bytes_read,
                                measurement.tensors_read,
                                measurement.reads.block.bytes,
                                measurement.reads.block.requests,
                                measurement.reads.head.bytes,
                                measurement.reads.head.requests,
                                measurement.peak_slot_bytes,
                                config.kv_cache_bytes(),
                            ));
                        }
                    }
                    true
                },
            );
            let kv_unlocked_after = active_auth
                .owner
                .map(|o| bound_user_unlocked(o.user_id) && owner_task_is_live(o))
                .unwrap_or(false);
            delivery_authorized = active_auth.finish_kv_and_authorize_delivery(
                res.is_ok(),
                kv_unlocked_after,
                kv_cache,
                &mut generated_bytes,
            );
            res
        }
    };
    let _ = std::fs_close(fd);

    // WHY the measurement is printed even when the run failed: a run that read
    // the model and produced nothing is still a measurement of this device's
    // read path, and the bytes it read are the evidence of what the run cost.
    let run_ended_ms = std::get_ticks().unwrap_or(run_started_ms);
    let first_token_after = first_token_ms
        .map(|at| at.saturating_sub(run_started_ms))
        .unwrap_or(0);
    let (bytes_read, peak_slot_bytes, tensors_read) = reader.measured();
    let reads = reader.read_stats();
    let cache = reads.cache;
    // WHY the denominator is the file's own block count and not the
    // architecture's layer count: the cache selected from the blocks the
    // file NAMED, and a report that divided that number by a different
    // population could print "selected 30 of 26 blocks" on a file whose
    // names run past its metadata. The two are the same number for every
    // well-formed file; when they are not, this line says what the cache
    // actually chose.
    let blocks_named = reader.table().blocks_stated();
    let _ = std::log(&alloc::format!(
        "[aid] device measurement: first token after {} ms; the run took {} ms; {} token(s) decoded; {} bytes read across {} tensor(s); the widest block slot held {} bytes; the session reserved {} bytes of key/value cache; the run's positioned reads: {} block bytes across {} reads and {} head bytes across {} reads; the block cache selected {} of {} blocks and served {} of {} block loads carrying {} bytes.",
        first_token_after,
        run_ended_ms.saturating_sub(run_started_ms),
        tokens_decoded,
        bytes_read,
        tensors_read,
        peak_slot_bytes,
        config.kv_cache_bytes(),
        reads.block.bytes,
        reads.block.requests,
        reads.head.bytes,
        reads.head.requests,
        cache.blocks_selected,
        blocks_named,
        cache.hits,
        cache.hits + cache.misses,
        cache.bytes_served,
    ));

    match ran {
        Ok(count) if count > 0 => {
            let task_live_deliver = active_auth.owner.map(owner_task_is_live).unwrap_or(false);
            let unlocked_deliver = active_auth
                .owner
                .map(|o| bound_user_unlocked(o.user_id) && task_live_deliver)
                .unwrap_or(false);
            if !delivery_authorized
                || !active_auth.is_valid(unlocked_deliver)
                || is_cancelled()
            {
                generated_bytes.fill(0);
                invalidate_resident_kv_cache();
                if task_live_deliver {
                    reply_with_answer(
                        sender_task_id,
                        std::ai::STATUS_UNAVAILABLE,
                        b"Generation refused: user session locked or revoked before delivery.",
                        tx_buf,
                    );
                } else {
                    let _ = std::log("[aid] generation aborted: caller task exited before delivery.");
                }
            } else if generated_bytes.is_empty() {
                let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
                let mut notice = Notice::new(&mut scratch);
                notice.word(b"Generation unavailable: the model sampled ");
                notice.number(count as u32);
                notice.word(b" tokens, but decoding them through the file's own vocabulary produced no bytes. No answer was authored to stand in for them.");
                reply_with_answer(sender_task_id, std::ai::STATUS_UNAVAILABLE, notice.finish(), tx_buf);
            } else {
                let _ = std::log("[aid] native transformer execution generated new tokens.");
                reply_with_answer(sender_task_id, std::ai::STATUS_SUCCESS, generated_bytes.as_slice(), tx_buf);
            }
            true
        }
        Ok(_) => {
            let task_live_deliver = active_auth.owner.map(owner_task_is_live).unwrap_or(false);
            let unlocked_deliver = active_auth
                .owner
                .map(|o| bound_user_unlocked(o.user_id) && task_live_deliver)
                .unwrap_or(false);
            if !delivery_authorized || !active_auth.is_valid(unlocked_deliver) {
                generated_bytes.fill(0);
                invalidate_resident_kv_cache();
                if task_live_deliver {
                    reply_with_answer(
                        sender_task_id,
                        std::ai::STATUS_UNAVAILABLE,
                        b"Generation refused: user session locked or revoked before delivery.",
                        tx_buf,
                    );
                }
            } else {
                // WHY this is an arm of its own: a run that finished without a token
                // is not a run that could not read the weights, and answering it with
                // the file's own declaration would claim the reply read none of the
                // file's tensors when the run had already read them.
                let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
                let mut notice = Notice::new(&mut scratch);
                notice.word(b"Generation unavailable: the model sampled no token to decode, so no answer was authored to stand in for one.");
                reply_with_answer(sender_task_id, std::ai::STATUS_UNAVAILABLE, notice.finish(), tx_buf);
            }
            true
        }
        Err(weights::LoadError::Graph(crate::inference::InferenceError::Cancelled)) => {
            let task_live_now = active_auth.owner.map(owner_task_is_live).unwrap_or(false);
            let unlocked_now = active_auth
                .owner
                .map(|o| bound_user_unlocked(o.user_id) && task_live_now)
                .unwrap_or(false);
            if auth_revoked.get()
                || !unlocked_now
                || !task_live_now
                || (!is_cancelled() && !active_auth.is_valid(unlocked_now))
            {
                generated_bytes.fill(0);
                invalidate_resident_kv_cache();
                if task_live_now {
                    reply_with_answer(
                        sender_task_id,
                        std::ai::STATUS_UNAVAILABLE,
                        b"Generation refused: user session locked or revoked during execution.",
                        tx_buf,
                    );
                } else {
                    let _ = std::log("[aid] generation aborted: caller task exited during execution.");
                }
            } else {
                generated_bytes.fill(0);
                invalidate_resident_kv_cache();
                let _ = std::log("[aid] generation cancelled; resources reclaimed.");
            }
            true
        }
        Err(error) => {
            // WHY the concrete error is named here: this refusal used to be
            // answered with the file's own declaration, which says the reply
            // read none of the file's tensors -- but the run had already read
            // them and stopped on one of them. The reader has to be told which
            // tensor, and which number, stopped the run.
            let _ = std::log(&alloc::format!(
                "[aid] generative route: the run stopped with {:?}.",
                error
            ));
            let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
            let (status, notice) = generation_load_notice(&error, &mut scratch);
            reply_with_answer(sender_task_id, status, notice, tx_buf);
            true
        }
    }
}

/// Why the arm ran nothing at all.
fn embedding_gap_notice<'a>(gap: EmbeddingGap, buf: &'a mut [u8]) -> (u32, &'a [u8]) {
    let mut notice = Notice::new(buf);
    let status = match gap {
        EmbeddingGap::NoWeights => {
            notice.word(
                b"Embedding refused: the strict-neural flag is set and the model namespace holds no weights file (/data/models/embeddinggemma-2.gguf) the probe read.",
            );
            STATUS_UNAVAILABLE
        }
        EmbeddingGap::NoVocabTokenizer => {
            // WHY this still exists: the mapping is now read from the file, so
            // nothing should land here -- but the planner can be handed a strict
            // request whose text was never offered to the table, and an unreachable
            // branch is not a reason to remove the one refusal that names the
            // vocabulary gap in the words the contract gate reads. It says what the
            // file is missing, and it does not claim the ids were ever guessed.
            notice.word(
                b"Embedding refused: the strict-neural flag is set and this request carries text, not token ids, and no ids were mapped from the installed file's own declared vocabulary. Send a token-id stream, or drop the flag and take the labelled lexical baseline.",
            );
            STATUS_UNSUPPORTED
        }
        EmbeddingGap::IdStreamFull(needed, bound) => {
            notice.word(b"Embedding refused: this file's own vocabulary segments the text into ");
            notice.byte_count(needed as u64);
            notice.word(b" token ids and one embedding run answers at most ");
            notice.byte_count(bound as u64);
            notice.word(
                b". Nothing was truncated -- a cut-off id stream is a different prompt, and its vector would be filed under this one. Send a shorter text, or a token-id stream of your own.",
            );
            STATUS_UNSUPPORTED
        }
        EmbeddingGap::VocabularyRefused(error) => {
            // The table said why, in numbers, and both are relayed rather than
            // flattened into one "unsupported": a 16 MiB budget and a 129-byte piece
            // have different next moves.
            notice.word(b"Embedding refused: the installed file yielded no vocabulary table -- ");
            tokenizer_refusal_words(error, &mut notice);
            notice.word(
                b" Drop the strict-neural flag to take the labelled lexical baseline, or send a token-id stream.",
            );
            STATUS_UNSUPPORTED
        }
        EmbeddingGap::InputTruncated(declared, arrived) => {
            // Both counts, because the caller is the only party that knows how long
            // its prompt was and cannot see what the transport did to it. A refusal
            // that said only "too long" would leave it guessing what would have fit.
            notice.word(b"Embedding refused: this request declares ");
            notice.byte_count(declared as u64);
            notice.word(b" input bytes and the transport delivered ");
            notice.byte_count(arrived as u64);
            notice.word(
                b". Nothing was answered from the piece that arrived: the bytes in front of this service are the request's own header followed partway through the prompt, and a vector made from them would be filed under a request the device never received.",
            );
            notice.word(b" Re-send with an input no longer than the bytes that arrived.");
            STATUS_UNSUPPORTED
        }
        EmbeddingGap::EmptyRequest => {
            // WHAT this refusal may not do is recycle the sentence above it. Every
            // other strict-neural gap here can point the caller at dropping the
            // flag, because the labelled lexical projection genuinely answers a text
            // request -- but an empty request has no query for that projection
            // either, so "drop the flag" would promise an answer that does not
            // exist. And it may not claim the request carried text: it carried
            // nothing, which is the whole reason nothing runs.
            notice.word(
                b"Embedding refused: the strict-neural flag is set and this request carries neither text nor token ids -- it declares no input and the transport delivered none, so nothing reached this service for a model to run on. Dropping the flag is not a way past it: the labelled lexical baseline has no query to project either, and a vector out of an empty request would be this service answering a question nobody asked. Send text, or a token-id stream.",
            );
            STATUS_UNSUPPORTED
        }
    };
    (status, notice.finish())
}

/// Renders one `TokenizerError` into a refusal notice, with the numbers it carries.
///
/// WHY a helper: three of these refusals name two numbers each, and a notice that
/// said "too large" without them would leave the reader with nothing to act on --
/// the same reason every other refusal in this file prints both.
fn tokenizer_refusal_words<'a>(error: tokenizer::TokenizerError, notice: &mut Notice<'a>) {
    use tokenizer::TokenizerError as E;
    match error {
        E::Reader(gguf::GgufError::UnsupportedVersion(v)) => {
            notice.word(b"GGUF version ");
            notice.byte_count(v as u64);
            notice.word(b" is not one the reader walks.");
        }
        E::Reader(gguf::GgufError::CorruptedTensor) => {
            notice.word(b"the metadata walk lost its place at a tensor descriptor.");
        }
        E::Reader(gguf::GgufError::BufferTooShort) => {
            notice.word(b"the file stopped inside its own metadata.");
        }
        E::Reader(gguf::GgufError::InvalidMetadata) => {
            notice.word(b"a metadata value is not the shape its key names.");
        }
        E::Reader(gguf::GgufError::ReadFailed) => {
            notice.word(b"a positioned read of the metadata failed.");
        }
        E::Reader(_) => notice.word(b"the metadata reader refused the file."),
        E::NoVocabulary => notice.word(
            b"the file states no tokenizer.ggml.tokens the encoder is allowed to emit, and there is no built-in vocabulary to fall back to.",
        ),
        E::FileNotFound => {
            notice.word(b"the file the probe named could not be opened when the table was built.")
        }
        E::VocabTooLarge(needed, budget) => {
            notice.word(b"its declared vocabulary needs ");
            notice.byte_count(needed as u64);
            notice.word(b" bytes against a bound of ");
            notice.byte_count(budget as u64);
            notice.word(b"; it was refused before a single token was read.");
        }
        E::VocabHeldTooLarge(needed, budget) => {
            notice.word(b"the table outgrew its estimate at ");
            notice.byte_count(needed as u64);
            notice.word(b" bytes against a bound of ");
            notice.byte_count(budget as u64);
            notice.word(b".");
        }
        E::PieceTooLong(id, stated, bound) => {
            notice.word(b"token id ");
            notice.number(id);
            notice.word(b" states ");
            notice.byte_count(stated as u64);
            notice.word(b" bytes where the reader's window holds ");
            notice.byte_count(bound as u64);
            notice.word(b".");
        }
        E::ArrayLengthMismatch(key, found, expected) => {
            notice.word(key.as_bytes());
            notice.word(b" declares ");
            notice.number(found);
            notice.word(b" entries beside a vocabulary of ");
            notice.number(expected);
            notice.word(b".");
        }
        E::BadArrayShape(key, found) => {
            notice.word(key.as_bytes());
            notice.word(b" has element type ");
            notice.number(found);
            notice.word(b", which is not the kind that key names.");
        }
        E::Truncated(key) => {
            notice.word(b"the file stopped inside ");
            notice.word(key.as_bytes());
            notice.word(b".");
        }
        E::ArithmeticOverflow => {
            notice.word(b"a length in the file does not fit this device's address width.")
        }
    }
}

/// Answers an embedding request with the lexical projection, labelled as such.
///
/// WHY a function: three branches can land here (no file, file plus text, and a
/// planner change), and every one of them must carry the same status. The bug
/// this closes was one of them carrying `STATUS_SUCCESS` instead.
fn reply_lexical_baseline(
    sender_task_id: u64,
    query_text: &[u8],
    target_dim: usize,
    latency_micros: u64,
    tx_buf: &mut [u8; 1024],
) {
    let mut q7_out = [0i8; EMBEDDING_DIM];
    embedding::compute_embedding_768(query_text, target_dim, None, Some(&mut q7_out));

    // WHY the baseline says so on the console: the file-backed answer prints
    // its own line, so a request answered from the baseline printed nothing
    // and a reader could not tell that answer from a service that never
    // answered at all. The line now names what went out and how much of it,
    // because a sentence that reads as a delivery of an answer that was never
    // sent is the lie this route existed to end.
    // WHY the components are re-read as bytes: a Q7 component is one signed byte,
    // and the pipe carries bytes. The cast is over the same memory the run just
    // filled, so the components arrive in the answer's own order.
    let vector_bytes =
        unsafe { core::slice::from_raw_parts(q7_out.as_ptr() as *const u8, target_dim) };
    let delivered =
        deliver_embedding_vector(sender_task_id, STATUS_BASELINE_LEXICAL, vector_bytes, tx_buf);

    // WHY the vector is not laid into `tx_buf` at all: the inline mailbox
    // carries sixty-four bytes and the narrowest vector this platform offers is
    // 128 components, so a frame built inline was refused by the transport and
    // swallowed, and the caller waited for an answer that never arrived. The
    // components travel on the answer channel, one signed byte each.
    let _ = std::log(&alloc::format!(
        "[aid] answered an embedding request from the lexical baseline; no file-backed weights were served; {} of {} vector bytes went over the answer channel after {} us.",
        if delivered { target_dim } else { 0 },
        target_dim,
        latency_micros,
    ));
}

/// Whether the device's own catalogue says it can run this entry for this role.
///
/// WHY the three conditions are one predicate: the catalogue describes the
/// platform's models, but which of them this device holds is a second fact, and
/// a role-resolution answer that named an entry with only the first fact would
/// send a caller looking for a file that is not there. The admission is the
/// platform's decision about the bytes, and the state is the device's decision
/// about the file; a caller needs both, and for the role that was asked for.
fn catalogue_entry_serves_role(entry: &catalogue::ModelEntry, requested_role: u32) -> bool {
    entry.role as u32 == requested_role
        && entry.admission == catalogue::ADMISSION_ADMITTED
        && (entry.state == catalogue::STATE_INSTALLED || entry.state == catalogue::STATE_PRESENT)
}

/// The index of the catalogue entry a role resolution may name, or `None` when
/// the device cannot honestly name one.
///
/// WHY the device's own catalogue answers first: the catalogue says which model
/// serves a role, and the device's own observation says whether this device
/// holds it. A binding file that names a model this device does not hold would
/// answer with a model the caller cannot run, so the binding is only ever
/// consulted as a way to *confirm* one of the entries the catalogue and the
/// device already agree on.
///
/// WHY the binding check is still written out after the first search: a
/// `/data/ai/model_defaults.bin` is a file on the device's writable partition
/// and is therefore untrusted input. The first search answers from the
/// catalogue alone, so the binding's id can only ever agree with a search that
/// has already succeeded -- which is exactly the check that keeps this function
/// from being a hole in the predicate above it. It is evaluated on every query
/// the catalogue cannot answer, so a caller whose binding names an absent,
/// refused, mismatched or differently-rolled model is answered `None` and
/// reaches the caller's `STATUS_UNAVAILABLE` branch rather than a name.
fn role_resolution_entry(
    entries: &[catalogue::ModelEntry],
    requested_role: u32,
    binding_id: Option<&str>,
) -> Option<usize> {
    let catalogue_answer = entries
        .iter()
        .position(|entry| catalogue_entry_serves_role(entry, requested_role));
    if catalogue_answer.is_some() {
        return catalogue_answer;
    }
    let bound_id = binding_id?;
    entries.iter().position(|entry| {
        catalogue_entry_serves_role(entry, requested_role) && entry.id_str() == bound_id
    })
}

/// What a framed request's `model_id` asks the device to run.
///
/// WHY this exists: the launcher frames generation requests with a semantic
/// role (`MODEL_ROLE_GENERATIVE_TEXT`) and the Agent Manager frames embeddings
/// that name no model, and the request format carries a role value only -- no
/// wire extension could carry a catalogue identifier. The service therefore
/// reads the role the request states and answers from the catalogue that binds
/// models to roles. Selection is NOT authority: the trust gate, the admission
/// and the ledger accounting behind the chosen path are the same ones the
/// probe's path has always had, and a request that names no role keeps the
/// fixed probe slots -- the no-id fallback -- exactly as it always has.
enum FramedModelSelection<'a> {
    /// The request names no role: the fixed probe slots answer, as they always
    /// have.
    NoId,
    /// The request named a role and the catalogue resolves it to this entry.
    Resolved { entry: &'a catalogue::ModelEntry },
    /// The request named something this device cannot serve, and the refusal
    /// names why.
    Refused(FramedRoleRefusal<'a>),
}

/// Why the model a framed request named could not serve it.
///
/// WHY the states are distinct: each one has a different next move. An id
/// outside the role table is a malformed request; a role the catalogue does not
/// name has no model to install; a refused entry is one the platform will not
/// run however many bytes are here; an artifact-only entry is one the device
/// has not promoted to admitted; an uninstalled entry is one this device does
/// not hold; a mismatched entry is one whose bytes on this device are not the
/// catalogue's. One "unavailable" would collapse six repairs into one sentence.
enum FramedRoleRefusal<'a> {
    /// The id is header-shaped but outside the platform's role table.
    OutsideRoleTable(u32),
    /// The catalogue names no entry for this role.
    NoCatalogueEntry(u32),
    /// The catalogue's entry for this role is one the platform refuses.
    CatalogueRefused { role: u32, entry: &'a catalogue::ModelEntry },
    /// The catalogue's entry for this role is artifact-only: the device has not
    /// admitted it to run here.
    NotAdmitted { role: u32, entry: &'a catalogue::ModelEntry },
    /// The catalogue describes the entry, but this device does not hold it.
    NotInstalled { role: u32, entry: &'a catalogue::ModelEntry },
    /// The device holds bytes that are not the ones the catalogue describes.
    Mismatched { role: u32, entry: &'a catalogue::ModelEntry },
}

/// The role's name as the SDK spells it, for a refusal sentence.
fn role_name(role: u32) -> &'static [u8] {
    match std::ai::ModelRole::from_u32(role) {
        Some(role) => role.as_str().as_bytes(),
        None => b"unknown role",
    }
}

/// The refusal a role earns when no catalogue entry can serve it, classified
/// by what the device found for the catalogue's own entry of that role.
///
/// WHY the first entry of the role is the one named: this is reached only when
/// no entry of the role can serve it -- `role_resolution_entry` would have
/// answered otherwise -- so every entry of the role has failed, and the first
/// one's state is an honest account of the refusal. The registry record names
/// every entry's state for a reader that wants the whole picture.
fn classify_role_refusal(
    entries: &[catalogue::ModelEntry],
    role: u32,
) -> FramedRoleRefusal<'_> {
    for entry in entries {
        if entry.role as u32 != role {
            continue;
        }
        return match (entry.admission, entry.state) {
            (catalogue::ADMISSION_REFUSED, _) => {
                FramedRoleRefusal::CatalogueRefused { role, entry }
            }
            (catalogue::ADMISSION_ARTIFACT_ONLY, _) => {
                FramedRoleRefusal::NotAdmitted { role, entry }
            }
            (catalogue::ADMISSION_ADMITTED, catalogue::STATE_MISMATCHED) => {
                FramedRoleRefusal::Mismatched { role, entry }
            }
            // The admitted states left are the ones the search above could not
            // have reached: `installed` and `present` would have resolved, and
            // an admitted entry is never observed as `refused`. `absent` is the
            // honest name for whatever else the device found.
            _ => FramedRoleRefusal::NotInstalled { role, entry },
        };
    }
    FramedRoleRefusal::NoCatalogueEntry(role)
}

/// The catalogue's answer to a framed request's `model_id`.
///
/// WHY this is a pure function of the request and the catalogue: the decision
/// is which file the device runs for the role the request named, and the
/// decision has to be provable on the host -- the host cannot open the device's
/// catalogue, so the function that reads it takes the catalogue as an argument
/// and the arm that owns the I/O feeds it.
///
/// WHY `0` is no id: `MODEL_ROLE_UNSPECIFIED` names no role, and a request that
/// names no role is answered by the fixed probe slots -- the no-id fallback --
/// rather than refused for having named nothing.
///
/// WHY the device's binding file is not consulted here: `role_resolution_entry`
/// consults the binding only to confirm an entry the catalogue search has
/// already excluded, so it can never change this answer, and a request names a
/// role -- not a device default.
fn framed_model_selection(
    model_id: Option<u32>,
    entries: &[catalogue::ModelEntry],
) -> FramedModelSelection<'_> {
    let Some(id) = model_id else {
        return FramedModelSelection::NoId;
    };
    if id == std::ai::MODEL_ROLE_UNSPECIFIED {
        return FramedModelSelection::NoId;
    }
    if std::ai::ModelRole::from_u32(id).is_none() {
        return FramedModelSelection::Refused(FramedRoleRefusal::OutsideRoleTable(id));
    }
    match role_resolution_entry(entries, id, None) {
        Some(index) => FramedModelSelection::Resolved {
            entry: &entries[index],
        },
        None => FramedModelSelection::Refused(classify_role_refusal(entries, id)),
    }
}

/// The `model_id` a header-shaped payload carries, or `None` when the payload
/// is not a framed request on this route.
///
/// WHY the shape predicate is a parameter: each route reads its own clauses --
/// the generative route trusts a header that names no output dimension, while
/// the embedding route also demands a dimension the SDK could have written. A
/// reader that used the other route's predicate would disagree with that
/// route's own parse about which bytes are a request, and the selection would
/// read an id from a payload the arm treats as prose.
fn framed_request_model_id(
    payload: &[u8],
    shape: impl Fn(&std::ai::AiInferenceRequest) -> bool,
) -> Option<u32> {
    let hdr = core::mem::size_of::<std::ai::AiInferenceRequest>();
    if payload.len() < hdr {
        return None;
    }
    let req = unsafe {
        core::ptr::read_unaligned(payload.as_ptr() as *const std::ai::AiInferenceRequest)
    };
    if shape(&req) {
        Some(req.model_id)
    } else {
        None
    }
}

/// Loads the catalogue and asks the device what it holds, with the same
/// per-device promotion the role-resolution query uses.
///
/// WHY the promotion is part of the load: the generative entry is
/// artifact-only in the static catalogue, and the device admits it only after
/// measuring that its own copy passes the streamed-execution probe. A selection
/// that read the catalogue without that promotion would refuse the generative
/// role on a device that holds and can run the model.
fn load_observed_catalogue(entries: &mut [catalogue::ModelEntry]) -> usize {
    let count = catalogue::load_and_observe(entries);
    let _ = reconcile_streamed_registry_admissions_with(
        entries,
        count,
        verify_streamed_gguf_artifact_at,
    );
    count
}

/// The sentence a caller reads when the model their request named cannot serve
/// it.
///
/// WHY the sentence names the entry and the platform's own reason: the refusal
/// is about one catalogue entry -- the one the role resolved to, or the one
/// this device could not hold -- and a caller told only "unavailable" cannot
/// tell an uninstalled model from a refused one, or know which model the device
/// meant. WHY `kind` is a parameter: the generative route and the embedding
/// route answer with the same fact in their own words, as `trust_refusal_notice`
/// does.
fn framed_role_refusal_notice<'a>(
    kind: &[u8],
    refusal: &FramedRoleRefusal<'_>,
    buf: &'a mut [u8],
) -> (u32, &'a [u8]) {
    let mut notice = Notice::new(buf);
    notice.word(kind);
    notice.word(b" refused: ");
    if let FramedRoleRefusal::OutsideRoleTable(id) = refusal {
        notice.word(b"the request names model id ");
        notice.number(*id);
        notice.word(b", which is outside the platform's role table: it names neither a semantic role nor a model this device knows. No model was run.");
        return (std::ai::STATUS_UNAVAILABLE, notice.finish());
    }
    if let FramedRoleRefusal::NoCatalogueEntry(role) = refusal {
        notice.word(b"the device's model catalogue names no model for the ");
        notice.word(role_name(*role));
        notice.word(b" role, so there is nothing this device can run for it. No model was run.");
        return (std::ai::STATUS_UNAVAILABLE, notice.finish());
    }
    match refusal {
        FramedRoleRefusal::CatalogueRefused { role, entry } => catalogue_entry_clause(
            &mut notice,
            *role,
            entry,
            b"is refused by the platform",
        ),
        FramedRoleRefusal::NotAdmitted { role, entry } => catalogue_entry_clause(
            &mut notice,
            *role,
            entry,
            b"is artifact-only and the platform has not admitted it to run here",
        ),
        FramedRoleRefusal::NotInstalled { role, entry } => catalogue_entry_clause(
            &mut notice,
            *role,
            entry,
            b"is described by the catalogue but is not installed on this device",
        ),
        FramedRoleRefusal::Mismatched { role, entry } => catalogue_entry_clause(
            &mut notice,
            *role,
            entry,
            b"is not the bytes this device holds",
        ),
        // Both were answered above; the arm returns before this match.
        FramedRoleRefusal::OutsideRoleTable(_) | FramedRoleRefusal::NoCatalogueEntry(_) => {}
    }
    notice.word(b". No model was run.");
    (std::ai::STATUS_UNAVAILABLE, notice.finish())
}

/// Writes the "the catalogue's <role> model <id> <clause>: <reason>" fragment
/// an entry-shaped refusal is built from.
///
/// WHY the platform's own words follow the clause: a refused or artifact-only
/// entry carries the catalogue's reason, and a mismatched entry carries what
/// this device found wrong with it. An entry with no reason states the clause
/// and stops; an empty reason is not a gap to fill with a guess.
fn catalogue_entry_clause(
    notice: &mut Notice<'_>,
    role: u32,
    entry: &catalogue::ModelEntry,
    clause: &[u8],
) {
    notice.word(b"the catalogue's ");
    notice.word(role_name(role));
    notice.word(b" model ");
    notice.word(entry.id_str().as_bytes());
    notice.word(b" ");
    notice.word(clause);
    let reason = entry.refusal_reason_str();
    if !reason.is_empty() {
        notice.word(b": ");
        notice.word(reason.as_bytes());
    }
}

/// Answers a generative request whose named model cannot serve it.
///
/// WHY a helper and not an inline block: the refusal owns its own notice
/// window, so the arm's window sites stay the ones the contract gate counts.
fn answer_generative_selection_refusal(
    sender_task_id: u64,
    refusal: &FramedRoleRefusal<'_>,
    tx_buf: &mut [u8; 1024],
) {
    let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
    let (status, notice) = framed_role_refusal_notice(b"Generation", refusal, &mut scratch);
    if let Ok(text) = core::str::from_utf8(notice) {
        let _ = std::log(&alloc::format!(
            "[aid] generative selection refused the request's model: {}",
            text
        ));
    }
    reply_with_answer(sender_task_id, status, notice, tx_buf);
}

/// Answers an embedding request whose named model cannot serve it.
///
/// WHY the delivery is `emit_embed_notice`: it is the route every other
/// embedding refusal takes -- the sentence on the console, whole on the answer
/// channel, and inline only when no channel can be claimed.
fn answer_embedding_selection_refusal(
    sender_task_id: u64,
    refusal: &FramedRoleRefusal<'_>,
    tx_buf: &mut [u8; 1024],
) {
    let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
    let (status, notice) = framed_role_refusal_notice(b"Embedding", refusal, &mut scratch);
    emit_embed_notice(sender_task_id, status, notice, tx_buf);
}

/// Dispatches incoming IPC queries for `SERVICE_INFERENCE` (#12) with zero heap allocation.
pub fn handle_ipc_inference_query(
    sender_task_id: u64,
    msg_type: u32,
    payload: &[u8],
    probed_models: &gguf::ProbedModels,
    tx_buf: &mut [u8; 1024],
) {
    // WHY the model verbs are answered before anything is read as a prompt:
    // a request names a model or asks for the device's registry, and a reader
    // that fell through to the query paths would answer it with a model notice
    // about an empty prompt.
    if model_ops::is_model_verb(msg_type) {
        model_ops::handle(sender_task_id, msg_type, payload);
        return;
    }
    // WHY the install is answered before anything is read as a prompt: the
    // request is four bytes long, and a reader that fell through to the query
    // paths would answer it with a model notice about an empty prompt.
    if msg_type == MSG_TYPE_INSTALL {
        install_model_file(sender_task_id, tx_buf);
        return;
    }
    if msg_type == std::ai::MSG_TYPE_CANCEL {
        let active = ACTIVE_GENERATION_TASK.load(core::sync::atomic::Ordering::SeqCst);
        let active_sess = ACTIVE_SESSION_ID.load(core::sync::atomic::Ordering::SeqCst);
        // WHY the two ids are read separately: the ledger and the backend each
        // number their own sessions, and a cancel that names one system's id
        // in the other system's table cancels nothing at all.
        let ledger_sess = ACTIVE_LEDGER_SESSION_ID.load(core::sync::atomic::Ordering::SeqCst);
        let backend_sess = ACTIVE_BACKEND_SESSION_ID.load(core::sync::atomic::Ordering::SeqCst);
        if active == 0 || active_sess == 0 {
            emit_inference_response(
                sender_task_id,
                std::ai::STATUS_SUCCESS,
                b"[No active inference session to cancel]",
                tx_buf,
            );
        } else if sender_task_id == active || sender_task_id == 1 || std::task_identity_query(sender_task_id).map(|id| id.is_system != 0).unwrap_or(false) {
            ACTIVE_SESSION_CANCELLED.store(active_sess, core::sync::atomic::Ordering::SeqCst);
            // WHY the owner is the generation's task and not the sender: the
            // ledger only lets a session's own owner cancel it, so an
            // administrator cancelling somebody else's generation has to name
            // the owner the session was created for.
            if ledger_sess != 0 {
                with_broker_ledger(|ledger| {
                    let _ = ledger.cancel(active, ledger_sess);
                });
            }
            if backend_sess != 0 {
                let mut backend = NATIVE_GGUF_BACKEND.lock();
                let _ = backend.cancel(backend_sess);
            }
            emit_inference_response(
                sender_task_id,
                std::ai::STATUS_SUCCESS,
                b"[Cancellation acknowledged]",
                tx_buf,
            );
        } else {
            emit_inference_response(
                sender_task_id,
                std::ai::STATUS_ERROR,
                CANCELLATION_REJECTED_NOTICE,
                tx_buf,
            );
        }
        return;
    }
    // 1. GGUF model header info query
    if msg_type == MSG_TYPE_GGUF {
        let req_generative = payload.windows(5).any(|w| w.eq_ignore_ascii_case(b"gemma"))
            || payload.windows(4).any(|w| w.eq_ignore_ascii_case(b"genr"));

        // WHY there is no cross-role fallback: the query names a role, and
        // answering a generative-intent query with the embedding model's
        // header (or the reverse) would report a model for a job it cannot
        // do. No such substitution exists anywhere else on this service --
        // generation refuses embedding bytes and embedding refuses
        // generative ones -- so the header query refuses the same way: by
        // answering UNAVAILABLE below, in its own words.
        let chosen_hdr = if req_generative {
            probed_models.generative.map(|(h, _)| h)
        } else {
            probed_models.embedding.map(|(h, _)| h)
        };

        if let Some(hdr) = chosen_hdr {
            if let Ok(hdr_len) = hdr.write_to(tx_buf) {
                if sender_task_id != 0 {
                    let _ = std::ipc_send(sender_task_id, MSG_TYPE_GGUF, &tx_buf[..hdr_len]);
                }
            }
        } else if sender_task_id != 0 {
            // Platform Truth Contract: Report unavailable when physical weights are absent
            let resp = std::ai::AiInferenceResponse {
                status: 1, // Status 1 = UNAVAILABLE
                output_dim: 0,
                latency_micros: 0,
                output_offset: 0,
            };
            let resp_bytes = unsafe {
                core::slice::from_raw_parts(
                    &resp as *const _ as *const u8,
                    core::mem::size_of::<std::ai::AiInferenceResponse>(),
                )
            };
            let _ = std::ipc_send(sender_task_id, MSG_TYPE_GGUF, resp_bytes);
        }
        return;
    }

    // The catalogue window every branch that consults the catalogue shares.
    // WHY one window and not one per branch: the entry array is the largest
    // stack object this function carries, and a copy per branch would be copies
    // the service's stack would have to hold at once.
    let mut catalogue_entries = [catalogue::ModelEntry::EMPTY; catalogue::MAX_MODELS];

    // Role resolution queries (MSG_TYPE_ROLE_RESOLVE)
    if msg_type == MSG_TYPE_ROLE_RESOLVE {
        let requested_role = if payload.len() >= 4 {
            u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]])
        } else {
            std::ai::MODEL_ROLE_GENERATIVE_TEXT
        };

        let mut defaults = std::companion::ModelRegistryDefaults::new();
        let mut loaded_defaults = false;
        if let Ok(fd) = std::fs_open(std::companion::PATH_MODEL_DEFAULTS, std::FS_READ) {
            let mut buf = [0u8; 512];
            if let Ok(n) = std::fs_read(fd, &mut buf) {
                if n > 0 && defaults.deserialize(&buf[..n]).is_ok() {
                    loaded_defaults = true;
                }
            }
            let _ = std::fs_close(fd);
        }

        let role_opt = std::ai::ModelRole::from_u32(requested_role);
        let mut resolved = false;

        // WHY the device's own registry answers first: the catalogue says which
        // model serves a role, and the device's own comparison says whether
        // this device holds it. A binding file that names a model this device
        // does not hold would answer with a model the caller cannot run, so the
        // binding is only consulted to confirm an entry the device already
        // holds -- see `role_resolution_entry`.
        let count = load_observed_catalogue(&mut catalogue_entries);

        // WHY the binding id is resolved through the same catalogue search: a
        // binding is a file on the writable partition, so it is untrusted input
        // and may name a model this device does not hold, does not admit, or
        // holds under a different role. Passing it to
        // `role_resolution_entry` lets it confirm an entry the device already
        // runs and nothing else.
        let binding_id = if loaded_defaults {
            role_opt
                .and_then(|role| defaults.get_binding(role))
                .map(|binding| binding.model_id_str())
        } else {
            None
        };
        if let Some(entry) =
            role_resolution_entry(&catalogue_entries[..count], requested_role, binding_id)
                .map(|index| &catalogue_entries[index])
        {
            let mut resp = [0u8; 64];
            resp[0..4].copy_from_slice(&STATUS_SUCCESS.to_le_bytes());
            resp[4..8].copy_from_slice(&requested_role.to_le_bytes());
            let id_bytes = entry.id_str().as_bytes();
            let copy_len = id_bytes.len().min(56);
            resp[8..8 + copy_len].copy_from_slice(&id_bytes[..copy_len]);
            let _ = std::ipc_send(sender_task_id, MSG_TYPE_ROLE_RESOLVE, &resp[..8 + copy_len]);
            resolved = true;
        }

        if !resolved {
            let mut resp = [0u8; 8];
            resp[0..4].copy_from_slice(&STATUS_UNAVAILABLE.to_le_bytes());
            resp[4..8].copy_from_slice(&requested_role.to_le_bytes());
            let _ = std::ipc_send(sender_task_id, MSG_TYPE_ROLE_RESOLVE, &resp);
        }
        return;
    }

    // 2. Generative token stream queries (Gemma 4 2B / on-device generative)
    //
    // Platform Truth Contract & Architecture Boundary: generative queries run
    // on-device. `run_installed_generation` reads the installed file's tensors
    // block by block through `weights::run_generative_model` and answers with
    // the bytes the file's own vocabulary decoded; there is no host bridge on
    // this route. When the file cannot configure the engine, the arm replies
    // STATUS_UNSUPPORTED or STATUS_UNAVAILABLE plus the structured model gap
    // notice, refusing to fabricate synthetic prose.
    if msg_type == MSG_TYPE_GENERATE
        || msg_type == MSG_TYPE_GENERATE_ALT
    {
        // A prompt the transport cut is refused here, before the task is registered
        // and before the model file is opened.
        //
        // WHY this position and not further in: `extract_prompt_text` clamps the
        // declared length to the bytes that arrived (`req.input_len.min(...)`) and
        // hands back the prefix, so every site below this one already believes it
        // holds a whole prompt -- it opens the file, reads the metadata and answers
        // the piece that survived as though the caller had asked that question. For
        // an embedding the reader at least sees a vector of the width they asked for;
        // a generation is fluent prose either way, so nothing downstream can spot the
        // cut and this arm is the only party that still can.
        //
        // WHY before the registration: an active session is one the device can be
        // asked to cancel, and a request that never fully arrived started nothing.
        if let Some((declared, arrived)) = declared_prompt_overrun(payload) {
            let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
            let (status, notice) = generation_overrun_notice(declared, arrived, &mut scratch);
            reply_with_answer(sender_task_id, status, notice, tx_buf);
            return;
        }

        let new_session_id = NEXT_GENERATION_SESSION_ID.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        if ACTIVE_SESSION_ID.compare_exchange(0, new_session_id, core::sync::atomic::Ordering::SeqCst, core::sync::atomic::Ordering::SeqCst).is_err() {
            let _ = std::log("[aid] a generative request arrived while a generation was still running; it was refused as busy.");
            // WHY the refusal travels under the request's own type: a
            // caller correlates a reply with the request it sent by the
            // reply's type, and a GENERATE_ALT request refused under
            // GENERATE's type reads as an answer to a different request.
            emit_response_as(
                sender_task_id,
                std::ai::STATUS_UNAVAILABLE,
                msg_type,
                b"Inference service busy: active generation in progress",
                tx_buf,
            );
            return;
        }

        ACTIVE_GENERATION_TASK.store(sender_task_id, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_SESSION_CANCELLED.store(0, core::sync::atomic::Ordering::SeqCst);

        struct ActiveTaskGuard;
        impl Drop for ActiveTaskGuard {
            fn drop(&mut self) {
                ACTIVE_SESSION_CANCELLED.store(0, core::sync::atomic::Ordering::SeqCst);
                ACTIVE_GENERATION_TASK.store(0, core::sync::atomic::Ordering::SeqCst);
                ACTIVE_SESSION_ID.store(0, core::sync::atomic::Ordering::SeqCst);
            }
        }
        let _task_guard = ActiveTaskGuard;

        // The request's own `model_id`, read by the clauses this route's parse
        // trusts, decides which file the generation runs on: a role value is
        // resolved through the catalogue, and a request that names no role keeps
        // the fixed probe slots -- the no-id fallback. Selection is not
        // authority: the resolved path goes into the same route, under the same
        // trust gate, admission and ledger accounting the probe's path has
        // always had.
        let framed_model_id = framed_request_model_id(payload, generative_payload_is_header_shaped);
        let selection = if framed_model_id.is_some_and(|id| id != std::ai::MODEL_ROLE_UNSPECIFIED) {
            let count = load_observed_catalogue(&mut catalogue_entries);
            framed_model_selection(framed_model_id, &catalogue_entries[..count])
        } else {
            FramedModelSelection::NoId
        };
        if let FramedModelSelection::Refused(refusal) = &selection {
            answer_generative_selection_refusal(sender_task_id, refusal, tx_buf);
            return;
        }
        let generative_path = match &selection {
            FramedModelSelection::Resolved { entry } => Some(entry.device_path_str()),
            FramedModelSelection::NoId => probed_models.generative.map(|(_hdr, path)| path),
            // The refusal above returned; a refused request never reaches the route.
            FramedModelSelection::Refused(_) => None,
        };

        if let Some(path) = generative_path {
            if run_installed_generation(path, payload, sender_task_id, new_session_id, tx_buf) {
                return;
            }

            // WHY the fallback announces itself: the route returns false only
            // when the file's own declarations could not be opened or read, and
            // a reader of the console would otherwise see the request arrive
            // and nothing else. A route that answered the caller -- with a
            // refusal or with the model's own tokens -- never reaches here, so
            // this report is never a second answer to the same request.
            let _ = std::log("[aid] the generative route could not read the installed file's own declarations; the declaration-only report follows.");

            // Physical weights exist: execute real inference or report honest error if unreadable/unsupported
            let fd_res = std::fs_open(path, std::FS_READ);
            match fd_res {
                Ok(fd) => {
                    let mut stream = gguf::GgufStream::from_file(fd);
                    let parse_res = gguf::GgufHeader::parse_stream(&mut stream);
                    let _ = std::fs_close(fd);

                    match parse_res {
                        Ok(hdr) if hdr.version <= 3 && hdr.tensor_count > 0 => {
                            // The file's own declaration says what the engine is
                            // sized to, and the answer says what stopped it.
                            let prompt_text = extract_prompt_text(payload);
                            match gguf::read_model_info(path) {
                                Ok(info) => {
                                    // WHY the identity is folded in here: the
                                    // configuration walk stops at the vocabulary,
                                    // and a file that names its own type after its
                                    // vocabulary is a file the notice has to be
                                    // able to name. The resident description
                                    // carries it, because the walk that reached
                                    // the tensor table read it on the way.
                                    let mut info = info;
                                    if let Some((_, cached)) = get_resident_model_cache(path) {
                                        info.merge_identity(&cached.identity());
                                    } else if info.file_type.is_none() {
                                        if let Ok(id_fd) = std::fs_open(path, std::FS_READ) {
                                            let mut id_stream = gguf::GgufStream::buffered_from_file(id_fd);
                                            if let Ok(identity) = gguf::read_model_identity_stream(&mut id_stream) {
                                                info.merge_identity(&identity);
                                            }
                                            let _ = std::fs_close(id_fd);
                                        }
                                    }
                                    let gap = match inference::ModelConfig::from_gguf(&info)
                                        .or_else(|_| inference::ModelConfig::streamed_from_gguf(&info))
                                    {
                                        Ok(_) => ModelGap::Configured,
                                        Err(inference::InferenceError::ModelDeclaration(
                                            key,
                                            stated,
                                            limit,
                                        )) => ModelGap::Declaration(key, stated, limit),
                                        // The one size limit the engine carries now:
                                        // the byte budget, answered with both numbers
                                        // and the overage rather than "too big".
                                        Err(inference::InferenceError::ScratchTooLarge(
                                            needed,
                                            budget,
                                        )) => ModelGap::Scratch(needed, budget),
                                        Err(inference::InferenceError::ScratchUnavailable) => {
                                            ModelGap::ScratchUnavailable
                                        }
                                        Err(_) => {
                                            reply_with_answer(
                                                sender_task_id,
                                                std::ai::STATUS_UNSUPPORTED,
                                                b"Generative model error: unsupported architecture or tensor configuration.",
                                                tx_buf,
                                            );
                                            return;
                                        }
                                    };
                                    // The file's own tokenizer declarations, read by
                                    // the walk that can pass the vocabulary the walk
                                    // above stops at.
                                    let tokenizer = gguf::read_tokenizer_info(path).ok();
                                    // WHY the window is `NOTICE_WINDOW_BYTES` and
                                    // not a literal at this site: this arm writes
                                    // the longest sentence the service can produce
                                    // -- the identity clause, three byte counts and
                                    // everything the tokenizer walk reached -- and
                                    // every other arm writes a shorter one into the
                                    // same window instead of its own narrower
                                    // guess. The measurement is in
                                    // `test_the_longest_notice_still_fits_the_window_it_is_written_in`.
                                    let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
                                    // WHY the gap is also logged: the notice goes
                                    // to the caller's screen, and a reader of the
                                    // console is the one who has to decide what to
                                    // change. The gap names the declaration and
                                    // both numbers, which is the whole of that
                                    // decision. It is logged before the notice
                                    // takes it, because the notice owns it.
                                    let _ = std::log(&alloc::format!(
                                        "[aid] generative route stopped at {:?}.",
                                        gap
                                    ));
                                    let notice = model_gap_notice(
                                        &info,
                                        gap,
                                        prompt_text,
                                        tokenizer.as_ref(),
                                        &mut scratch,
                                    );
                                    reply_with_answer(
                                        sender_task_id,
                                        std::ai::STATUS_UNSUPPORTED,
                                        notice,
                                        tx_buf,
                                    );
                                }
                                Err(gguf::GgufError::MissingMetadata(key, info)) => {
                                    let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
                                    let notice = model_gap_notice(
                                        &info,
                                        ModelGap::Declaration(key, None, 0),
                                        prompt_text,
                                        None,
                                        &mut scratch,
                                    );
                                    reply_with_answer(
                                        sender_task_id,
                                        std::ai::STATUS_UNSUPPORTED,
                                        notice,
                                        tx_buf,
                                    );
                                }
                                Err(_) => {
                                    reply_with_answer(
                                        sender_task_id,
                                        std::ai::STATUS_UNSUPPORTED,
                                        b"Generative model error: the model file's metadata could not be read.",
                                        tx_buf,
                                    );
                                }
                            }
                        }
                        Ok(_) => {
                            // The header parsed and the file names no tensor at all.
                            // WHY that is not "unsupported architecture": the engine
                            // was never offered a tensor to reject, and a person who
                            // just installed a file deserves to be told the file
                            // holds metadata and no weights, which is what a
                            // placeholder leaves behind.
                            let prompt_text = extract_prompt_text(payload);
                            match gguf::read_model_info(path) {
                                Ok(info) => {
                                    // WHY the identity is folded in here: the
                                    // configuration walk stops at the vocabulary,
                                    // and a file that names its own type after its
                                    // vocabulary is a file the notice has to be
                                    // able to name. The resident description
                                    // carries it, because the walk that reached
                                    // the tensor table read it on the way.
                                    let mut info = info;
                                    if let Some((_, cached)) = get_resident_model_cache(path) {
                                        info.merge_identity(&cached.identity());
                                    }
                                    let tokenizer = gguf::read_tokenizer_info(path).ok();
                                    let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
                                    let notice = model_gap_notice(
                                        &info,
                                        ModelGap::NoTensors,
                                        prompt_text,
                                        tokenizer.as_ref(),
                                        &mut scratch,
                                    );
                                    reply_with_answer(
                                        sender_task_id,
                                        std::ai::STATUS_UNSUPPORTED,
                                        notice,
                                        tx_buf,
                                    );
                                }
                                Err(gguf::GgufError::MissingMetadata(key, info)) => {
                                    let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
                                    let notice = model_gap_notice(
                                        &info,
                                        ModelGap::Declaration(key, None, 0),
                                        prompt_text,
                                        None,
                                        &mut scratch,
                                    );
                                    reply_with_answer(
                                        sender_task_id,
                                        std::ai::STATUS_UNSUPPORTED,
                                        notice,
                                        tx_buf,
                                    );
                                }
                                Err(_) => {
                                    reply_with_answer(
                                        sender_task_id,
                                        std::ai::STATUS_UNSUPPORTED,
                                        b"Generative model error: unsupported architecture or tensor configuration.",
                                        tx_buf,
                                    );
                                }
                            }
                        }
                        Err(gguf::GgufError::BufferTooShort | gguf::GgufError::ReadFailed | gguf::GgufError::FileNotFound) => {
                            reply_with_answer(
                                sender_task_id,
                                std::ai::STATUS_UNAVAILABLE,
                                generative_unavailable_notice(),
                                tx_buf,
                            );
                        }
                        Err(_) => {
                            reply_with_answer(
                                sender_task_id,
                                std::ai::STATUS_UNSUPPORTED,
                                b"Generative model error: unsupported architecture or corrupted weights.",
                                tx_buf,
                            );
                        }
                    }
                }
                Err(_) => {
                    reply_with_answer(
                        sender_task_id,
                        std::ai::STATUS_UNAVAILABLE,
                        generative_unavailable_notice(),
                        tx_buf,
                    );
                }
            }
        } else {
            // Platform Truth Contract: Report unavailable when physical generative weights are absent
            let _ = std::log("[aid] no generative model is present in the namespace; the request was answered as unavailable.");
            reply_with_answer(
                sender_task_id,
                std::ai::STATUS_UNAVAILABLE,
                generative_unavailable_notice(),
                tx_buf,
            );
        }
        return;
    }

    // Search owns user-bound index custody and caller authorization. The
    // inference service must never open a plaintext index as a fallback.
    if msg_type == MSG_TYPE_SEARCH {
        let cursor = write_search_reply(&[], 0, STATUS_UNAVAILABLE, 0, tx_buf);
        if sender_task_id != 0 && !stream_answer(
            sender_task_id, STATUS_UNAVAILABLE, MSG_TYPE_SEARCH_CHUNK, &tx_buf[..cursor],
        ) {
            let _ = std::ipc_send(sender_task_id, MSG_TYPE_SEARCH, &tx_buf[..cursor]);
        }
        return;
    }
    // Only the authenticated message type selects an operation. Payload bytes
    // cannot elevate an embedding request into a search or installation.
    if msg_type != MSG_TYPE_EMBED {
        emit_inference_response(sender_task_id, std::ai::STATUS_ERROR, b"Unsupported AI request type", tx_buf);
        return;
    }

    // 4. Embedding inference query
    let mut target_dim = embedding::EMBEDDING_DIM;
    let mut query_text = payload;
    let mut strict_neural_required = false;
    let mut request_flags: u32 = 0;
    // The `model_id` of the header this arm's own parse trusted, if any: it
    // carries a semantic role, and the selection below reads it from the one
    // parse that decided these bytes were a request, so the guard, the parse
    // and the selection cannot disagree about which bytes are a request.
    let mut request_model_id: Option<u32> = None;

    // Check if the wire payload contains an AiInferenceRequest header (24 bytes)
    // Avoid mistaking raw text queries as AiInferenceRequest:
    // Only parse if payload is >= 24 bytes AND has valid struct fields
    if payload.len() >= core::mem::size_of::<std::ai::AiInferenceRequest>() {
        let req = unsafe {
            core::ptr::read_unaligned(payload.as_ptr() as *const std::ai::AiInferenceRequest)
        };
        let is_valid_req = payload_is_header_shaped(&req)
            && ((req.input_len as usize) <= payload.len().saturating_sub(core::mem::size_of::<std::ai::AiInferenceRequest>()));

        if is_valid_req {
            request_model_id = Some(req.model_id);
            request_flags = req.flags;
            if let Some(m_dim) = std::ai::MatryoshkaDim::from_u32(req.target_dim) {
                target_dim = m_dim.as_usize();
            }
            if (req.flags & std::ai::FLAG_STRICT_NEURAL) != 0 {
                strict_neural_required = true;
            }
            let start = core::mem::size_of::<std::ai::AiInferenceRequest>();
            if req.input_len > 0 {
                let end = start + (req.input_len as usize).min(payload.len().saturating_sub(start));
                query_text = &payload[start..end];
            } else if payload.len() > start {
                query_text = &payload[start..];
            }
        }
    }

    // A header declaring more input than arrived is a request the transport cut, and
    // this is the one place that can still say so: below here the arm has either
    // ignored the header or answered from the buffer it came in. Refusing now, ahead
    // of the id read and ahead of the mapping, is what keeps the header's own bytes
    // from being segmented into ids and run over the installed file for a
    // `STATUS_SUCCESS`. The host cannot see that happen -- nothing can open the file
    // here, so the mapping only ever refuses -- which is why the position of this
    // clause is pinned as a shape by the contract gate rather than left to be inferred
    // from green tests.
    //
    // WHY the refusal is unconditional: a caller whose prompt never reached the device
    // is owed the two counts whether or not it demanded neural weights. Answering the
    // fragment with the labelled baseline would be honest about the arithmetic and
    // still an answer to a question nobody asked.
    if let Some((declared, arrived)) = declared_input_overrun(payload) {
        let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
        let (status, notice) =
            embedding_gap_notice(EmbeddingGap::InputTruncated(declared, arrived), &mut scratch);
        emit_embed_notice(sender_task_id, status, notice, tx_buf);
        return;
    }

    // A strict-neural request carrying neither text nor token ids is an empty
    // request, and it is refused for being empty rather than answered as though it
    // had carried something.
    //
    // WHY the position is here, ahead of the id read and the mapping: below this
    // point the parse's fallback hands `query_text` the payload's own twenty-four
    // header bytes, and on a device holding the installed file those bytes segment
    // into ids with no complaint -- so the request sent as nothing would come back
    // as a vector over the request's own header, filed under this caller. The host
    // cannot watch that happen, because nothing can open the file here, which is why
    // the guard is a decision of the payload alone and not a branch the file's own
    // answer can still overrule.
    //
    // WHY the refusal is unconditional on the probe: `NoWeights` is a real gap for a
    // caller who demanded weights and sent a prompt, but the caller who sent no
    // prompt is stopped by the missing prompt first, and naming the file instead
    // would describe a run that could not have happened either way.
    if strict_neural_request_is_empty(payload) {
        let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
        let (status, notice) = embedding_gap_notice(EmbeddingGap::EmptyRequest, &mut scratch);
        emit_embed_notice(sender_task_id, status, notice, tx_buf);
        return;
    }

    // The request's own `model_id`, read by the clauses this arm's parse
    // trusts, decides which file the embedding runs on: a role value is
    // resolved through the catalogue, and a request that names
    // no role keeps the fixed probe slots -- the no-id fallback. Selection is
    // not authority: the resolved path feeds the same plan, trust gate,
    // admission and ledger accounting the probe's path has always had, and it
    // sits after the two guards above because a request the transport cut, or a
    // strict request carrying nothing, is refused for that first.
    let selection = if request_model_id.is_some_and(|id| id != std::ai::MODEL_ROLE_UNSPECIFIED) {
        let count = load_observed_catalogue(&mut catalogue_entries);
        framed_model_selection(request_model_id, &catalogue_entries[..count])
    } else {
        FramedModelSelection::NoId
    };
    if let FramedModelSelection::Refused(refusal) = &selection {
        answer_embedding_selection_refusal(sender_task_id, refusal, tx_buf);
        return;
    }
    let embedding_source: Option<&str> = match &selection {
        FramedModelSelection::Resolved { entry } => Some(entry.device_path_str()),
        FramedModelSelection::NoId => probed_models.embedding.map(|(_hdr, path)| path),
        // The refusal above returned; a refused request never reaches the plan.
        FramedModelSelection::Refused(_) => None,
    };

    // The ids this request carries, if it carries any. Read before the branch is
    // chosen, because the branch is chosen from them: a whole id stream is what
    // lets the installed file run without anything being computed first.
    let token_ids = if (request_flags & std::ai::FLAG_INPUT_TOKEN_IDS) != 0 {
        read_token_ids(query_text)
    } else {
        None
    };

    // What the caller's ids could not supply, this file can: a text request whose
    // ids nobody sent is mapped through the vocabulary the installed file declares.
    //
    // WHY the attempt sits in the arm and not in `run_installed_embedding`: the
    // contract gate that keeps the loader honest reads `run_installed_embedding`
    // and refuses to find a tokenizer call inside it, because the version that ran
    // there fed the graph invented ids. Mapping here keeps that gate meaningful --
    // the loader still takes only ids someone proved the source of -- and the
    // branch below still only runs on ids that came out of the file itself.
    //
    // WHY the caller's own ids win: they are what the caller asked to run, and a
    // service that re-tokenized a token-id stream would be answering a different
    // question than the one it was sent.
    let text_ids = match (token_ids, request_flags & std::ai::FLAG_INPUT_TOKEN_IDS) {
        (Some(_), _) => TextIds::NotAttempted,
        (None, 0) => match embedding_source {
            Some(path) => encode_with_installed_file(path, query_text),
            None => TextIds::NotAttempted,
        },
        // The flag was set and the bytes were not a stream: not a text to map, a
        // malformed id payload, and `plan_embedding_run` already calls that a file
        // request -- which is exactly why the baseline is still an honest answer.
        (None, _) => TextIds::NotAttempted,
    };

    let start_tick = std::cap_lookup(std::cap_type::TIMER_TICK_READ, 0)
        .ok()
        .and_then(|_| std::get_ticks().ok())
        .unwrap_or(0);

    // Platform Truth Contract: one decision, made from the inputs, that the reply
    // then reports. `embedding_source.is_some()` is an INPUT to the plan and
    // never the answer -- a file sitting on the device, whether the selection
    // resolved it or the probe found it, is not a vector that came from it.
    let plan = plan_embedding_run(
        embedding_source.is_some(),
        token_ids.map(|ids| ids.len),
        strict_neural_required,
    );

    // The plan's second input, the one only the file can supply: what the mapping
    // of this text produced. `apply_file_vocabulary` is where a text request earns
    // the file-backed branch or loses the strict one, and it is a pure function of
    // `(plan, text_ids)` so the host can prove both directions.
    let plan = apply_file_vocabulary(plan, &text_ids);

    let (report, dim, vector) = match plan {
        EmbeddingPlan::Refuse(gap) => {
            let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
            let (status, notice) = embedding_gap_notice(gap, &mut scratch);
            emit_embed_notice(sender_task_id, status, notice, tx_buf);
            return;
        }
        EmbeddingPlan::LexicalBaseline => {
            let end_tick = std::cap_lookup(std::cap_type::TIMER_TICK_READ, 0)
                .ok()
                .and_then(|_| std::get_ticks().ok())
                .unwrap_or(start_tick);
            let latency_micros = end_tick.saturating_sub(start_tick).saturating_mul(1000);
            reply_lexical_baseline(sender_task_id, query_text, target_dim, latency_micros, tx_buf);
            return;
        }
        EmbeddingPlan::RunInstalledFile => {
            // The plan asked for both of these. A pair that is not here answers
            // from the baseline rather than unwrapping, so no future change to the
            // planner can turn this arm into a panic inside the service loop. The
            // ids may come from the caller or from this file's own vocabulary, and
            // those two are told apart by `text_ids`, not by the pair.
            let (path, ids) = match (embedding_source, token_ids.or(text_ids.ids())) {
                (Some(path), Some(ids)) => (path, ids),
                _ => {
                    let end_tick = std::cap_lookup(std::cap_type::TIMER_TICK_READ, 0)
                        .ok()
                        .and_then(|_| std::get_ticks().ok())
                        .unwrap_or(start_tick);
                    let latency_micros = end_tick.saturating_sub(start_tick).saturating_mul(1000);
                    reply_lexical_baseline(
                        sender_task_id,
                        query_text,
                        target_dim,
                        latency_micros,
                        tx_buf,
                    );
                    return;
                }
            };

            // WHY the gate comes before the file is read: a model the user has
            // not trusted must not have its bytes read at all. WHY there is no
            // baseline fallback here: the lexical projection is a different
            // answer, and a caller that asked for this model's vector would be
            // handed another one instead of the refusal that names the reason.
            if let Some(refusal) = model_trust_refusal(path) {
                let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
                let (status, notice) =
                    trust_refusal_notice(b"Embedding", path, refusal, &mut scratch);
                emit_embed_notice(sender_task_id, status, notice, tx_buf);
                return;
            }

            // WHY this estimate is a floor and not the run's real working set: the run's
            // geometry is only known once the file's own metadata is walked, and
            // that walk happens inside `run_installed_embedding` -- after this
            // session exists, because the session is what the run reports its
            // cancellation through. Pricing the real figure here would mean a
            // second metadata pass on the interactive path, or moving admission
            // into the loader, and both are broader changes than the ones this
            // route can carry. The numbers are therefore the smallest the loader
            // needs to start and are labelled as a floor in the document that
            // records the gap; `backend::native_embedding_resources` prices the
            // same run from its geometry for a caller that already holds the
            // config, and the assertion in its own test is that the two differ.
            let estimate = backend::ResourceEstimate {
                model_weights: 0,
                kv_cache: 1024 * 1024,
                activations: 2 * 1024 * 1024,
                scratch: 0,
                tokenizer: 0,
                embedding_indexes: 0,
                audio_buffers: 0,
                runtime_overhead: 1024 * 1024,
            };
            let embed_sess_res = with_broker_ledger(|ledger| {
                ledger.create_session(sender_task_id, 1, estimate)
            });
            let embed_sess_id = match embed_sess_res {
                Ok(sid) => sid,
                Err(_) => {
                    if strict_neural_required {
                        let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
                        let mut notice = Notice::new(&mut scratch);
                        notice.word(b"Embedding unavailable: the working set plus the foreground OS reserve exceeds RAM available now.");
                        let status = std::ai::STATUS_UNAVAILABLE;
                        let notice = notice.finish();
                        emit_embed_notice(sender_task_id, status, notice, tx_buf);
                        return;
                    } else {
                        let end_tick = std::cap_lookup(std::cap_type::TIMER_TICK_READ, 0)
                            .ok()
                            .and_then(|_| std::get_ticks().ok())
                            .unwrap_or(start_tick);
                        let latency_micros = end_tick.saturating_sub(start_tick).saturating_mul(1000);
                        reply_lexical_baseline(
                            sender_task_id,
                            query_text,
                            target_dim,
                            latency_micros,
                            tx_buf,
                        );
                        return;
                    }
                }
            };

            struct EmbedGuard {
                owner: u64,
                session_id: u64,
            }
            impl Drop for EmbedGuard {
                fn drop(&mut self) {
                    with_broker_ledger(|ledger| {
                        let _ = ledger.destroy_session(self.owner, self.session_id);
                    });
                }
            }
            let _embed_guard = EmbedGuard {
                owner: sender_task_id,
                session_id: embed_sess_id,
            };

            let mut vector = [0.0f32; embedding::EMBEDDING_DIM];
            match run_installed_embedding(path, ids.as_slice(), &mut vector) {
                Ok(report) => {
                    // The Matryoshka prefix, renormalised: the same convention
                    // `inference::extract_embedding` applies when it pools a
                    // stream into `dim` components, so a truncated neural vector
                    // and a truncated in-memory one are cut by one rule, not two.
                    //
                    // WHY a request for no dimension is the file's own width: a
                    // width of zero is not an answer in any width, and the
                    // caller that names no dimension is asking for the model's
                    // own answer.
                    let dim = if target_dim == 0 {
                        report.hidden_dim
                    } else {
                        target_dim.min(report.hidden_dim)
                    };
                    // WHY the full vector is not normalised again: the run
                    // applied the file's own pooling head and its L2 step
                    // before it returned, so a second pass over the whole
                    // vector moves bits the host's own run never moves, and
                    // the two sides would answer the same question with two
                    // different numbers. A truncated prefix is a different
                    // vector, and it follows the prefix convention.
                    if dim < report.hidden_dim {
                        inference::l2_normalise(&mut vector[..dim]);
                    }
                    (report, dim, vector)
                }
                Err(error) => {
                    let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
                    let (status, notice) = file_embed_notice(&error, &mut scratch);
                    emit_embed_notice(sender_task_id, status, notice, tx_buf);
                    return;
                }
            }
        }
    };

    // Only the file-backed branch reaches here, and it carries the status the
    // branch that actually ran earned: `STATUS_SUCCESS` now means tensors of the
    // installed file were read and the graph was stepped over them position by
    // position -- nothing more, and nothing less.
    let end_tick = std::cap_lookup(std::cap_type::TIMER_TICK_READ, 0)
        .ok()
        .and_then(|_| std::get_ticks().ok())
        .unwrap_or(start_tick);
    let latency_micros = end_tick.saturating_sub(start_tick).saturating_mul(1000);

    let mut q7_out = [0i8; embedding::EMBEDDING_DIM];
    std::ai::quantize_f32_to_q7(&vector[..dim], &mut q7_out[..dim]);

    // WHY the components are streamed rather than laid inline: the inline
    // mailbox carries sixty-four bytes and the reply header takes twenty-four,
    // so a 128-component vector is already 152 bytes of frame and the transport
    // refused every vector the service built -- with the refusal swallowed, so
    // the caller waited for an answer that never arrived. The components travel
    // on the answer channel, one signed byte each, under
    // `MSG_TYPE_EMBED_CHUNK` with the status this branch earned; when no channel
    // can be claimed the caller is refused instead.
    // WHY the components are re-read as bytes: a Q7 component is one signed byte,
    // and the pipe carries bytes. The cast is over the same memory the run just
    // filled, so the components arrive in the answer's own order.
    let vector_bytes =
        unsafe { core::slice::from_raw_parts(q7_out.as_ptr() as *const u8, dim) };
    let delivered = deliver_embedding_vector(sender_task_id, STATUS_SUCCESS, vector_bytes, tx_buf);
    // WHY the latency is logged rather than carried in a dropped header: the
    // inline header used to carry it and the header was never delivered, so the
    // number reached nobody. The console line below is where a reader now finds
    // it, next to how much of the vector went out.
    let _ = std::log(&alloc::format!(
        "[aid] file-backed embedding answered: {} of {} vector bytes over the answer channel after {} us.",
        if delivered { dim } else { 0 },
        dim,
        latency_micros,
    ));

    // WHAT THE VECTOR IS, said where a reader can check it rather than in a
    // comment: the counts the run measured, and whether the file's pooling head
    // ran. A pre-head vector presented as the model's embedding is the defect
    // `weights.rs` returns that flag to prevent, so the flag travels.
    let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
    let mut notice = Notice::new(&mut scratch);
    notice.word(b"[file-backed embedding: ");
    notice.byte_count(report.bytes_read);
    notice.word(b" bytes, ");
    notice.number(report.positions as u32);
    notice.word(b" positions x ");
    notice.number((report.blocks_run / report.positions.max(1)) as u32);
    notice.word(b" blocks over ");
    notice.number(report.hidden_dim as u32);
    notice.word(b" wide, ");
    // The phases, where the device had a clock to measure them with.
    //
    // WHY they are reported next to the vector: a run's cost is either spent
    // waiting for the file or spent multiplying what the file said, and the
    // two have different fixes. A reader told only the total cannot say which
    // one to work on, and the request count says how many of the waits were
    // requests into the platform.
    if let Some(metadata_ms) = report.metadata_ms {
        notice.word(b"metadata ");
        notice.number(metadata_ms as u32);
        notice.word(b" ms over ");
        notice.number(report.metadata_pulls as u32);
        notice.word(b" pulls, ");
    }
    if let (Some(weights_ms), Some(compute_ms)) = (report.weights_ms, report.compute_ms) {
        notice.word(b"weights ");
        notice.number(weights_ms as u32);
        notice.word(b" ms, compute ");
        notice.number(compute_ms as u32);
        notice.word(b" ms, ");
    }
    notice.word(b"peak ");
    notice.byte_count(report.peak_held_bytes);
    notice.word(b" held, ");
    // The question the vector answers, and the vector's own first numbers.
    //
    // WHY they travel together: a vector without the ids that produced it
    // cannot be reproduced, so it cannot be checked against another run --
    // the host's own run of the same file over the same ids. What the device
    // computed is then a claim a reader can check rather than one they have
    // to believe.
    notice.word(b"prompt ");
    for index in 0..report.prompt_len.min(report.prompt_ids.len()) {
        if index > 0 {
            notice.word(b" ");
        }
        notice.number(report.prompt_ids[index]);
    }
    notice.word(b", components ");
    // The components of the vector this answer carries.
    //
    // WHY they are taken from the answered vector and not from the run's
    // report: a caller that asked for a narrower answer got a narrower
    // vector, and a notice that quoted the full-width numbers would report
    // a vector the caller never received.
    for (index, component) in vector[..dim].iter().take(4).enumerate() {
        if index > 0 {
            notice.word(b" ");
        }
        notice.word(b"0x");
        notice.hex32(component.to_bits());
    }
    // The digest over the whole vector.
    //
    // WHY it is here and not only the four components: the four are a sample of
    // the answer, and a defect in the arithmetic can leave the first four
    // right and the rest wrong. The digest covers every component of the
    // vector the run produced, so the device's answer and a host run of the
    // same file over the same ids can be compared as one number rather than
    // as a sample.
    let whole_vector_digest = embedding::vector_digest(dim, &vector[..dim]);
    let mut whole_vector_hex = [0u8; 16];
    embedding::format_digest_hex(whole_vector_digest, &mut whole_vector_hex);
    notice.word(b", digest 0x");
    notice.word(&whole_vector_hex);
    notice.word(b" over ");
    notice.number(dim as u32);
    notice.word(b" components, ");
    if report.head_applied {
        if report.output_projection {
            notice.word(b"output projection applied, L2-normalised]");
        } else {
            notice.word(b"pooling head applied, L2-normalised]");
        }
    } else {
        notice.word(b"PRE-HEAD: this file declares no pooling head]");
    }
    let notice = notice.finish();
    if let Ok(notice_str) = core::str::from_utf8(notice) {
        let _ = std::log(notice_str);
    }
    return;
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std as rust_std;
    pub(super) static TEST_CANCEL_LOCK: rust_std::sync::Mutex<()> = rust_std::sync::Mutex::new(());

    #[test]
    fn test_the_corpus_budget_is_shared_out_among_the_text_documents() {
        assert_eq!(
            corpus_share_per_document(0),
            0,
            "a corpus with no text document has no share to give"
        );
        assert_eq!(
            corpus_share_per_document(1),
            SEARCH_CORPUS_CHUNK_BUDGET,
            "one document may hold the whole budget when it is the only one"
        );
        assert_eq!(
            corpus_share_per_document(2),
            SEARCH_CORPUS_CHUNK_BUDGET / 2,
            "two documents split the budget between them"
        );
        assert_eq!(
            corpus_share_per_document(SEARCH_CORPUS_CHUNK_BUDGET * 4),
            1,
            "more documents than the budget holds still each get a chunk"
        );
        assert!(
            corpus_share_per_document(3) * 3 <= SEARCH_CORPUS_CHUNK_BUDGET,
            "the shares add up to no more than the budget"
        );
    }

    #[test]
    fn test_handle_ipc_gguf_probe_when_absent() {
        let mut tx_buf = [0u8; 1024];
        let req_magic = *b"GGUF";
        let empty_models = gguf::ProbedModels::empty();
        handle_ipc_inference_query(0, MSG_TYPE_GGUF, &req_magic, &empty_models, &mut tx_buf);
    }

    #[test]
    fn test_handle_ipc_gguf_probe_when_present() {
        let mut tx_buf = [0u8; 1024];
        let hdr = gguf::GgufHeader {
            magic: gguf::GGUF_MAGIC,
            version: 3,
            tensor_count: 99,
            kv_count: 12,
        };
        let models = gguf::ProbedModels {
            embedding: Some((hdr, gguf::PATH_EMBEDDING_MODEL_DATA)),
            generative: None,
        };
        handle_ipc_inference_query(0, MSG_TYPE_GGUF, b"GGUF", &models, &mut tx_buf);
        let parsed = gguf::GgufHeader::parse(&tx_buf[..24]).expect("header parsed from tx_buf");
        assert_eq!(parsed.magic, gguf::GGUF_MAGIC);
        assert_eq!(parsed.tensor_count, 99);
        assert_eq!(parsed.kv_count, 12);
    }

    #[test]
    fn test_handle_ipc_gguf_probe_never_crosses_roles() {
        // A header query names a role by its payload text. Answering a
        // generative-intent query with the embedding model's header (or the
        // reverse) would report a model for a job it cannot do, so with only
        // the other role's weights present the buffer must stay untouched
        // (sender 0: the UNAVAILABLE reply is send-only, nothing is written).
        let hdr = gguf::GgufHeader {
            magic: gguf::GGUF_MAGIC,
            version: 3,
            tensor_count: 99,
            kv_count: 12,
        };
        let embedding_only = gguf::ProbedModels {
            embedding: Some((hdr, gguf::PATH_EMBEDDING_MODEL_DATA)),
            generative: None,
        };
        let mut tx_buf = [0u8; 1024];
        handle_ipc_inference_query(0, MSG_TYPE_GGUF, b"gemma", &embedding_only, &mut tx_buf);
        assert!(
            tx_buf.iter().all(|&b| b == 0),
            "a generative-intent query must never be answered with the embedding header"
        );

        let generative_only = gguf::ProbedModels {
            embedding: None,
            generative: Some((hdr, gguf::PATH_GEMMA4_MOBILE_LITE_DATA)),
        };
        let mut tx_buf = [0u8; 1024];
        handle_ipc_inference_query(0, MSG_TYPE_GGUF, b"embed", &generative_only, &mut tx_buf);
        assert!(
            tx_buf.iter().all(|&b| b == 0),
            "an embedding-intent query must never be answered with the generative header"
        );
    }

    #[test]
    fn test_handle_ipc_embedding_inference_query() {
        let mut tx_buf = [0u8; 1024];
        let query = b"query: battery consumption profile";
        let empty_models = gguf::ProbedModels::empty();
        handle_ipc_inference_query(0, MSG_TYPE_EMBED, query, &empty_models, &mut tx_buf);

        let resp_hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        // WHY the status is checked as one of two and not as a literal: the
        // vector the service computes is 768 components, and the inline mailbox
        // carries forty payload bytes, so the vector travels on the answer
        // channel. A caller that holds a channel receives the vector's own
        // status; a caller that holds none is told the vector was not delivered.
        // Neither of those is a claim that the baseline's numbers were weights,
        // which is what this case has always existed to prevent.
        let arm_is_answered_by_channel =
            resp.status == STATUS_BASELINE_LEXICAL || resp.status == STATUS_UNAVAILABLE;
        assert!(
            arm_is_answered_by_channel,
            "the embedding arm must answer with the vector's own status or an explicit \
             refusal, not with a success it cannot back: got {}",
            resp.status
        );
        if resp.status == STATUS_UNAVAILABLE {
            let reason = &tx_buf[resp_hdr_len..resp_hdr_len + resp.output_dim as usize];
            assert_eq!(reason, VECTOR_UNSTREAMED_REASON);
        }
        // WHY no vector is ever read from `tx_buf` here: the frame that used to
        // carry one was 792 bytes against a 64-byte mailbox, so the transport
        // refused it and the caller waited for a vector that never arrived. A
        // test that read the vector back out of this buffer was asserting the
        // defect.
        assert!(vector_fits_inline(768) == false, "no vector fits inline");
    }

    #[test]
    fn test_handle_ipc_matryoshka_dimension_query() {
        let mut tx_buf = [0u8; 1024];
        // WHY the unspecified role: this case is about the width the caller
        // asked for, and a request that names a semantic role is now resolved
        // through the catalogue before the width is ever read -- a different
        // path, with its own cases below.
        let req = std::ai::AiInferenceRequest {
            model_id: std::ai::MODEL_ROLE_UNSPECIFIED,
            target_dim: 256,
            input_len: 16,
            flags: 1,
            input_offset: 0,
        };
        let mut payload = [0u8; 64];
        let req_bytes = unsafe {
            core::slice::from_raw_parts(
                &req as *const _ as *const u8,
                core::mem::size_of::<std::ai::AiInferenceRequest>(),
            )
        };
        payload[..24].copy_from_slice(req_bytes);
        payload[24..40].copy_from_slice(b"display settings");

        let empty_models = gguf::ProbedModels::empty();
        handle_ipc_inference_query(0, MSG_TYPE_EMBED, &payload[..40], &empty_models, &mut tx_buf);

        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        // The Matryoshka width is still the width the caller asked for; the
        // narrowest one the platform offers is 128 components, so none of them
        // fits the inline mailbox and the vector travels on the answer channel.
        assert!(
            resp.status == STATUS_BASELINE_LEXICAL || resp.status == STATUS_UNAVAILABLE,
            "the answer must be the vector's own status or an explicit refusal: got {}",
            resp.status
        );
        if resp.status == STATUS_BASELINE_LEXICAL {
            assert_eq!(resp.output_dim, 256);
        }
    }

    #[test]
    fn test_handle_ipc_generate_when_absent_reports_truthful_unavailable() {
        let _lock = TEST_CANCEL_LOCK.lock().unwrap();
        let mut tx_buf = [0u8; 1024];
        let empty_models = gguf::ProbedModels::empty();
        handle_ipc_inference_query(
            0,
            MSG_TYPE_GENERATE,
            b"Explain quantum computing",
            &empty_models,
            &mut tx_buf,
        );

        let resp_hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        // Status 1 = UNAVAILABLE
        assert_eq!(resp.status, 1);
        let reason = &tx_buf[resp_hdr_len..resp_hdr_len + resp.output_dim as usize];
        // The sentence is longer than the inline mailbox, so under the delivery
        // contract it travels the answer channel in production; the frame the
        // host sees carries the cut marker. The sentence itself is pinned at
        // `generative_unavailable_notice`, the same text the channel would carry.
        assert_eq!(reason, UNANSWERED_REASON_CUT);
        assert_eq!(
            decide_reply_delivery(0, MSG_TYPE_GENERATE, generative_unavailable_notice().len()),
            ReplyDelivery::Channel {
                notice_type: MSG_TYPE_GENERATE_CHUNK
            }
        );
    }

    #[test]
    fn test_handle_ipc_generate_when_weights_unreadable_reports_truthful_unavailable() {
        let _lock = TEST_CANCEL_LOCK.lock().unwrap();
        // The model is trusted first: the trust gate refuses an untrusted model
        // before it opens the file, so this case only reaches the unreadable
        // answer for a model the user has already trusted.
        reset_provisioned_models();
        {
            let mut registry = PROVISIONED_MODELS.lock();
            assert!(registry.provision(gguf::PATH_GENERATIVE_MODEL_DATA, [0u8; 32], 1));
            assert!(registry.mark_trusted(gguf::PATH_GENERATIVE_MODEL_DATA));
        }
        let mut tx_buf = [0u8; 1024];
        let hdr = gguf::GgufHeader {
            magic: gguf::GGUF_MAGIC,
            version: 3,
            tensor_count: 240,
            kv_count: 28,
        };
        let models = gguf::ProbedModels {
            embedding: None,
            generative: Some((hdr, gguf::PATH_GENERATIVE_MODEL_DATA)),
        };
        handle_ipc_inference_query(
            0,
            MSG_TYPE_GENERATE,
            b"Summarize notifications",
            &models,
            &mut tx_buf,
        );

        let resp_hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        // When physical file is trusted in registry but unreadable on disk, reports truthful refusal.
        assert_eq!(resp.status, 1);
        let reason = &tx_buf[resp_hdr_len..resp_hdr_len + resp.output_dim as usize];
        // The sentence travels the answer channel in production; the frame the
        // host sees carries the cut marker. The sentence itself is pinned at
        // its wording here because the route writes it inline.
        assert_eq!(reason, UNANSWERED_REASON_CUT);
        assert_eq!(
            decide_reply_delivery(
                0,
                MSG_TYPE_GENERATE,
                b"Generation refused: the opened artifact does not match its trusted bytes.".len(),
            ),
            ReplyDelivery::Channel {
                notice_type: MSG_TYPE_GENERATE_CHUNK
            }
        );
        // The trust this test granted is this test's own: it does not stand for
        // the tests that run after it.
        reset_provisioned_models();

        // When no model weights are installed/trusted, reports truthful unavailable.
        let mut tx_untrusted = [0u8; 1024];
        handle_ipc_inference_query(
            0,
            MSG_TYPE_GENERATE,
            b"Summarize notifications",
            &models,
            &mut tx_untrusted,
        );
        let resp2 = unsafe {
            core::ptr::read_unaligned(tx_untrusted.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(resp2.status, 1);
        let reason2 = &tx_untrusted[resp_hdr_len..resp_hdr_len + resp2.output_dim as usize];
        // The sentence travels the answer channel in production; the frame the
        // host sees carries the cut marker. The sentence itself is pinned at
        // `trust_refusal_notice`, the builder the route uses.
        assert_eq!(reason2, UNANSWERED_REASON_CUT);
        let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
        let (refusal_status, sentence) = trust_refusal_notice(
            b"Generation",
            gguf::PATH_GENERATIVE_MODEL_DATA,
            backend::TrustRefusal::NotProvisioned,
            &mut scratch,
        );
        assert_eq!(refusal_status, STATUS_UNAVAILABLE);
        assert_eq!(
            sentence,
            b"Generation refused: the model at /data/models/gemma4-2b.gguf is not a provisioned model, so no trust decision covers it; install it through the service to provision its bytes."
        );
    }

    #[test]
    fn test_real_neural_forward_and_tokenizer_pipeline() {
        let text = b"The system battery status is ok";

        // The ids come out of a walk over a file that has the installed model's
        // shape, because the pipeline this test is named for starts at the file.
        // Typed-in ids would let the graph certify an answer the tokenizer never
        // produced, which is exactly the pairing the invented table made unverifiable.
        let bytes = tokenizer::test_vocabulary::installed_shape();
        let mut stream = gguf::GgufStream::from_slice(&bytes);
        let table = tokenizer::FileTokenizer::build_from_stream(&mut stream)
            .expect("the fixture vocabulary builds a table");
        let mut tokens = [0u32; 32];
        let n_tokens = table
            .encode(text, &mut tokens)
            .expect("this text segments inside thirty positions");
        assert!(n_tokens > 0);
        assert!(
            tokens[..n_tokens]
                .iter()
                .all(|&id| (id as usize) < table.declared_vocab() as usize),
            "the graph was fed an id this vocabulary never declared"
        );

        // Position zero is the bos the fixture's own `add_bos_token` asked for, so
        // the round trip is asserted over the text-bearing tail.
        let mut decoded = [0u8; 64];
        let n_bytes = table.decode_sequence(&tokens[1..n_tokens], &mut decoded);
        assert_eq!(&decoded[..n_bytes], text);

        let config = inference::ModelConfig::default_test_config();
        let ones = [1.0f32; 64];
        let id_w = [0u8; 64 * 64 * 4];
        let ffn_gate_w = [0u8; 128 * 64 * 4];
        let ffn_down_w = [0u8; 64 * 128 * 4];
        let head_w = [0u8; 290 * 64 * 4];
        // A real embedding table, because the engine reads a token's row out of
        // it and refuses when the row is not there. Fabricating the row from the
        // token id would have this test certify an answer computed from nothing.
        let mut embd = [0u8; 290 * 64 * 4];
        for token in 0..290usize {
            for dim in 0..64usize {
                let value = (((token * 7 + dim * 13) % 17) as f32 - 8.0) / 16.0;
                let at = (token * 64 + dim) * 4;
                embd[at..at + 4].copy_from_slice(&value.to_le_bytes());
            }
        }
        let layer = inference::LayerWeights {
            attn_norm: &ones,
            attn_q_norm: &[],
            attn_k_norm: &[],
            attn_q: &id_w,
            attn_k: &id_w,
            attn_v: &id_w,
            attn_o: &id_w,
            post_attn_norm: &ones,
            ffn_norm: &ones,
            ffn_gate: &ffn_gate_w,
            ffn_up: &ffn_gate_w,
            ffn_down: &ffn_down_w,
            post_ffn_norm: &ones,
            attn_weight_type: 0,
            ffn_weight_type: 0,
        };
        // A slice and not a fixed array: the block count belongs to the config,
        // and an array literal could only ever describe the model it was written
        // for. The fixture's config declares one block, so the second slot that
        // `generate` never reaches is dropped rather than carried.
        let layers = [Some(layer)];
        let model = inference::ModelWeights {
            token_embd: inference::TokenEmbedding::Table {
                bytes: &embd,
                rows: 290,
                dtype: 0,
            },
            layers: &layers,
            final_norm: &ones,
            output_weight: Some(&head_w),
            output_weight_type: 0,
            per_layer: None,
            rope_freqs: None,
        };

        let mut gen_tokens = [0u32; 4];
        let mut count = 0usize;
        let res = inference::generate(
            &tokens[..n_tokens],
            &model,
            &config,
            3,
            0.0,
            &|| false,
            |t| {
                if count < gen_tokens.len() {
                    gen_tokens[count] = t;
                    count += 1;
                }
                true
            },
        );
        assert!(res.is_ok());
        assert_eq!(res.unwrap(), count);
        assert!(count > 0);
    }

    #[test]
    fn test_handle_ipc_raw_query_longer_than_header_not_corrupted() {
        let mut tx_buf = [0u8; 1024];
        // Query text > 24 bytes that should NOT be mistranslated as AiInferenceRequest
        let long_query = b"System settings battery profile optimization for low power mode";
        let empty_models = gguf::ProbedModels::empty();
        handle_ipc_inference_query(0, MSG_TYPE_EMBED, long_query, &empty_models, &mut tx_buf);

        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        // The long raw query is still the lexical baseline -- labelled, where it
        // used to report `0`/`STATUS_SUCCESS` beside the projection. Because the
        // vector travels on the answer channel, the inline frame carries that
        // label only for a caller a channel could be claimed for, and an
        // explicit refusal otherwise; neither is a success over an answer it
        // cannot back, which is the claim this case exists to prevent.
        assert!(
            resp.status == STATUS_BASELINE_LEXICAL || resp.status == STATUS_UNAVAILABLE,
            "the long raw query must be the baseline or an explicit refusal: got {}",
            resp.status
        );
        if resp.status == STATUS_BASELINE_LEXICAL {
            assert_eq!(resp.output_dim, 768);
        }
    }

    #[test]
    fn test_handle_ipc_search_query() {
        let mut tx_buf = [0u8; 1024];
        let search_req = std::ai::AiSearchRequest {
            target_dim: 256,
            top_k: 3,
            min_confidence: 0,
            query_len: 16,
        };
        let mut payload = [0u8; 64];
        let req_bytes = unsafe {
            core::slice::from_raw_parts(
                &search_req as *const _ as *const u8,
                core::mem::size_of::<std::ai::AiSearchRequest>(),
            )
        };
        let hdr_len = req_bytes.len();
        payload[..hdr_len].copy_from_slice(req_bytes);
        payload[hdr_len..hdr_len + 16].copy_from_slice(b"wireless network");

        let empty_models = gguf::ProbedModels::empty();
        handle_ipc_inference_query(
            0,
            MSG_TYPE_SEARCH,
            &payload[..hdr_len + 16],
            &empty_models,
            &mut tx_buf,
        );

        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        // Only the user-bound search daemon may read a private index.
        assert_eq!(resp.output_dim, 0);
        assert_eq!(resp.status, std::ai::STATUS_UNAVAILABLE);
    }

    #[test]
    fn test_handle_ipc_search_zero_hits_reports_unavailable() {
        let mut tx_buf = [0u8; 1024];
        // An empty query matches nothing by the index's own rule, whatever
        // documents the host namespace holds, so the zero-hit frame is certain.
        handle_ipc_inference_query(
            0,
            MSG_TYPE_SEARCH,
            b"SRCH",
            &gguf::ProbedModels::empty(),
            &mut tx_buf,
        );
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(resp.output_dim, 0);
        assert_eq!(
            resp.status,
            std::ai::STATUS_UNAVAILABLE,
            "a retrieval that matched nothing answered as a success"
        );
    }

    #[test]
    fn test_handle_ipc_cancel_query() {
        let _lock = TEST_CANCEL_LOCK.lock().unwrap();
        let mut tx_buf = [0u8; 1024];
        let empty_models = gguf::ProbedModels::empty();

        ACTIVE_SESSION_ID.store(50, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_GENERATION_TASK.store(1, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_SESSION_CANCELLED.store(0, core::sync::atomic::Ordering::SeqCst);

        // 1. By msg_type
        handle_ipc_inference_query(
            1,
            MSG_TYPE_CANCEL,
            b"",
            &empty_models,
            &mut tx_buf,
        );
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(resp.status, std::ai::STATUS_SUCCESS);
        let payload = &tx_buf[core::mem::size_of::<std::ai::AiInferenceResponse>()..core::mem::size_of::<std::ai::AiInferenceResponse>() + resp.output_dim as usize];
        assert_eq!(payload, b"[Cancellation acknowledged]");
        assert_eq!(ACTIVE_SESSION_CANCELLED.load(core::sync::atomic::Ordering::SeqCst), 50);

        // A payload prefix cannot select cancellation under another message type.
        tx_buf.fill(0);
        ACTIVE_SESSION_CANCELLED.store(0, core::sync::atomic::Ordering::SeqCst);
        handle_ipc_inference_query(
            1,
            0,
            b"CANC",
            &empty_models,
            &mut tx_buf,
        );
        let resp2 = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(resp2.status, std::ai::STATUS_ERROR);
        let payload2 = &tx_buf[core::mem::size_of::<std::ai::AiInferenceResponse>()..core::mem::size_of::<std::ai::AiInferenceResponse>() + resp2.output_dim as usize];
        assert_eq!(payload2, b"Unsupported AI request type");
        assert_eq!(ACTIVE_SESSION_CANCELLED.load(core::sync::atomic::Ordering::SeqCst), 0);

        ACTIVE_SESSION_ID.store(0, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_GENERATION_TASK.store(0, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_SESSION_CANCELLED.store(0, core::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    fn payload_prefix_cannot_choose_install_or_search() {
        let models = gguf::ProbedModels::empty();
        for payload in [&b"INSL"[..], &b"SRCH"[..], &b"RAGQ"[..]] {
            let mut response = [0u8; 1024];
            handle_ipc_inference_query(0, 0, payload, &models, &mut response);
            let header = unsafe {
                core::ptr::read_unaligned(response.as_ptr() as *const std::ai::AiInferenceResponse)
            };
            assert_eq!(header.status, std::ai::STATUS_ERROR);
            let start = core::mem::size_of::<std::ai::AiInferenceResponse>();
            assert_eq!(&response[start..start + header.output_dim as usize], b"Unsupported AI request type");
        }
    }

    #[test]
    fn test_handle_ipc_cancel_matching_session() {
        let _lock = TEST_CANCEL_LOCK.lock().unwrap();
        let mut tx_buf = [0u8; 1024];
        let empty_models = gguf::ProbedModels::empty();

        ACTIVE_SESSION_ID.store(100, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_GENERATION_TASK.store(42, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_SESSION_CANCELLED.store(0, core::sync::atomic::Ordering::SeqCst);

        handle_ipc_inference_query(
            42,
            MSG_TYPE_CANCEL,
            b"",
            &empty_models,
            &mut tx_buf,
        );
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(resp.status, std::ai::STATUS_SUCCESS);
        let payload = &tx_buf[core::mem::size_of::<std::ai::AiInferenceResponse>()..core::mem::size_of::<std::ai::AiInferenceResponse>() + resp.output_dim as usize];
        assert_eq!(payload, b"[Cancellation acknowledged]");
        assert_eq!(ACTIVE_SESSION_CANCELLED.load(core::sync::atomic::Ordering::SeqCst), 100);

        // System init (task 1) also has authority to cancel active generation
        ACTIVE_SESSION_CANCELLED.store(0, core::sync::atomic::Ordering::SeqCst);
        tx_buf.fill(0);
        handle_ipc_inference_query(
            1,
            MSG_TYPE_CANCEL,
            b"",
            &empty_models,
            &mut tx_buf,
        );
        let resp1 = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(resp1.status, std::ai::STATUS_SUCCESS);
        assert_eq!(ACTIVE_SESSION_CANCELLED.load(core::sync::atomic::Ordering::SeqCst), 100);

        ACTIVE_SESSION_ID.store(0, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_GENERATION_TASK.store(0, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_SESSION_CANCELLED.store(0, core::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    fn test_handle_ipc_cancel_rejection_when_not_owner() {
        let _lock = TEST_CANCEL_LOCK.lock().unwrap();
        let mut tx_buf = [0u8; 1024];
        let empty_models = gguf::ProbedModels::empty();

        // Active task is 42, active session is 101, but sender is 99
        ACTIVE_SESSION_ID.store(101, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_GENERATION_TASK.store(42, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_SESSION_CANCELLED.store(0, core::sync::atomic::Ordering::SeqCst);

        handle_ipc_inference_query(
            99,
            MSG_TYPE_CANCEL,
            b"",
            &empty_models,
            &mut tx_buf,
        );
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(resp.status, std::ai::STATUS_ERROR);
        let payload = &tx_buf[core::mem::size_of::<std::ai::AiInferenceResponse>()..core::mem::size_of::<std::ai::AiInferenceResponse>() + resp.output_dim as usize];
        // The sentence travels the answer channel in production; the frame the
        // host sees carries the cut marker. The sentence itself is pinned at
        // the constant the two emit sites share.
        assert_eq!(payload, UNANSWERED_REASON_CUT);
        assert_eq!(
            decide_reply_delivery(0, MSG_TYPE_GENERATE, CANCELLATION_REJECTED_NOTICE.len()),
            ReplyDelivery::Channel {
                notice_type: MSG_TYPE_GENERATE_CHUNK
            }
        );
        assert!(CANCELLATION_REJECTED_NOTICE.len() > std::IPC_MAX_PAYLOAD - core::mem::size_of::<std::ai::AiInferenceResponse>());
        assert_eq!(ACTIVE_SESSION_CANCELLED.load(core::sync::atomic::Ordering::SeqCst), 0);

        ACTIVE_SESSION_ID.store(0, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_GENERATION_TASK.store(0, core::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    fn test_handle_ipc_cancel_when_no_active_session() {
        let _lock = TEST_CANCEL_LOCK.lock().unwrap();
        let mut tx_buf = [0u8; 1024];
        let empty_models = gguf::ProbedModels::empty();

        // No active task
        ACTIVE_SESSION_ID.store(0, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_GENERATION_TASK.store(0, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_SESSION_CANCELLED.store(0, core::sync::atomic::Ordering::SeqCst);

        handle_ipc_inference_query(
            15,
            MSG_TYPE_CANCEL,
            b"",
            &empty_models,
            &mut tx_buf,
        );
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(resp.status, std::ai::STATUS_SUCCESS);
        let payload = &tx_buf[core::mem::size_of::<std::ai::AiInferenceResponse>()..core::mem::size_of::<std::ai::AiInferenceResponse>() + resp.output_dim as usize];
        assert_eq!(payload, b"[No active inference session to cancel]");
        assert_eq!(ACTIVE_SESSION_CANCELLED.load(core::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A cancel that names the wrong session id cancels nothing.
    ///
    /// WHY this case exists: the ledger and the backend each number their own
    /// sessions, and neither number is the generation's own id. A cancel that
    /// sent the generation id to both of them was acknowledged to the caller
    /// and left both sessions running.
    #[test]
    fn a_cancel_names_the_ledger_and_backend_sessions_rather_than_the_generation_id() {
        let _lock = TEST_CANCEL_LOCK.lock().unwrap();
        let mut tx_buf = [0u8; 1024];
        let empty_models = gguf::ProbedModels::empty();

        // A ledger with room for one session, so the session the test creates
        // is a real session and not a refusal.
        reset_broker_ledger(1 << 20, 1 << 20, 0);
        let estimate = backend::ResourceEstimate {
            model_weights: 4096,
            runtime_overhead: 256,
            kv_cache: 1024,
            ..backend::ResourceEstimate::ZERO
        };
        let ledger_sid = with_broker_ledger(|ledger| {
            ledger
                .create_session_for_model(42, 1, 1, estimate)
                .expect("a ledger session for the owner")
        });
        // A backend session, placed directly because a backend session needs a
        // loaded model and this case is about the id a cancel names.
        let backend_sid = 9_001u64;
        {
            let mut backend = NATIVE_GGUF_BACKEND.lock();
            let slot = backend
                .sessions
                .iter_mut()
                .find(|session| !session.active)
                .expect("a free backend session slot");
            *slot = backend::BackendSessionRecord {
                id: backend_sid,
                model_handle: 1,
                owner: 42,
                active: true,
                cancelled: false,
            };
        }

        // The generation's own id is deliberately different from both.
        let generation_sid = 500u64;
        ACTIVE_SESSION_ID.store(generation_sid, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_GENERATION_TASK.store(42, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_SESSION_CANCELLED.store(0, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_LEDGER_SESSION_ID.store(ledger_sid, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_BACKEND_SESSION_ID.store(backend_sid, core::sync::atomic::Ordering::SeqCst);

        // Task 1 administers the device and is not the session's owner.
        handle_ipc_inference_query(
            1,
            MSG_TYPE_CANCEL,
            b"",
            &empty_models,
            &mut tx_buf,
        );
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(resp.status, std::ai::STATUS_SUCCESS);
        assert_eq!(ACTIVE_SESSION_CANCELLED.load(core::sync::atomic::Ordering::SeqCst), generation_sid);
        assert!(
            with_broker_ledger(|ledger| ledger.is_cancelled(ledger_sid)),
            "the ledger session was not cancelled: the cancel named the wrong id or the wrong owner"
        );
        {
            let backend = NATIVE_GGUF_BACKEND.lock();
            let session = backend
                .sessions
                .iter()
                .find(|session| session.id == backend_sid)
                .expect("the backend session the test created");
            assert!(
                session.cancelled,
                "the backend session was not cancelled: the cancel named the wrong id"
            );
        }

        // The ledger's own session table must not have been cancelled under
        // the generation's id, because no session carries that id.
        assert!(!with_broker_ledger(|ledger| ledger.is_cancelled(generation_sid)));

        with_broker_ledger(|ledger| {
            let _ = ledger.destroy_session(42, ledger_sid);
        });
        {
            let mut backend = NATIVE_GGUF_BACKEND.lock();
            let _ = backend.destroy_session(backend_sid);
        }
        ACTIVE_SESSION_ID.store(0, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_GENERATION_TASK.store(0, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_SESSION_CANCELLED.store(0, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_LEDGER_SESSION_ID.store(0, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_BACKEND_SESSION_ID.store(0, core::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    fn test_handle_ipc_generate_busy_rejection_different_and_same_sender() {
        let _lock = TEST_CANCEL_LOCK.lock().unwrap();
        let mut tx_buf = [0u8; 1024];
        let empty_models = gguf::ProbedModels::empty();

        // Active task 42 is currently generating in session 200
        ACTIVE_SESSION_ID.store(200, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_GENERATION_TASK.store(42, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_SESSION_CANCELLED.store(0, core::sync::atomic::Ordering::SeqCst);

        let req = std::ai::AiInferenceRequest {
            model_id: 2,
            target_dim: 0,
            input_len: 4,
            flags: 0,
            input_offset: core::mem::size_of::<std::ai::AiInferenceRequest>() as u64,
        };
        let mut req_buf = [0u8; 128];
        let req_hdr_len = core::mem::size_of::<std::ai::AiInferenceRequest>();
        let req_bytes = unsafe {
            core::slice::from_raw_parts(&req as *const _ as *const u8, req_hdr_len)
        };
        req_buf[..req_hdr_len].copy_from_slice(req_bytes);
        req_buf[req_hdr_len..req_hdr_len + 4].copy_from_slice(b"test");

        // 1. Different sender 99 requests generation while service is busy -> STATUS_UNAVAILABLE
        handle_ipc_inference_query(
            99,
            MSG_TYPE_GENERATE,
            &req_buf[..req_hdr_len + 4],
            &empty_models,
            &mut tx_buf,
        );
        let resp1 = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(resp1.status, std::ai::STATUS_UNAVAILABLE);
        // WHY the payload is checked as a route and not as a literal: the busy refusal's
        // sentence is 50 bytes and the inline frame carries forty, so the reason
        // travels on the answer channel when the message type has a reader and is
        // marked as cut when it does not. Either way the caller is told the
        // request was refused, which is what this case exists to prove.
        let hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let payload1 = &tx_buf[hdr_len..hdr_len + resp1.output_dim as usize];
        assert!(
            payload1 == b"Inference service busy: active generation in progress"
                || payload1 == UNANSWERED_REASON_CUT,
            "the busy refusal must reach the caller whole or marked as cut, not vanish: {:?}",
            core::str::from_utf8(payload1).unwrap_or("<not utf8>")
        );

        // 2. Same sender 42 duplicate request while active -> also STATUS_UNAVAILABLE (cannot overwrite active run)
        tx_buf.fill(0);
        handle_ipc_inference_query(
            42,
            MSG_TYPE_GENERATE,
            &req_buf[..req_hdr_len + 4],
            &empty_models,
            &mut tx_buf,
        );
        let resp2 = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(resp2.status, std::ai::STATUS_UNAVAILABLE);
        // The same route as above, for the sender that already owns the active run.
        let hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let payload2 = &tx_buf[hdr_len..hdr_len + resp2.output_dim as usize];
        assert!(
            payload2 == b"Inference service busy: active generation in progress"
                || payload2 == UNANSWERED_REASON_CUT,
            "the busy refusal must reach the caller whole or marked as cut, not vanish: {:?}",
            core::str::from_utf8(payload2).unwrap_or("<not utf8>")
        );

        ACTIVE_SESSION_ID.store(0, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_GENERATION_TASK.store(0, core::sync::atomic::Ordering::SeqCst);
    }

    /// A refusal the inline mailbox cannot carry must reach the caller anyway.
    ///
    /// WHY this is the case that matters: the busy refusal's sentence is 50
    /// bytes and the frame around it is 74, so the transport refused the frame
    /// it was handed and the caller waited for an answer that never arrived --
    /// the launcher then reported, truthfully, that no answer came within its
    /// wait. The service now carries the reason on the answer channel when the
    /// message type has a channel reader, and only marks the reason as cut when
    /// no channel could be claimed. Either way the caller receives something:
    /// the status of the refusal is always in the frame the transport accepted.
    #[test]
    fn a_refusal_longer_than_the_mailbox_reaches_the_caller_on_every_route() {
        let hdr_len = reply_header_len();
        let long_reason = b"Inference service busy: active generation in progress";
        // The sentence is 53 bytes, so the frame around it is 77 -- past the transport.
        assert_eq!(long_reason.len(), 53);
        assert!(
            hdr_len + long_reason.len() > std::IPC_MAX_PAYLOAD,
            "the test must be exercising the over-long path, not the inline one"
        );

        // ---- outcome 1: the reason fits, so it travels inline, whole. ----
        let mut tx_buf = [0u8; 1024];
        emit_response_as(7, STATUS_ERROR, MSG_TYPE_GENERATE, b"short enough", &mut tx_buf);
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(resp.status, STATUS_ERROR);
        assert_eq!(resp.output_dim, 12, "the inline frame names the bytes it carries");
        assert_eq!(&tx_buf[hdr_len..hdr_len + 12], b"short enough");

        // ---- outcome 2: the reason is over-long and a channel is available.
        // The delivered artefact is the NOTICE, not the frame in `tx_buf`.
        let mut tx_buf = [0u8; 1024];
        emit_response_as(99, STATUS_UNAVAILABLE, MSG_TYPE_GENERATE, long_reason, &mut tx_buf);
        // The reason is what went out, and what went out went on the channel:
        // this asserts the delivery decision and the notice shape together.
        let notice = answer_notice_of(long_reason.len(), long_reason.len());
        assert_eq!(notice.status, STATUS_UNAVAILABLE);
        assert_eq!(notice.total_len, long_reason.len() as u32);
        assert_eq!(notice.streamed_len, long_reason.len() as u32);
        // The frame left behind is NOT the delivered frame: it must not carry a
        // header that names bytes the inline mailbox refuses, because that is
        // the shape a later caller could hand to `ipc_send` and drop on the floor.
        let leftover = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(
            leftover.output_dim as usize,
            UNANSWERED_REASON_CUT.len(),
            "a leftover frame must not claim the reason's length, which the mailbox cannot carry"
        );
        assert_eq!(&tx_buf[hdr_len..hdr_len + UNANSWERED_REASON_CUT.len()], UNANSWERED_REASON_CUT);

        // ---- outcome 3: the reason is over-long and no channel can be claimed.
        // The frame in `tx_buf` IS the delivered frame.
        set_answer_channel_seam(AnswerChannel::Denied);
        let mut tx_buf = [0u8; 1024];
        emit_response_as(99, STATUS_UNAVAILABLE, MSG_TYPE_GENERATE, long_reason, &mut tx_buf);
        set_answer_channel_seam(AnswerChannel::Real);

        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(
            resp.status, STATUS_UNAVAILABLE,
            "a refusal must tell the caller it was refused, not vanish"
        );
        assert_eq!(
            resp.output_dim as usize,
            UNANSWERED_REASON_CUT.len(),
            "the cut frame reports the length of what it actually carries"
        );
        assert_eq!(
            &tx_buf[hdr_len..hdr_len + UNANSWERED_REASON_CUT.len()],
            UNANSWERED_REASON_CUT,
            "the caller is told the reason was cut, not handed a mid-word fragment"
        );
        assert!(
            hdr_len + UNANSWERED_REASON_CUT.len() <= std::IPC_MAX_PAYLOAD,
            "the cut frame itself must fit the transport it is sent on"
        );
    }

    /// The largest reason that fits inline travels unchanged.
    ///
    /// WHY the boundary is pinned: the inline frame keeps sixty-four bytes and
    /// the header takes twenty-four, so a reason of exactly forty bytes fits and
    /// one of forty-one does not. A change that moved the boundary without
    /// saying so would silently start cutting reasons that used to travel whole.
    #[test]
    fn the_largest_reason_that_fits_inline_travels_unchanged() {
        let mut tx_buf = [0u8; 1024];
        let exactly_fits = b"0123456789012345678901234567890123456789";
        assert_eq!(exactly_fits.len(), 40);
        assert_eq!(
            core::mem::size_of::<std::ai::AiInferenceResponse>() + exactly_fits.len(),
            std::IPC_MAX_PAYLOAD,
            "the boundary the test names is the transport's own"
        );

        emit_response_as(7, STATUS_ERROR, MSG_TYPE_GENERATE, exactly_fits, &mut tx_buf);

        let hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(resp.status, STATUS_ERROR);
        assert_eq!(resp.output_dim, 40);
        assert_eq!(
            &tx_buf[hdr_len..hdr_len + 40],
            exactly_fits,
            "a reason that fits must never be marked as cut"
        );
    }

    /// One byte past the inline boundary is marked, not dropped.
    #[test]
    fn one_byte_past_the_inline_boundary_is_marked_rather_than_dropped() {
        let mut tx_buf = [0u8; 1024];
        let one_too_long = b"0123456789012345678901234567890123456789X";
        assert_eq!(one_too_long.len(), 41);
        emit_response_as(7, STATUS_ERROR, MSG_TYPE_GENERATE, one_too_long, &mut tx_buf);

        let hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(resp.status, STATUS_ERROR);
        let attached = resp.output_dim as usize;
        let payload = &tx_buf[hdr_len..hdr_len + attached];
        if attached == one_too_long.len() {
            // The answer channel carried the whole reason.
            assert_eq!(payload, one_too_long);
        } else {
            assert_eq!(payload, UNANSWERED_REASON_CUT, "the cut must be marked");
        }
    }

    /// Every refusal this service can emit fits the inline frame it travels in.
    ///
    /// WHY this is the case that matters: `refuse_unserved_ipc` is the route
    /// that ends a dropped message, and a reason that overflowed the mailbox
    /// would put the silence back. The sentences are short by construction, and
    /// this is the check that says so without a device.
    #[test]
    fn every_refusal_reason_fits_the_frame_it_travels_in() {
        let hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        for reason in [
            UNANSWERED_DURING_GENERATION,
            UNANSWERED_NO_REQUEST,
            UNAUTHORIZED_CALLER_REFUSAL,
            AGENT_STEP_RUNNING_REFUSAL,
            VECTOR_UNSTREAMED_REASON,
        ] {
            assert!(
                hdr_len + reason.len() <= std::IPC_MAX_PAYLOAD,
                "a refusal reason longer than the inline mailbox would vanish: {:?}",
                core::str::from_utf8(reason).unwrap_or("<not utf8>")
            );
        }
    }

    /// An embedding vector is delivered on the channel, not in a mailbox message.
    ///
    /// WHY this is the case that matters: the vector the service computes is 128
    /// to 768 components, every one of which overflows the 40 payload bytes an
    /// inline reply carries, so the frame the service used to build was refused
    /// by the transport and the refusal swallowed -- the caller waited for a
    /// vector that had never been sent. The vector now travels on the answer
    /// channel, and the notice's status is the status the answer earned so the
    /// reader can tell a vector from a refusal sentence.
    #[test]
    fn a_vector_notice_carries_the_answer_s_real_status_and_length() {
        let pipe_id = std::ai::ANSWER_PIPE_FIRST;
        // The file-backed answer earns STATUS_SUCCESS; the lexical baseline's
        // earns STATUS_BASELINE_LEXICAL. The reader uses the status as the
        // discriminator, so these two are the only statuses a vector notice may
        // carry.
        for (status, dim) in [
            (STATUS_SUCCESS, 768usize),
            (STATUS_BASELINE_LEXICAL, 128),
            (STATUS_SUCCESS, 256),
            (STATUS_BASELINE_LEXICAL, 512),
        ] {
            let notice = embed_vector_notice(status, pipe_id, dim, dim);
            let wire = notice.to_wire();
            let parsed = std::ai::AiStreamNotice::from_bytes(&wire)
                .expect("a well-formed notice round-trips");
            assert_eq!(parsed.status, status);
            assert_eq!(
                parsed.total_len, dim as u32,
                "the notice's total length is the vector's byte count, one byte per Q7 component"
            );
            assert_eq!(
                parsed.streamed_len, dim as u32,
                "a full delivery names itself as full"
            );
            assert_eq!(parsed.pipe_id, pipe_id);
        }
    }

    /// No dimension this platform offers fits an inline mailbox reply.
    ///
    /// WHY this is the case that matters: it is the arithmetic behind the whole
    /// defect. The mailbox keeps 64 bytes, the reply header takes 24, so 40
    /// payload bytes are all an inline reply carries -- and the narrowest vector
    /// the platform offers is 128 components. A reader of this test can see that
    /// no vector has ever travelled inline, whatever the code did.
    #[test]
    fn no_offered_dimension_fits_the_inline_mailbox() {
        assert_eq!(
            inline_payload_capacity(),
            std::IPC_MAX_PAYLOAD - core::mem::size_of::<std::ai::AiInferenceResponse>(),
            "the inline frame keeps the transport's own bound minus the header"
        );
        assert_eq!(inline_payload_capacity(), 40);
        for dim in [128usize, 256, 512, 768] {
            assert!(
                !vector_fits_inline(dim),
                "a {}-component vector is {} bytes of frame and cannot travel inline",
                dim,
                core::mem::size_of::<std::ai::AiInferenceResponse>() + dim
            );
        }
        // And the boundary itself: exactly forty fits, forty-one does not.
        assert!(vector_fits_inline(40));
        assert!(!vector_fits_inline(41));
    }

    /// A short stream is named as short, never presented as whole.
    #[test]
    fn a_short_vector_delivery_is_named_as_short() {
        let notice = embed_vector_notice(STATUS_SUCCESS, std::ai::ANSWER_PIPE_FIRST, 768, 128);
        let wire = notice.to_wire();
        let parsed = std::ai::AiStreamNotice::from_bytes(&wire).expect("a notice round-trips");
        assert_eq!(parsed.total_len, 768);
        assert_eq!(
            parsed.streamed_len, 128,
            "the shortfall must be visible to the reader, not averaged over"
        );
        assert!(parsed.streamed_len < parsed.total_len);
    }

    /// A vector with no channel is refused, not dropped.
    ///
    /// WHY this is the case that matters: the caller is owed the refusal, and a
    /// refusal that does not arrive is the silence this whole route exists to
    /// end. The refusal reason is short enough to travel inline, so it reaches
    /// the caller even with no channel at all.
    #[test]
    fn a_vector_with_no_channel_is_refused_not_dropped() {
        let hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        assert!(
            hdr_len + VECTOR_UNSTREAMED_REASON.len() <= std::IPC_MAX_PAYLOAD,
            "the refusal reason must fit the inline frame, or it would vanish too"
        );
        let mut tx_buf = [0u8; 1024];
        emit_response_as(
            9,
            STATUS_UNAVAILABLE,
            MSG_TYPE_EMBED,
            VECTOR_UNSTREAMED_REASON,
            &mut tx_buf,
        );
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(resp.status, STATUS_UNAVAILABLE);
        assert_eq!(
            &tx_buf[hdr_len..hdr_len + resp.output_dim as usize],
            VECTOR_UNSTREAMED_REASON,
            "the caller must be told the vector was not delivered, and why"
        );
    }

    #[test]
    fn test_handle_ipc_deferred_queue_unrelated_messages() {
        let _lock = TEST_CANCEL_LOCK.lock().unwrap();

        // Drain any existing deferred messages
        while pop_deferred_ipc().is_some() {}

        // Push 3 unrelated messages during generation
        assert!(push_deferred_ipc(10, 0x1234, b"heartbeat_alpha"));
        assert!(push_deferred_ipc(11, 0x5678, b"admin_ping_beta"));
        assert!(push_deferred_ipc(12, 0x9ABC, b"sensor_tick_gamma"));

        assert_eq!(DEFERRED_IPC_COUNT.load(core::sync::atomic::Ordering::Relaxed), 3);

        // Pop in FIFO order
        let m1 = pop_deferred_ipc().expect("msg 1");
        assert_eq!(m1.sender, 10);
        assert_eq!(m1.msg_type, 0x1234);
        assert_eq!(&m1.payload[..m1.len], b"heartbeat_alpha");

        let m2 = pop_deferred_ipc().expect("msg 2");
        assert_eq!(m2.sender, 11);
        assert_eq!(m2.msg_type, 0x5678);
        assert_eq!(&m2.payload[..m2.len], b"admin_ping_beta");

        let m3 = pop_deferred_ipc().expect("msg 3");
        assert_eq!(m3.sender, 12);
        assert_eq!(m3.msg_type, 0x9ABC);
        assert_eq!(&m3.payload[..m3.len], b"sensor_tick_gamma");

        assert_eq!(DEFERRED_IPC_COUNT.load(core::sync::atomic::Ordering::Relaxed), 0);
        assert!(pop_deferred_ipc().is_none());
    }

    #[test]
    fn test_deferred_ipc_queue_saturation_bounded() {
        let _lock = TEST_CANCEL_LOCK.lock().unwrap();
        clear_deferred_ipc();

        // Push exactly 16 items to fill queue
        for i in 0..16u64 {
            let mut payload = [0u8; 8];
            payload.copy_from_slice(&i.to_le_bytes());
            assert!(push_deferred_ipc(100 + i, 0x1000 + i as u32, &payload), "item {} must succeed", i);
        }
        assert_eq!(DEFERRED_IPC_COUNT.load(core::sync::atomic::Ordering::Acquire), 16);

        // 17th item must be rejected (cannot silently overwrite or drop existing entries)
        let rejected = push_deferred_ipc(999, 0xFFFF, b"overflow_attempt");
        assert!(!rejected, "17th item must be rejected when queue is full");
        assert_eq!(DEFERRED_IPC_COUNT.load(core::sync::atomic::Ordering::Acquire), 16);

        // Pop all 16 in strict FIFO order
        for i in 0..16u64 {
            let msg = pop_deferred_ipc().expect("msg must be present");
            assert_eq!(msg.sender, 100 + i);
            assert_eq!(msg.msg_type, 0x1000 + i as u32);
            assert_eq!(&msg.payload[..msg.len], &i.to_le_bytes());
        }

        assert_eq!(DEFERRED_IPC_COUNT.load(core::sync::atomic::Ordering::Acquire), 0);
        assert!(pop_deferred_ipc().is_none());
    }

    #[test]
    fn test_deferred_ipc_queue_circular_wraparound() {
        let _lock = TEST_CANCEL_LOCK.lock().unwrap();
        clear_deferred_ipc();

        // Perform 40 cycles of push 5, pop 5 (200 total messages) across the 16-slot ring buffer
        for cycle in 0..40u64 {
            for step in 0..5u64 {
                let id = cycle * 10 + step;
                let payload = id.to_le_bytes();
                assert!(push_deferred_ipc(id, (id & 0xFFFF) as u32, &payload));
            }
            assert_eq!(DEFERRED_IPC_COUNT.load(core::sync::atomic::Ordering::Acquire), 5);

            for step in 0..5u64 {
                let expected_id = cycle * 10 + step;
                let msg = pop_deferred_ipc().expect("msg expected");
                assert_eq!(msg.sender, expected_id);
                assert_eq!(msg.msg_type, (expected_id & 0xFFFF) as u32);
                assert_eq!(&msg.payload[..msg.len], &expected_id.to_le_bytes());
            }
            assert_eq!(DEFERRED_IPC_COUNT.load(core::sync::atomic::Ordering::Acquire), 0);
        }
    }

    #[test]
    fn test_deferred_ipc_multithreaded_stress() {
        let _lock = TEST_CANCEL_LOCK.lock().unwrap();
        clear_deferred_ipc();

        let num_threads = 4;
        let iters_per_thread = 50;

        let handles: alloc::vec::Vec<_> = (0..num_threads).map(|t_idx| {
            rust_std::thread::spawn(move || {
                for i in 0..iters_per_thread {
                    let sender = ((t_idx as u64) << 16) | (i as u64);
                    let payload = sender.to_le_bytes();
                    // Interleave pushes and pops
                    let _ = push_deferred_ipc(sender, 0x4000, &payload);
                    let _ = pop_deferred_ipc();
                }
            })
        }).collect();

        for h in handles {
            h.join().unwrap();
        }

        // Clean up any remaining entries safely
        clear_deferred_ipc();
        assert_eq!(DEFERRED_IPC_COUNT.load(core::sync::atomic::Ordering::Acquire), 0);
    }

    /// A file that states the architecture the notice can quote it; one that does
    /// not must not be answered as if it had.
    fn declared(arch: &[u8], hidden: u32, layers: u32, vocab: u32) -> gguf::GgufModelInfo {
        let mut info = gguf::GgufModelInfo::empty();
        info.architecture[..arch.len()].copy_from_slice(arch);
        info.architecture_reading = gguf::StringReading::Read(arch.len());
        info.hidden_dim = Some(hidden);
        info.num_layers = Some(layers);
        info.vocab_size = Some(vocab);
        info
    }

    /// A file that states every identity field as well as the dimensions.
    fn declaring(
        name: &[u8],
        arch: &[u8],
        tokenizer_model: &[u8],
        file_type: u32,
        tensors: u64,
        hidden: u32,
        layers: u32,
        vocab: u32,
    ) -> gguf::GgufModelInfo {
        let mut info = declared(arch, hidden, layers, vocab);
        info.name[..name.len()].copy_from_slice(name);
        info.name_reading = gguf::StringReading::Read(name.len());
        info.tokenizer_model[..tokenizer_model.len()].copy_from_slice(tokenizer_model);
        info.tokenizer_model_reading = gguf::StringReading::Read(tokenizer_model.len());
        info.file_type = Some(file_type);
        info.quantization_version = Some(1);
        info.tensor_count = Some(tensors);
        info.kv_pair_count = Some(12);
        info.pairs_walked = 12;
        info
    }

    #[test]
    fn test_model_gap_notice_quotes_the_file_and_counts_the_prompt() {
        // A file that names itself: the notice quotes the name its author wrote,
        // the architecture its tensors are laid out for, the quantisation it
        // states by number and the tensors it counted -- none of them supplied by
        // the path the bytes were opened at.
        let info = declaring(
            b"EmbeddingGemma 2",
            b"gemma2",
            b"gpt2",
            7,
            196,
            64,
            2,
            290,
        );
        let mut out = [0u8; NOTICE_WINDOW_BYTES];
        let notice = model_gap_notice(
            &info,
            ModelGap::Configured,
            b"Summarize my notifications",
            None,
            &mut out,
        );
        assert_eq!(
            notice,
            b"Model file named EmbeddingGemma 2, declares gemma2, tokenizer model gpt2, quantisation type 7, 196 tensors, embedding length 64, over 2 blocks, vocabulary 290 tokens, none of whose tensors this reply reads; the prompt's 26 bytes were not answered."
        );
    }

    /// WHY the sentence names the reply and not the engine.
    ///
    /// The older wording claimed the engine reads no tensor of the file. That was a
    /// statement about capability, and it stopped being true when `weights` began
    /// reading an installed file's tensors block by block and running `inference`'s
    /// graph over the bytes it read -- measured, against the 333 MB file, by
    /// `weights::tests::test_the_installed_file_is_read_block_by_block_and_run`,
    /// which prints its own byte counts and says NOT VERIFIED when the file is not in
    /// front of it. `test_the_notice_for_the_file_this_host_holds_quotes_that_file`
    /// keeps the two in touch: it hands the same path to both the notice and the
    /// loader. A notice that lost the claim without gaining the reply's own fact would
    /// be the lie deleted so a gate could pass, so both halves are pinned here.
    #[test]
    fn test_the_gap_notice_says_what_the_reply_skipped_not_what_the_engine_cannot() {
        let info = declared(b"gemma2", 64, 2, 290);
        let mut out = [0u8; NOTICE_WINDOW_BYTES];
        let notice = model_gap_notice(&info, ModelGap::Configured, b"hi", None, &mut out);
        let text = core::str::from_utf8(notice).unwrap_or("<unprintable>");
        assert!(
            text.contains("none of whose tensors this reply reads"),
            "the refusal no longer says what this reply skipped: {text}"
        );
        for capability_claim in [
            "the engine does not read",
            "the engine cannot read",
            "the engine has no way to read",
        ] {
            assert!(
                !text.contains(capability_claim),
                "the notice claims {capability_claim:?}, which the loader's measurement \
                 against the installed file contradicts"
            );
        }
        // The other arm of the same shape still distinguishes a file that holds no
        // tensor at all, which is a different fact and a different next move.
        let mut empty = [0u8; NOTICE_WINDOW_BYTES];
        let text = core::str::from_utf8(model_gap_notice(
            &info,
            ModelGap::NoTensors,
            b"hi",
            None,
            &mut empty,
        ))
        .unwrap_or("<unprintable>");
        assert!(text.contains(", and holds no tensors"), "{text}");
        assert!(
            !text.contains("this reply reads"),
            "the empty-file arm borrowed the token arm's sentence: {text}"
        );
    }

    /// The same sentence for a file whose `general.name` the walk never reached a
    /// value for: the name is reported as not stated, and no stand-in -- not the
    /// architecture, not a vendor's model family, not the path -- takes its place.
    #[test]
    fn test_model_gap_notice_says_a_file_named_nothing_rather_than_naming_it_by_its_path() {
        let info = declared(b"gemma2", 64, 2, 290);
        let mut out = [0u8; NOTICE_WINDOW_BYTES];
        let notice = model_gap_notice(
            &info,
            ModelGap::Configured,
            b"Summarize my notifications",
            None,
            &mut out,
        );
        assert_eq!(
            notice,
            b"Model file names no model, declares gemma2, tokenizer model undeclared, quantisation type undeclared, tensors uncounted, embedding length 64, over 2 blocks, vocabulary 290 tokens, none of whose tensors this reply reads; the prompt's 26 bytes were not answered."
        );
    }

    /// A file that parses and holds no tensor is not an unsupported architecture;
    /// it is a file with nothing in it yet, and the answer has to say so.
    #[test]
    fn test_model_gap_notice_says_so_when_the_file_holds_no_tensors() {
        let info = declared(b"gemma2", 64, 2, 290);
        let mut out = [0u8; NOTICE_WINDOW_BYTES];
        let notice = model_gap_notice(&info, ModelGap::NoTensors, b"hello", None, &mut out);
        assert_eq!(
            notice,
            b"Model file names no model, declares gemma2, tokenizer model undeclared, quantisation type undeclared, tensors uncounted, embedding length 64, over 2 blocks, vocabulary 290 tokens, and holds no tensors; the prompt's 5 bytes were not answered."
        );
    }

    #[test]
    fn test_model_gap_notice_reports_a_declaration_beyond_the_engine() {
        let info = declared(b"gemma2", 2304, 26, 256_000);
        let mut out = [0u8; NOTICE_WINDOW_BYTES];
        let notice = model_gap_notice(
            &info,
            ModelGap::Declaration("<arch>.embedding_length", Some(2304), 256),
            b"hi",
            None,
            &mut out,
        );
        assert_eq!(
            notice,
            b"Model file names no model, declares gemma2, tokenizer model undeclared, quantisation type undeclared, tensors uncounted, embedding length 2304, and states <arch>.embedding_length as 2304 against the engine's bound of 256; the prompt's 2 bytes were not answered."
        );
    }

    #[test]
    fn test_model_gap_notice_names_the_key_a_file_omitted() {
        let mut out = [0u8; NOTICE_WINDOW_BYTES];
        let notice = model_gap_notice(
            &gguf::GgufModelInfo::empty(),
            ModelGap::Declaration("<arch>.block_count", None, 0),
            b"",
            None,
            &mut out,
        );
        assert_eq!(
            notice,
            b"Model file names no model, states no architecture, tokenizer model undeclared, quantisation type undeclared, tensors uncounted, embedding length undeclared, and states no <arch>.block_count; the prompt's 0 bytes were not answered."
        );
    }

    /// The one size limit the engine carries now is a byte budget, so the refusal
    /// has to carry three byte counts: what the run would have taken, the budget it
    /// was refused against, and how far over it is. "Unsupported architecture"
    /// names none of them, and a person cannot choose a smaller model from that.
    #[test]
    fn test_the_scratch_refusal_names_the_budget_and_the_overage() {
        let info = declared(b"gemma2", 3072, 48, 256_000);
        let mut out = [0u8; NOTICE_WINDOW_BYTES];
        let notice = model_gap_notice(
            &info,
            ModelGap::Scratch(437_421_056, 125_829_120),
            b"hi",
            None,
            &mut out,
        );
        assert_eq!(
            notice,
            b"Model file names no model, declares gemma2, tokenizer model undeclared, quantisation type undeclared, tensors uncounted, embedding length 3072, whose run needs 437421056 scratch bytes against the 125829120 byte budget, over by 311591936 bytes; the prompt's 2 bytes were not answered."
        );
    }

    /// The budget and the mapping are two different answers: one says the device
    /// has no room for this model, the other says it could not be handed out right
    /// now. Reporting the second as the first would send someone looking for a
    /// smaller file when the machine is what is full.
    #[test]
    fn test_the_budget_refusal_names_the_memory_the_device_would_not_map() {
        let mut out = [0u8; NOTICE_WINDOW_BYTES];
        let notice = model_gap_notice(
            &gguf::GgufModelInfo::empty(),
            ModelGap::ScratchUnavailable,
            b"",
            None,
            &mut out,
        );
        assert_eq!(
            notice,
            b"Model file names no model, states no architecture, tokenizer model undeclared, quantisation type undeclared, tensors uncounted, embedding length undeclared, whose scratch the byte budget prices as fitting but the device would not map; the prompt's 0 bytes were not answered."
        );
    }

    /// A tokenizer walk whose vocabulary sits past the reader's load cap and whose
    /// template the walk held -- the shape a real Gemma file leaves.
    fn walked_vocab_and_template() -> gguf::GgufTokenizerInfo {
        let mut tok = gguf::GgufTokenizerInfo::empty();
        tok.vocab = gguf::VocabReading::Counted { elements: 256_000 };
        tok.bos_token_id = Some(2);
        tok.eos_token_id = Some(1);
        tok.pad_token_id = Some(0);
        tok.add_bos_token = Some(true);
        tok.pre[..5].copy_from_slice(b"gemma");
        tok.pre_reading = gguf::StringReading::Read(5);
        let template = b"<start_of_turn>user\n{prompt}";
        tok.chat_template[..template.len()].copy_from_slice(template);
        tok.template_reading = gguf::StringReading::Read(template.len());
        tok
    }

    #[test]
    fn test_the_notice_carries_the_counted_vocabulary_and_the_template_it_read() {
        let info = declared(b"gemma2", 64, 2, 256_000);
        let mut out = [0u8; NOTICE_WINDOW_BYTES];
        let notice = model_gap_notice(
            &info,
            ModelGap::Configured,
            b"hello",
            Some(&walked_vocab_and_template()),
            &mut out,
        );
        assert_eq!(
            notice,
            b"Model file names no model, declares gemma2, tokenizer model undeclared, quantisation type undeclared, tensors uncounted, embedding length 64, over 2 blocks, vocabulary 256000 tokens, none of whose tensors this reply reads, vocabulary counted not loaded, template 28 bytes from file, bos 2 eos 1 pad 0, add-bos 1, pre gemma; the prompt's 5 bytes were not answered."
        );
    }

    /// WHY this is its own case: the platform has a built-in template, and a screen
    /// that showed a formatted prompt could not tell the person whether the model's
    /// own formatting or the platform's default ran. The answer names the default.
    #[test]
    fn test_the_notice_names_the_built_in_default_when_the_file_declared_no_tokenizer() {
        let mut info = declared(b"gemma2", 64, 2, 290);
        info.vocab_size = None;
        let mut out = [0u8; NOTICE_WINDOW_BYTES];
        let notice = model_gap_notice(
            &info,
            ModelGap::NoTensors,
            b"hello",
            Some(&gguf::GgufTokenizerInfo::empty()),
            &mut out,
        );
        assert_eq!(
            notice,
            b"Model file names no model, declares gemma2, tokenizer model undeclared, quantisation type undeclared, tensors uncounted, embedding length 64, over 2 blocks, vocabulary undeclared, and holds no tensors, tokenizer absent, built-in template in use; the prompt's 5 bytes were not answered."
        );
    }

    #[test]
    fn test_the_notice_reports_a_refused_template_by_the_length_the_file_stated() {
        let mut tok = gguf::GgufTokenizerInfo::empty();
        tok.vocab = gguf::VocabReading::Counted { elements: 256_000 };
        tok.template_reading = gguf::StringReading::RefusedTooLong(4_096);
        let mut info = declared(b"gemma2", 64, 2, 256_000);
        info.intermediate_dim = Some(128);
        info.num_heads = Some(4);
        info.head_dim = Some(16);
        let mut out = [0u8; NOTICE_WINDOW_BYTES];
        let notice = model_gap_notice(
            &info,
            ModelGap::Configured,
            b"",
            Some(&tok),
            &mut out,
        );
        assert_eq!(
            notice,
            b"Model file names no model, declares gemma2, tokenizer model undeclared, quantisation type undeclared, tensors uncounted, embedding length 64, over 2 blocks, vocabulary 256000 tokens, none of whose tensors this reply reads, vocabulary counted not loaded, template 4096 bytes refused, no token ids; the prompt's 0 bytes were not answered."
        );
        // A refused template is not an empty one: the engine runs the default, and
        // the walk keeps the length the file gave.
        assert_eq!(
            tok.active_chat_template().1,
            gguf::TemplateSource::BuiltInDefault
        );
    }

    /// The widest model file the reader can hand to a notice: every string at the
    /// length `gguf` caps it to, and every number at the most digits it holds.
    ///
    /// WHY the caps and not the fixture's short names: the identity clause quotes
    /// the bytes the file wrote, so the sentence's worst case is set by how long a
    /// name a file is allowed to state -- not by the six characters `gemma2` takes.
    fn widest_file() -> gguf::GgufModelInfo {
        let mut info = gguf::GgufModelInfo::empty();
        info.name[..].copy_from_slice(&[b'n'; gguf::MAX_MODEL_NAME_LEN]);
        info.name_reading = gguf::StringReading::Read(gguf::MAX_MODEL_NAME_LEN);
        info.architecture[..].copy_from_slice(&[b'a'; gguf::MAX_ARCH_NAME_LEN]);
        info.architecture_reading = gguf::StringReading::Read(gguf::MAX_ARCH_NAME_LEN);
        info.tokenizer_model[..].copy_from_slice(&[b't'; gguf::MAX_MODEL_NAME_LEN]);
        info.tokenizer_model_reading = gguf::StringReading::Read(gguf::MAX_MODEL_NAME_LEN);
        info.file_type = Some(u32::MAX);
        info.quantization_version = Some(u32::MAX);
        info.tensor_count = Some(u64::MAX);
        info.hidden_dim = Some(u32::MAX);
        info.num_layers = Some(u32::MAX);
        info.vocab_size = Some(u32::MAX);
        info.kv_pair_count = Some(12);
        info.pairs_walked = 12;
        info
    }

    /// The widest tokenizer walk: a counted vocabulary over the load cap, a
    /// template refused at the most bytes a length can name, all three ids, the
    /// flag, a pre-name at its cap and a truncation on the longest key the walk
    /// holds.
    fn widest_walk() -> gguf::GgufTokenizerInfo {
        let mut tok = gguf::GgufTokenizerInfo::empty();
        tok.vocab = gguf::VocabReading::Counted { elements: u32::MAX };
        tok.bos_token_id = Some(u32::MAX);
        tok.eos_token_id = Some(u32::MAX);
        tok.pad_token_id = Some(u32::MAX);
        tok.add_bos_token = Some(true);
        tok.pre[..].copy_from_slice(&[b'p'; gguf::MAX_TOKENIZER_PRE_LEN]);
        tok.pre_reading = gguf::StringReading::Read(gguf::MAX_TOKENIZER_PRE_LEN);
        tok.template_reading = gguf::StringReading::RefusedTooLong(u64::MAX);
        tok.truncated_in = Some(b"tokenizer.ggml.padding_token_id");
        tok
    }

    /// WHY the worst case is measured and not assumed: `Notice` stops at the end
    /// of its window without complaining, and a notice cut mid-sentence is a
    /// sentence that no longer says what the file said. Every arm the dispatch
    /// site can take is written here at its widest, into the window that site
    /// hands it, because the arm a fixture happens to exercise is not the arm a
    /// real file lands on.
    #[test]
    fn test_the_longest_notice_still_fits_the_window_it_is_written_in() {
        let info = widest_file();
        let tok = widest_walk();
        let widest_key: &'static str = "<arch>.attention.head_count";

        // The prompt is the one number this measurement leaves short: the fixture
        // hands an empty one, so its count writes a single digit where a `u32`'s
        // longest answer would write ten.
        const PROMPT_DIGIT_SLACK: usize = 10;

        let measure = |label: &str, gap: ModelGap, quoted: Option<&gguf::GgufTokenizerInfo>| {
            let mut out = [0u8; NOTICE_WINDOW_BYTES];
            let notice = model_gap_notice(&info, gap, b"", quoted, &mut out);
            let text = core::str::from_utf8(notice).unwrap_or("<unprintable>");
            assert!(
                notice.len() + PROMPT_DIGIT_SLACK <= NOTICE_WINDOW_BYTES,
                "the {label} would not survive the {NOTICE_WINDOW_BYTES}-byte window it is \
                 written in ({} bytes before the prompt's own digits): {text}",
                notice.len(),
            );
            assert!(
                text.ends_with("bytes were not answered."),
                "the {label} did not reach the end of its sentence: {text}"
            );
            notice.len()
        };

        let scratch = measure(
            "scratch refusal",
            ModelGap::Scratch(usize::MAX, inference::SCRATCH_BYTE_BUDGET),
            Some(&tok),
        );
        let configured = measure("configured tensors", ModelGap::Configured, Some(&tok));
        let empty_file = measure("empty file", ModelGap::NoTensors, Some(&tok));
        let unmappable = measure("unmappable scratch", ModelGap::ScratchUnavailable, Some(&tok));
        let over_bound = measure(
            "declaration over the bound",
            ModelGap::Declaration(widest_key, Some(u32::MAX), usize::MAX),
            Some(&tok),
        );
        let omitted = measure(
            "omitted declaration",
            ModelGap::Declaration(widest_key, None, 0),
            None,
        );

        // WHY the widest sentence is also checked for its fields: a guard that only
        // measures a length goes quiet the day its fixture stops filling them, and
        // the window would then be sized by a sentence no file can produce.
        use alloc::string::ToString;
        let mut widest_out = [0u8; NOTICE_WINDOW_BYTES];
        let widest = model_gap_notice(
            &info,
            ModelGap::Scratch(usize::MAX, inference::SCRATCH_BYTE_BUDGET),
            b"",
            Some(&tok),
            &mut widest_out,
        );
        let widest_text = core::str::from_utf8(widest).unwrap_or("<unprintable>");
        let quoted_name = " named ".to_string() + &"n".repeat(gguf::MAX_MODEL_NAME_LEN);
        let quoted_arch = ", declares ".to_string() + &"a".repeat(gguf::MAX_ARCH_NAME_LEN);
        assert!(
            widest_text.contains(&quoted_name),
            "the name the file stated is not quoted at the cap the reader holds: {widest_text}"
        );
        assert!(
            widest_text.contains(&quoted_arch),
            "the architecture the file stated is not quoted at the cap the reader holds: {widest_text}"
        );

        // WHY the arm is named rather than the largest length taken: the window's
        // doc says the scratch refusal is the sentence it is sized for. If another
        // arm ever grows past it, that sentence is what stops being true, and this
        // is where it gets said.
        assert!(
            scratch >= configured
                && scratch >= empty_file
                && scratch >= unmappable
                && scratch >= over_bound
                && scratch >= omitted,
            "the scratch refusal is no longer the widest arm the window is sized for: \
             scratch {scratch}, configured {configured}, empty {empty_file}, unmappable \
             {unmappable}, over bound {over_bound}, omitted {omitted}"
        );
    }

    /// The whole loader refusal the notice builder produces for one error.
    ///
    /// WHY a helper: three of the pins below run against the same real sentence the
    /// device sends, and a length taken from a fixture that drifted would let a
    /// shortened notice pass a guard meant to refuse it.
    fn a_loader_refusal_notice() -> alloc::vec::Vec<u8> {
        let mut out = [0u8; NOTICE_WINDOW_BYTES];
        let (_status, notice) = file_embed_notice(
            &FileEmbedError::Load(weights::LoadError::ShortRead(4096, 816, 512)),
            &mut out,
        );
        notice.to_vec()
    }

    /// The defect this guards: the notice builder writes a sentence of well past
    /// forty bytes, and the inline mailbox route (a 64-byte payload with a 24-byte
    /// reply header ahead of it) delivers forty and drops the tail without a word.
    /// The answer channel keeps the whole sentence, so a long refusal is handed to
    /// the drain and every byte arrives. This test reassembles the bytes a reader
    /// recovers from the channel drain and refuses anything but the notice whole.
    #[test]
    fn the_drain_delivers_a_whole_loader_refusal_the_mailbox_would_cut() {
        let notice = a_loader_refusal_notice();

        // The notice must be longer than what the mailbox keeps, or there is no tail
        // to lose and the whole guard is idle. Pinning this is also the guard against
        // the wrong fix -- shortening the refusal to forty bytes to make it fit.
        assert!(
            notice.len() > MAILBOX_NOTICE_ROOM,
            "the loader refusal is now only {} bytes, at or under the {}-byte room a mailbox \
             keeps, so it no longer exercises the tail the channel carries",
            notice.len(),
            MAILBOX_NOTICE_ROOM,
        );
        assert_eq!(
            MAILBOX_NOTICE_ROOM,
            40,
            "the mailbox payload is 64 bytes and the reply header 24, so an inline notice has \
             40 bytes of room -- if this bound moved, the truncation arithmetic below is stale"
        );

        // The reader's drain: hand the notice to slots of the channel's width and
        // reassemble exactly what the transport accepted, the way the app reads the
        // answer pipe slot by slot.
        let mut reassembled = alloc::vec::Vec::new();
        let streamed =
            stream_in_slots(&notice, std::ai::ANSWER_SLOT_BYTES, |chunk| {
                reassembled.extend_from_slice(chunk);
                true
            });

        assert_eq!(
            streamed,
            notice.len(),
            "the drain handed {} of the notice's {} bytes to the channel",
            streamed,
            notice.len(),
        );
        assert_eq!(
            reassembled, notice,
            "the bytes a reader reassembles from the channel are not the whole notice"
        );

        // And the shape of the bug, stated as a number: an inline send would have
        // reached this screen with only the first forty bytes and no sign of a cut.
        assert_eq!(
            notice.len().min(MAILBOX_NOTICE_ROOM),
            MAILBOX_NOTICE_ROOM,
            "an inline delivery is supposed to lose the tail of a notice this long"
        );
        assert!(
            notice.len() > MAILBOX_NOTICE_ROOM,
            "a whole notice is longer than what an inline delivery keeps"
        );
    }

    /// Every notice the service can build fits one channel slot, so the drain never
    /// strands a reader that holds a single slot and the bound the fix relies on is
    /// provably reachable. WHY the arithmetic is written down rather than assumed:
    /// the answer channel's slot and the service's notice window are two constants in
    /// two files, and if the window ever grew past the slot the reader would need a
    /// multi-slot drain it may not run -- so the raise is only safe while this holds.
    #[test]
    fn the_notice_window_fits_one_channel_slot() {
        assert!(
            NOTICE_WINDOW_BYTES <= std::ai::ANSWER_SLOT_BYTES,
            "the {NOTICE_WINDOW_BYTES}-byte notice window no longer fits the {}-byte channel \
             slot: a refusal this service writes could span two slots and a reader holding one \
             would get only the head",
            std::ai::ANSWER_SLOT_BYTES,
        );
    }

    /// A slot the transport refuses is a shortfall the notice reports, not a silent
    /// cut: `stream_in_slots` returns the bytes actually accepted and stops, so the
    /// `streamed_len` the notice carries is short and the reader can say so. This is
    /// the "existing bound enforced as a refusal rather than a silent cut" the drain
    /// exists for. The fixture uses a slot width under a synthetic message so the
    /// shortfall needs more than one slot and is a real decision, not an artifact.
    #[test]
    fn a_refused_slot_reports_a_shortfall_not_a_silent_cut() {
        let message: alloc::vec::Vec<u8> = (0..300u32).map(|n| (n % 251) as u8).collect();
        const SLOT: usize = 100;

        // A transport that accepts two slots and refuses the third: the drain must
        // hand back 200 and not claim the whole 300.
        let mut accepted = alloc::vec::Vec::new();
        let mut slots = 0usize;
        let streamed = stream_in_slots(&message, SLOT, |chunk| {
            if slots >= 2 {
                return false;
            }
            slots += 1;
            accepted.extend_from_slice(chunk);
            true
        });

        assert_eq!(
            streamed, 200,
            "a transport that refused the third slot was counted as though it took the whole \
             message ({streamed} of 300)"
        );
        assert_eq!(
            accepted, message[..200],
            "the bytes a short drain handed over are not the message's head"
        );
        assert_ne!(
            streamed,
            message.len(),
            "a refused slot was reported as a whole answer"
        );
    }
    /// WHY this exists next to the widest-fixture guard: that guard sizes the window
    /// against what the reader *can* report, and nothing in it proves the identity
    /// clause quotes a file that really exists. A real Gemma leaves its vocabulary
    /// partway through the metadata, so the walk stops with some fields read and some
    /// not -- and only the file itself says which sentence the device actually sends.
    ///
    /// WHY it is gated on an environment variable: the file is 333 MB and is not in
    /// the repository, so its host path arrives in `INTEROS_REAL_GGUF_PATH`. Without
    /// that variable the test prints what it did not check, which is the honest
    /// alternative to a green test that opened nothing.
    #[test]
    fn test_the_notice_for_the_file_this_host_holds_quotes_that_file() {
        extern crate std as real_file;
        use real_file::io::Read;

        let named = real_file::env::var("INTEROS_REAL_GGUF_PATH").ok();
        let Some(path) = named.or_else(crate::real_model_paths::embedding_artifact) else {
            panic!(
                "NOT VERIFIED against a real model file: INTEROS_REAL_GGUF_PATH is unset and no \
                 published artifact is present under models/ or target/verify/models. \
                 Verifying identity clause against installed model requires the model file."
            );
        };
        // The same window the engine's own real-file test reads: enough for every key
        // before the vocabulary, and the walk stops there by design.
        const WINDOW: usize = 64 * 1024;
        let mut bytes = real_file::vec![0u8; WINDOW];
        let mut file = real_file::fs::File::open(&path)
            .unwrap_or_else(|error| panic!("the real file at {path} could not be opened: {error}"));
        let mut filled = 0usize;
        while filled < WINDOW {
            match file.read(&mut bytes[filled..]) {
                Ok(0) => break,
                Ok(got) => filled += got,
                Err(error) => panic!("the real file at {path} could not be read: {error}"),
            }
        }
        let head = &bytes[..filled];

        let mut stream = gguf::GgufStream::from_slice(head);
        let info = gguf::read_model_info_stream(&mut stream)
            .unwrap_or_else(|error| panic!("the real file at {path} did not parse: {error:?}"));
        let prompt = b"Summarize my notifications";
        let mut out = [0u8; NOTICE_WINDOW_BYTES];
        let notice = model_gap_notice(&info, ModelGap::Configured, prompt, None, &mut out);
        let text = core::str::from_utf8(notice).unwrap_or("<not utf-8>");
        real_file::println!("REAL FILE {path} answered without the tokenizer walk:");
        real_file::println!("  {} bytes: {text}", notice.len());

        assert!(
            notice.len() <= NOTICE_WINDOW_BYTES,
            "the real file's sentence is {} bytes, over the window it is written into",
            notice.len()
        );
        assert!(
            text.ends_with("bytes were not answered."),
            "the real file's sentence was cut before its ending: {text}"
        );
        assert!(
            text.contains(" declares gemma-embedding"),
            "the real file's own architecture is not quoted: {text}"
        );
        assert!(
            !text.contains("names no model"),
            "the real file states a name, and the notice said it declared none: {text}"
        );
        assert!(
            text.contains("none of whose tensors this reply reads"),
            "the sentence this file triggers no longer says what the reply skipped: \
             {text}"
        );

        // WHY the loader runs on this path too: the clause above was narrowed from a
        // claim about the engine ("whose tensors the engine does not read") to a claim
        // about the reply, and the only thing that licenses that narrowing is this
        // file's own bytes going into the graph. So the file that triggers the sentence
        // is handed to the loader here, and one block of it is read -- the long
        // measurement, over all 24 blocks and two prompts, is
        // `weights::tests::test_the_installed_file_is_read_block_by_block_and_run`.
        let (table, _head, _walked) = weights::tests::walk_the_installed_table(&path)
            .unwrap_or_else(|why| panic!("the descriptor table of {path} never walked: {why}"));
        let mut reader = weights::WeightReader::new(
            table,
            weights::tests::HostFileSource {
                file: real_file::fs::File::open(&path)
                    .unwrap_or_else(|error| panic!("the real file at {path} could not be opened: {error}")),
            },
        );
        let block = reader
            .load_block(0)
            .unwrap_or_else(|error| panic!("block 0 of {path} did not load: {error:?}"));
        real_file::println!(
            "  the same file, loaded: {} tensors and {} bytes of block 0 are in the \
             graph's shapes, so the sentence above may not claim the engine reads none \
             of them (it claims only that this reply does)",
            block.tensors_read,
            block.bytes_read,
        );
        assert_eq!(
            block.tensors_read, 13,
            "the notice's file did not hand the loader a whole block"
        );
        assert!(
            block.bytes_read > 0,
            "the loader read a block of {} bytes from the file the notice names",
            block.bytes_read
        );
    }

    /// A run that stops on a tensor has to say which tensor and which numbers,
    /// and it has to say it in the reader's own vocabulary: "the weights could
    /// not be read" is one sentence for a file that declares a dtype this
    /// engine has no layout for, a truncated install and a heap that refused
    /// the scratch, and the three need three different repairs.
    #[test]
    fn test_the_generation_refusal_names_the_fact_that_stopped_the_run() {
        let mut out = [0u8; NOTICE_WINDOW_BYTES];
        let (status, notice) = generation_load_notice(
            &weights::LoadError::MixedBlockDtype("ffn_down.weight", 2, 35),
            &mut out,
        );
        assert_eq!(status, std::ai::STATUS_UNSUPPORTED);
        let text = core::str::from_utf8(notice).expect("the notice is text");
        assert!(text.contains("ffn_down.weight"), "{text}");
        assert!(text.contains("quantisations 2 and 35"), "{text}");
    }

    /// The same for the run that stops because the device could not hold the
    /// work: both numbers are the decision the reader has to make, and the
    /// status has to say the device was short rather than the file being
    /// wrong.
    #[test]
    fn test_the_generation_refusal_reports_the_scratch_budget_it_was_refused_against() {
        let mut out = [0u8; NOTICE_WINDOW_BYTES];
        let (status, notice) = generation_load_notice(
            &weights::LoadError::Graph(InferenceError::ScratchTooLarge(4096, 1024)),
            &mut out,
        );
        assert_eq!(status, std::ai::STATUS_UNAVAILABLE);
        let text = core::str::from_utf8(notice).expect("the notice is text");
        assert!(text.contains("4096"), "{text}");
        assert!(text.contains("1024"), "{text}");
    }

    /// The refusal of a file that does not hold the tensor the graph needs has
    /// to name that tensor: a reader who is told only "unsupported" cannot
    /// tell a missing tensor from a dtype this build has no layout for.
    #[test]
    fn test_the_generation_refusal_names_a_tensor_the_file_does_not_hold() {
        let mut out = [0u8; NOTICE_WINDOW_BYTES];
        let (status, notice) = generation_load_notice(
            &weights::LoadError::TensorAbsent("attn_v.weight", Some(15)),
            &mut out,
        );
        assert_eq!(status, std::ai::STATUS_UNSUPPORTED);
        let text = core::str::from_utf8(notice).expect("the notice is text");
        assert!(text.contains("attn_v.weight"), "{text}");
    }

    #[test]
    fn test_install_notice_calls_only_a_published_artifact_installed() {
        let mut out = [0u8; 256];
        let (status, notice) =
            install_notice(InstallOutcome::Installed(4096), gguf::PATH_LOCAL_MODEL_DATA.as_bytes(), &mut out);
        assert_eq!(status, std::ai::STATUS_SUCCESS);
        assert_eq!(
            notice,
            b"Model file published and trusted: 4096 bytes at /data/models/local_model.gguf."
        );

        let mut out = [0u8; 256];
        let (status, notice) = install_notice(
            InstallOutcome::PublicationIncomplete,
            gguf::PATH_LOCAL_MODEL_DATA.as_bytes(),
            &mut out,
        );
        assert_ne!(status, std::ai::STATUS_SUCCESS);
        assert_eq!(
            notice,
            b"Install did not reach the device: the local model slot did not receive a complete kernel publication."
        );
        assert!(!notice.starts_with(b"Model file published"), "a partial copy is not a publication");

        let mut out = [0u8; 256];
        let (status, notice) = install_notice(
            InstallOutcome::Absent(4096),
            gguf::PATH_LOCAL_MODEL_DATA.as_bytes(),
            &mut out,
        );
        assert_ne!(status, std::ai::STATUS_SUCCESS);
        assert_eq!(
            notice,
            b"Install did not reach the device: no model publication of the 4096 source bytes was observed."
        );
    }

    #[test]
    fn test_install_notice_refuses_an_unbound_publication() {
        let mut out = [0u8; 256];
        let (status, notice) = install_notice(
            InstallOutcome::AdoptionRefused,
            gguf::PATH_LOCAL_MODEL_DATA.as_bytes(),
            &mut out,
        );
        assert_ne!(status, std::ai::STATUS_SUCCESS);
        assert_eq!(
            notice,
            b"Install did not reach the device: the published model could not be bound to the trust decision."
        );
    }

    #[test]
    fn test_install_notice_reports_what_was_never_asked_for() {
        let mut out = [0u8; 256];
        let (status, notice) = install_notice(
            InstallOutcome::NothingToInstall,
            gguf::PATH_LOCAL_MODEL_DATA.as_bytes(),
            &mut out,
        );
        assert_eq!(status, std::ai::STATUS_UNAVAILABLE);
        assert_eq!(
            notice,
            b"Nothing to install: no model is published, and the download and incoming folders hold no readable .gguf."
        );

        let mut out = [0u8; 256];
        let (status, notice) = install_notice(
            InstallOutcome::RequestRefused,
            gguf::PATH_LOCAL_MODEL_DATA.as_bytes(),
            &mut out,
        );
        assert_eq!(status, std::ai::STATUS_ERROR);
        assert_eq!(
            notice,
            b"Install refused: the storage service would not take the request."
        );
    }

    /// WHY this is tested on its own: a model file is larger than a `u32` can
    /// count, and an install that reported `4_294_967_296` as `0` would tell the
    /// person the device received nothing when it received everything.
    #[test]
    fn test_install_notice_counts_bytes_past_a_u32() {
        let mut out = [0u8; 256];
        let (_, notice) = install_notice(
            InstallOutcome::Installed(5_000_000_000),
            gguf::PATH_LOCAL_MODEL_DATA.as_bytes(),
            &mut out,
        );
        assert_eq!(
            notice,
            b"Model file published and trusted: 5000000000 bytes at /data/models/local_model.gguf."
        );
    }

    /// WHY this is tested on its own: the request can adopt the generative model
    /// the device already publishes instead of moving a file into the local
    /// slot, and the sentence then has to name the path that decision covers. A
    /// sentence that still recited the local slot would report a trust decision
    /// about a file the request never touched.
    #[test]
    fn test_install_notice_names_the_path_the_decision_covers() {
        let mut out = [0u8; 256];
        let (status, notice) = install_notice(
            InstallOutcome::Installed(521_536),
            gguf::PATH_GEMMA4_MOBILE_LITE_DATA.as_bytes(),
            &mut out,
        );
        assert_eq!(status, std::ai::STATUS_SUCCESS);
        assert_eq!(
            notice,
            b"Model file published and trusted: 521536 bytes at /data/models/gemma4-mobile-lite.gguf."
        );
    }

    // -----------------------------------------------------------------------
    // The embedding arm's branch selection, proved from its inputs.
    //
    // WHY these are the tests and not a run of the engine: the branch is chosen
    // before a byte of any file is read, so the decision is host-provable, while
    // the run it selects goes through `fs_open`/`fs_read_at` -- guest syscalls the
    // host suite cannot drive, exactly as `weights.rs` says of `ModelFileDescriptor`.
    // Nothing below mocks the loader: each case feeds the arm the same triple it
    // reads from the wire and the probe, and asserts which branch answers.
    // -----------------------------------------------------------------------

    fn probed_embedding_models() -> gguf::ProbedModels {
        gguf::ProbedModels {
            embedding: Some((
                gguf::GgufHeader {
                    magic: gguf::GGUF_MAGIC,
                    version: 3,
                    tensor_count: 316,
                    kv_count: 40,
                },
                gguf::PATH_EMBEDDING_MODEL_DATA,
            )),
            generative: None,
        }
    }

    /// Every input combination, in a table rather than in prose.
    #[test]
    fn test_the_embedding_branch_is_chosen_from_the_inputs() {
        use {EmbeddingGap::*, EmbeddingPlan::*};
        let cases: [(bool, Option<usize>, bool, EmbeddingPlan); 8] = [
            // Weights plus caller-owned ids: the file runs, flag or no flag.
            (true, Some(3), false, RunInstalledFile),
            (true, Some(3), true, RunInstalledFile),
            // Weights, but text and a demand for neural: refuse, and name the
            // vocabulary gap. This is the case the lexical projection used to
            // answer with `STATUS_SUCCESS`.
            (true, None, true, Refuse(NoVocabTokenizer)),
            // Weights and text, nothing demanded: the baseline, labelled.
            (true, None, false, LexicalBaseline),
            // No file. Ids cannot run against nothing.
            (false, Some(3), true, Refuse(NoWeights)),
            (false, None, true, Refuse(NoWeights)),
            (false, Some(3), false, LexicalBaseline),
            (false, None, false, LexicalBaseline),
        ];
        for (weights, ids, strict, expected) in cases {
            assert_eq!(
                plan_embedding_run(weights, ids, strict),
                expected,
                "weights={weights} ids={ids:?} strict={strict}"
            );
        }
    }

    /// The fold, in a table: what the mapping proved is the only thing that may
    /// move a plan, and it moves each plan exactly as far as that caller demanded.
    ///
    /// WHY pinned here rather than only at the arm: on the host no model file can be
    /// opened, so the arm can only ever show a mapping that failed. Both directions
    /// of the mistake are asserted -- a plan that would run on ids the table never
    /// produced, and a labelled baseline taken away from a caller that never asked
    /// for weights.
    #[test]
    fn test_the_fold_only_ever_moves_a_plan_as_far_as_the_mapping_proved() {
        use {EmbeddingGap::*, EmbeddingPlan::*, TextIds::*};
        fn mapped() -> TextIds {
            let mut ids = [0u32; EMBED_TOKEN_IDS_MAX];
            ids[0] = 2;
            ids[1] = 4;
            Encoded { ids: TokenIds { ids, len: 2 } }
        }
        let failures = [
            (
                TooManyIds { needed: EMBED_TOKEN_IDS_MAX + 8, bound: EMBED_TOKEN_IDS_MAX },
                "a segmentation past the bound",
            ),
            (
                Refused(tokenizer::TokenizerError::NoVocabulary),
                "a table the file refused to yield",
            ),
            (NotAttempted, "a mapping nobody attempted"),
        ];

        // The file's own ids turn both text callers into a run: the one content with
        // a projection, and the one that demanded weights and was refused only
        // because the mapping used to be invented.
        assert_eq!(apply_file_vocabulary(LexicalBaseline, &mapped()), RunInstalledFile);
        assert_eq!(
            apply_file_vocabulary(Refuse(NoVocabTokenizer), &mapped()),
            RunInstalledFile,
            "ids this file's own vocabulary declared were refused anyway"
        );

        for (failure, name) in failures {
            // A caller who never demanded weights keeps the honest answer whatever
            // this file's table did.
            assert_eq!(
                apply_file_vocabulary(LexicalBaseline, &failure),
                LexicalBaseline,
                "{name} cost a non-strict caller its labelled baseline"
            );
            // The strict caller is refused, and by the refusal that actually stopped
            // the table rather than by the general gap the planner could only guess.
            let moved = apply_file_vocabulary(Refuse(NoVocabTokenizer), &failure);
            if !matches!(failure, NotAttempted) {
                assert_ne!(
                    moved,
                    Refuse(NoVocabTokenizer),
                    "the notice still blames a mapping that was attempted and failed: {name}"
                );
            } else {
                assert_eq!(moved, Refuse(NoVocabTokenizer), "{name} moved a refusal");
            }
        }

        // No mapping outcome conjures a file that was never found, and none demotes
        // a run the caller's own ids already earned.
        for plan in [Refuse(NoWeights), RunInstalledFile] {
            for (text, name) in [
                (mapped(), "ids the file's own vocabulary declared"),
                (
                    TooManyIds { needed: EMBED_TOKEN_IDS_MAX + 8, bound: EMBED_TOKEN_IDS_MAX },
                    "a segmentation past the bound",
                ),
            ] {
                assert_eq!(apply_file_vocabulary(plan, &text), plan, "{name} moved {plan:?}");
            }
        }
    }

    /// The defect this closes, stated as one assertion: a file on the device must
    /// not become a neural answer on its own.
    #[test]
    fn test_a_file_present_is_never_by_itself_a_neural_answer() {
        // The old search arm asked exactly this question and got the wrong answer.
        assert_eq!(
            plan_embedding_run(true, None, false),
            EmbeddingPlan::LexicalBaseline,
            "a probe that found a file now plans a run it has no ids for"
        );
        assert_ne!(
            plan_embedding_run(true, None, false),
            EmbeddingPlan::RunInstalledFile,
            "the plan runs a file from the file's existence"
        );
    }

    /// A token-id stream is read whole or refused whole -- never partly.
    #[test]
    fn test_a_token_id_stream_is_read_or_refused_whole() {
        let two = [1701u32, 4423];
        let bytes: alloc::vec::Vec<u8> = two
            .iter()
            .flat_map(|id| id.to_le_bytes())
            .collect();
        let ids = read_token_ids(&bytes).expect("two whole ids parse");
        assert_eq!(ids.len, 2);
        assert_eq!(ids.as_slice(), &two[..]);

        assert_eq!(read_token_ids(b"").map(|i| i.len), None, "no bytes are no ids");
        assert_eq!(
            read_token_ids(&[0u8, 0, 0]).map(|i| i.len),
            None,
            "a part of an id parsed as an id would run the wrong token"
        );
        let too_many = [0u8; (EMBED_TOKEN_IDS_MAX + 1) * 4];
        assert_eq!(
            read_token_ids(&too_many).map(|i| i.len),
            None,
            "a stream past the bound was accepted, so one request is unbounded work"
        );
        let at_the_bound = [0u8; EMBED_TOKEN_IDS_MAX * 4];
        assert_eq!(read_token_ids(&at_the_bound).map(|i| i.len), Some(EMBED_TOKEN_IDS_MAX));
    }

    /// The refusal that names the id-stream bound prints the bound this build
    /// enforces, and no figure written into the sentence.
    ///
    /// WHY the printed digits are read back: `IdStreamFull`'s `bound` reaches the
    /// notice from `tokenizer::encode`'s `BeyondBuffer { bound: out.len() }`, and the
    /// `out` that call is handed is the array `EMBED_TOKEN_IDS_MAX` sizes. That chain
    /// is the only reason a caller's refusal and the service's ceiling are one number,
    /// and every link of it is a place a literal could be typed instead -- a refusal
    /// quoting a bound the code does not apply is the same defect as a tensor reader
    /// advertising quantisations it cannot lay out. So the digits come out of the
    /// rendered notice and are compared with the constant that refuses the stream at
    /// the door, which is read from `read_token_ids` on the same turn.
    #[test]
    fn test_the_id_stream_refusal_prints_the_bound_the_service_enforces() {
        fn figure_after(notice: &[u8], lead: &[u8]) -> Option<usize> {
            let start = notice.windows(lead.len()).position(|w| w == lead)? + lead.len();
            let mut value = 0usize;
            let mut seen = false;
            for &byte in &notice[start..] {
                if byte.is_ascii_digit() {
                    value = value.saturating_mul(10) + (byte - b'0') as usize;
                    seen = true;
                } else if seen {
                    break;
                }
            }
            seen.then_some(value)
        }

        let needed = EMBED_TOKEN_IDS_MAX + 1;
        let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
        let (status, notice) =
            embedding_gap_notice(EmbeddingGap::IdStreamFull(needed, EMBED_TOKEN_IDS_MAX), &mut scratch);
        assert_eq!(status, STATUS_UNSUPPORTED, "an over-long id stream was called unavailable");
        let text = core::str::from_utf8(notice).expect("the refusal is text");

        assert_eq!(
            figure_after(notice, b"answers at most "),
            Some(EMBED_TOKEN_IDS_MAX),
            "the bound the caller is told is not the bound the array is sized by: {text}"
        );
        assert_eq!(
            figure_after(notice, b"segments the text into "),
            Some(needed),
            "the count the caller is told it exceeded is not the one that was refused: {text}"
        );

        // The same constant is the ceiling that refuses a stream at the door, so the
        // figure in the sentence and the read that produced the refusal cannot be two
        // different numbers while this test passes.
        assert_eq!(
            read_token_ids(&[0u8; EMBED_TOKEN_IDS_MAX * 4]).map(|ids| ids.len),
            Some(EMBED_TOKEN_IDS_MAX),
            "the arm no longer reads a stream of the length its notice promises"
        );
        assert_eq!(
            read_token_ids(&[0u8; (EMBED_TOKEN_IDS_MAX + 1) * 4]).map(|ids| ids.len),
            None,
            "a stream one past the printed bound was accepted, so the notice is a claim"
        );
    }

    #[test]
    fn test_64_token_stream_runs_and_oversize_refused_with_limit_named() {
        // 1. A 64-token stream runs.
        let mut tokens_64 = [0u8; 64 * 4];
        for i in 0..64 {
            let id = (i as u32) + 1;
            tokens_64[i * 4..(i + 1) * 4].copy_from_slice(&id.to_le_bytes());
        }
        let stream = read_token_ids(&tokens_64).expect("a 64-token stream runs within the raised bound");
        assert_eq!(stream.len, 64);
        assert_eq!(stream.as_slice().len(), 64);

        // 2. An oversize stream past the budget (e.g. EMBED_TOKEN_IDS_MAX + 1 = 513 tokens) is refused.
        let mut past_budget = [0u8; (EMBED_TOKEN_IDS_MAX + 1) * 4];
        for i in 0..=EMBED_TOKEN_IDS_MAX {
            let id = (i as u32) + 1;
            past_budget[i * 4..(i + 1) * 4].copy_from_slice(&id.to_le_bytes());
        }
        assert_eq!(
            read_token_ids(&past_budget).map(|s| s.len),
            None,
            "a past-budget stream must be refused"
        );

        // 3. The refusal message names the number.
        let needed = EMBED_TOKEN_IDS_MAX + 1;
        let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
        let (status, notice) =
            embedding_gap_notice(EmbeddingGap::IdStreamFull(needed, EMBED_TOKEN_IDS_MAX), &mut scratch);
        assert_eq!(status, STATUS_UNSUPPORTED);
        let notice_text = core::str::from_utf8(notice).expect("notice is valid utf8");
        let expected_bound = alloc::format!("answers at most {EMBED_TOKEN_IDS_MAX}");
        let expected_needed = alloc::format!("segments the text into {needed}");
        assert!(
            notice_text.contains(&expected_bound),
            "refusal must name the limit number: {notice_text}"
        );
        assert!(
            notice_text.contains(&expected_needed),
            "refusal must name the needed number: {notice_text}"
        );
    }

    /// The arm, end to end, with a file installed and a text query: the baseline
    /// still answers, and says it is the baseline.
    ///
    /// WHY through `handle_ipc_inference_query` and not the planner alone: the
    /// status is written where the vector is emitted. A planner that chooses right
    /// and an arm that still reports `0` is the exact bug that shipped.
    #[test]
    fn test_the_arm_answers_the_baseline_labelled_even_with_a_file_installed() {
        let mut tx_buf = [0u8; 1024];
        let models = probed_embedding_models();
        handle_ipc_inference_query(
            0,
            MSG_TYPE_EMBED,
            b"query: battery consumption profile",
            &models,
            &mut tx_buf,
        );
        let resp_hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        // WHY this is one of two statuses and not a literal: the baseline's vector
        // is 768 components and the inline mailbox carries forty payload bytes, so
        // the vector travels on the answer channel and the inline frame carries
        // the label only where a channel could be claimed. What this case pins --
        // that the projection is labelled rather than reported as `0` beside a
        // success -- holds in both arms, and neither arm is a success over an
        // answer it cannot back.
        assert!(
            resp.status == STATUS_BASELINE_LEXICAL || resp.status == STATUS_UNAVAILABLE,
            "the baseline must be labelled or explicitly refused: got {}",
            resp.status
        );
        if resp.status == STATUS_BASELINE_LEXICAL {
            assert_eq!(resp.output_dim, 768, "the baseline vector is still a real answer");
        }
        // WHY no vector is read out of `tx_buf`: the frame that used to carry one
        // was 792 bytes against a 64-byte mailbox, so the transport refused it and
        // the caller waited for a vector that never arrived. Reading it back here
        // was asserting the defect.
        assert!(!vector_fits_inline(768));
    }

    /// Strict neural, a file on the device, and text: the arm refuses and names
    /// what stopped the mapping instead of quietly answering.
    ///
    /// WHAT THE NOTICE SAYS NOW: on the host the probe's path cannot be opened, so
    /// the refusal is the file's own reader error rather than the older "no mapping
    /// exists from text to token ids" -- which was true only while the mapping was
    /// invented. A device that can read the file answers this request by running it,
    /// and `test_the_fold_only_ever_moves_a_plan_as_far_as_the_mapping_proved` is
    /// where that branch is pinned, because no host case can open a model.
    #[test]
    fn test_strict_neural_with_text_refuses_and_names_the_tokenizer_gap() {
        let mut tx_buf = [0u8; 1024];
        let models = probed_embedding_models();
        let payload = embedding_request_with(0x80, b"Summarize the battery report");
        handle_ipc_inference_query(0, MSG_TYPE_EMBED, &payload, &models, &mut tx_buf);

        let resp_hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(resp.status, STATUS_UNSUPPORTED);
        assert_ne!(resp.status, STATUS_BASELINE_LEXICAL, "it answered instead of refusing");
        let notice = &tx_buf[resp_hdr_len..resp_hdr_len + resp.output_dim as usize];
        // The sentence travels the answer channel in production; the frame the
        // host sees carries the cut marker. The sentence itself is pinned at
        // the builder, which is the same text the channel would carry.
        assert_eq!(notice, UNANSWERED_REASON_CUT);
        let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
        let (gap_status, sentence) = embedding_gap_notice(
            EmbeddingGap::VocabularyRefused(tokenizer::TokenizerError::NoVocabulary),
            &mut scratch,
        );
        assert_eq!(gap_status, STATUS_UNSUPPORTED);
        let sentence = core::str::from_utf8(sentence).expect("the refusal is text");
        assert!(
            sentence.contains("no vocabulary table"),
            "the refusal stopped naming the table it could not build: {sentence}"
        );
        assert!(
            sentence.contains("Drop the strict-neural flag"),
            "the refusal no longer names the two moves the caller has: {sentence}"
        );
    }

    /// Strict neural with no file: refused as unavailable, as it always was --
    /// this pins that the refactor kept the older refusal.
    #[test]
    fn test_strict_neural_with_no_file_is_refused_as_unavailable() {
        let mut tx_buf = [0u8; 1024];
        let empty = gguf::ProbedModels::empty();
        let payload = embedding_request_with(0x80, b"Summarize the battery report");
        handle_ipc_inference_query(0, MSG_TYPE_EMBED, &payload, &empty, &mut tx_buf);

        let resp_hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(resp.status, STATUS_UNAVAILABLE);
        let notice = &tx_buf[resp_hdr_len..resp_hdr_len + resp.output_dim as usize];
        assert_eq!(notice, UNANSWERED_REASON_CUT);
        let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
        let (gap_status, sentence) = embedding_gap_notice(EmbeddingGap::NoWeights, &mut scratch);
        assert_eq!(gap_status, STATUS_UNAVAILABLE);
        assert!(
            core::str::from_utf8(sentence).unwrap().contains("no weights file"),
            "the refusal does not name the missing weights file"
        );
    }

    /// One message is cut at sixty-four bytes by the transport -- `IPC_MAX_PAYLOAD`
    /// in the kernel's IPC module, which userspace does not read -- so a request
    /// whose prompt is longer than the forty input bytes that survive reaches this
    /// arm as a whole header plus a fragment, declaring a length the bytes do not
    /// match. The header is then not trusted, and what the arm has left is the
    /// payload's own first twenty-four bytes: `model_id`, `target_dim`, `input_len`,
    /// `flags`, `input_offset`, followed by part of the prompt.
    ///
    /// WHY that is worth a refusal and a status rather than an answer: on a device
    /// holding the model, the installed file's vocabulary segments those bytes with
    /// no complaint -- they are bytes -- and the run returns a real vector, which the
    /// arm files under `STATUS_SUCCESS` as this caller's embedding of a prompt that
    /// never arrived. A host without the file answers the same wrong bytes as the
    /// labelled baseline, which is honest about the arithmetic and still not an
    /// answer to the request that was sent. Neither is a reply anyone can act on, and
    /// the only thing that would help the caller is the two byte counts.
    #[test]
    fn test_a_prompt_cut_in_transit_is_refused_with_both_byte_counts() {
        const MAILBOX_CUT: usize = 64;
        let mut tx_buf = [0u8; 1024];
        let models = probed_embedding_models();
        let mut payload = embedding_request_with(0x00, &[b'x'; 300]);
        payload.truncate(MAILBOX_CUT);
        handle_ipc_inference_query(0, MSG_TYPE_EMBED, &payload, &models, &mut tx_buf);

        let resp_hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(
            resp.status,
            STATUS_UNSUPPORTED,
            "a request whose prompt did not arrive was answered anyway (status {})",
            resp.status
        );
        let notice = &tx_buf[resp_hdr_len..resp_hdr_len + resp.output_dim as usize];
        // The sentence is longer than the inline mailbox, so under the delivery
        // contract it travels the answer channel in production; the frame the
        // host sees carries the cut marker. The sentence itself is pinned at
        // the builder, which is the same text the channel would carry.
        assert_eq!(notice, UNANSWERED_REASON_CUT);
        let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
        let (gap_status, sentence) =
            embedding_gap_notice(EmbeddingGap::InputTruncated(300, 40), &mut scratch);
        assert_eq!(gap_status, STATUS_UNSUPPORTED);
        assert_eq!(
            sentence,
            b"Embedding refused: this request declares 300 input bytes and the transport \
              delivered 40. Nothing was answered from the piece that arrived: the bytes in \
              front of this service are the request's own header followed partway through \
              the prompt, and a vector made from them would be filed under a request the \
              device never received. Re-send with an input no longer than the bytes that \
              arrived."
        );
        assert_eq!(
            decide_reply_delivery(0, MSG_TYPE_EMBED, sentence.len()),
            ReplyDelivery::Channel {
                notice_type: MSG_TYPE_EMBED_CHUNK
            }
        );
    }

    /// The same cut under the token-id flag, where the harm is smaller and the lie
    /// is the same shape: the bytes that survive are ten and a half ids of a
    /// thirty-id stream, and a prefix of an id stream is a different sequence than
    /// the one sent. The request is refused before any of it is read as ids or as
    /// text, so no branch of the arm can be reached with a payload it did not get.
    #[test]
    fn test_a_token_id_stream_cut_in_transit_is_refused_before_it_is_read() {
        const MAILBOX_CUT: usize = 64;
        let mut tx_buf = [0u8; 1024];
        let models = probed_embedding_models();
        let ids: alloc::vec::Vec<u8> = (0..30u32)
            .map(|n| n + 100)
            .flat_map(|id| id.to_le_bytes())
            .collect();
        let mut payload = embedding_request_with(0x10, &ids);
        payload.truncate(MAILBOX_CUT);
        handle_ipc_inference_query(0, MSG_TYPE_EMBED, &payload, &models, &mut tx_buf);

        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(
            resp.status,
            STATUS_UNSUPPORTED,
            "a prefix of an id stream was read as the stream"
        );
    }

    /// The guard is a function of the payload and nothing else, and the direction it
    /// does NOT fire in matters as much as the one it does: a prompt delivered whole
    /// is not a cut prompt, and prose is not a header that lost its tail.
    #[test]
    fn test_the_cut_is_read_from_the_declaration_against_the_bytes() {
        const MAILBOX_CUT: usize = 64;

        // Declared exactly the room that a cut leaves, and delivered in full: the
        // last byte the caller counts is the last byte the arm has.
        let fits = embedding_request_with(0x00, &[b'y'; 40]);
        assert_eq!(fits.len(), MAILBOX_CUT);
        assert_eq!(declared_input_overrun(&fits), None, "a whole request was called a cut");

        // Shorter still, and long past the header but under it.
        assert_eq!(declared_input_overrun(&embedding_request_with(0x00, b"battery")), None);
        let long = embedding_request_with(0x00, &[b'z'; 600]);
        assert_eq!(
            declared_input_overrun(&long),
            None,
            "a prompt that arrives whole is not refused for its length"
        );

        // The two cut shapes, with both counts in input bytes rather than payload
        // bytes: the header is not something the caller sent as prompt.
        let mut cut = embedding_request_with(0x00, &[b'x'; 300]);
        cut.truncate(MAILBOX_CUT);
        assert_eq!(declared_input_overrun(&cut), Some((300, 40)));
        cut.truncate(core::mem::size_of::<std::ai::AiInferenceRequest>());
        assert_eq!(
            declared_input_overrun(&cut),
            Some((300, 0)),
            "a request that lost every input byte is the cuttest case there is"
        );

        // Prose is never a cut request, however long it is.
        assert_eq!(declared_input_overrun(b"query: battery consumption profile"), None);
        assert_eq!(
            declared_input_overrun(&[b'w'; 900]),
            None,
            "raw text was refused for a header it never sent"
        );

        // And a payload that fails the shape test is prose too, even when its
        // length clause would have failed: `model_id` 17 is outside the table, so
        // the arm's own parse never trusted these bytes as a request to begin with.
        let mut not_a_request = embedding_request_with(0x00, &[b'x'; 300]);
        not_a_request[0] = 17;
        not_a_request.truncate(MAILBOX_CUT);
        assert_eq!(declared_input_overrun(&not_a_request), None);
    }

    /// A strict-neural request that carries neither text nor token ids is an empty
    /// request, and the refusal has to name it as one.
    ///
    /// WHAT THE ARM SAID BEFORE: `this request carries text, not token ids`. With
    /// `input_len` zero and no input byte behind the header, that sentence describes
    /// a payload the caller never sent -- and the arm's own fallback then hands
    /// `query_text` the twenty-four header bytes, so a device holding the file could
    /// answer the request's own header as though it were the prompt. The host cannot
    /// see that second half (nothing opens the file here), which is why the guard is
    /// a decision of the payload alone, placed ahead of the id read and the mapping
    /// like `declared_input_overrun`, rather than a rewording of a branch the file's
    /// own answer can still overrule.
    ///
    /// WHY the baseline guidance had to change too: every other strict refusal here
    /// can point at dropping the flag, because the labelled lexical projection does
    /// answer a text request. An empty request has no query for the baseline to
    /// project either, so the honest sentence says the flag is not what is missing.
    #[test]
    fn test_a_strict_neural_request_with_nothing_in_it_is_named_empty() {
        let mut tx_buf = [0u8; 1024];
        let models = probed_embedding_models();
        let payload = embedding_request_with(0x80, b"");
        assert_eq!(
            payload.len(),
            core::mem::size_of::<std::ai::AiInferenceRequest>(),
            "an empty request is a header and nothing else"
        );
        handle_ipc_inference_query(0, MSG_TYPE_EMBED, &payload, &models, &mut tx_buf);

        let resp_hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(
            resp.status,
            STATUS_UNSUPPORTED,
            "an empty request was answered rather than refused (status {})",
            resp.status
        );
        assert_eq!(resp.latency_micros, 0, "a refusal timed a run that never happened");
        let notice = &tx_buf[resp_hdr_len..resp_hdr_len + resp.output_dim as usize];
        // The sentence travels the answer channel in production; the frame the
        // host sees carries the cut marker. The sentence itself is pinned at
        // the builder, which is the same text the channel would carry.
        assert_eq!(notice, UNANSWERED_REASON_CUT);
        let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
        let (gap_status, sentence) = embedding_gap_notice(EmbeddingGap::EmptyRequest, &mut scratch);
        assert_eq!(gap_status, STATUS_UNSUPPORTED);
        assert_eq!(
            sentence,
            b"Embedding refused: the strict-neural flag is set and this request carries \
              neither text nor token ids -- it declares no input and the transport delivered \
              none, so nothing reached this service for a model to run on. Dropping the flag \
              is not a way past it: the labelled lexical baseline has no query to project \
              either, and a vector out of an empty request would be this service answering a \
              question nobody asked. Send text, or a token-id stream."
        );
        let sentence_text = core::str::from_utf8(sentence).expect("the sentence is text");
        // The false claim, named as the thing that must not come back: this refusal
        // is reached from a request that carries nothing, so no sentence about what
        // it "carries" may assert text.
        assert!(
            !sentence_text.contains("carries text"),
            "an empty request was described as carrying text: {sentence_text}"
        );
    }

    /// Which requests the empty guard names, and which it leaves alone.
    ///
    /// WHY the directions matter as much as the fire: the guard refuses before the
    /// mapping, so a payload that only *looks* empty -- a non-strict request, which
    /// the labelled baseline still answers, or prose, which is a query whatever its
    /// header-shaped neighbour -- would lose an answer it was owed. And why the ids
    /// flag does not save an empty one: `read_token_ids` of zero bytes is no stream,
    /// so a strict request under that flag carries neither of the two things its
    /// refusal used to claim it carried.
    #[test]
    fn test_an_empty_strict_neural_request_is_read_from_the_payload_alone() {
        const HDR: usize = core::mem::size_of::<std::ai::AiInferenceRequest>();

        // The empty request, both flag shapes: strict, and no input byte declared
        // and none arrived.
        assert!(strict_neural_request_is_empty(&embedding_request_with(0x80, b"")));
        assert!(strict_neural_request_is_empty(&embedding_request_with(0x90, b"")));

        // Text, however short, is not empty.
        assert!(!strict_neural_request_is_empty(&embedding_request_with(0x80, b"x")));
        assert!(!strict_neural_request_is_empty(&embedding_request_with(0x80, b"battery")));

        // A prompt is not empty because the caller did not ask for strict weights.
        assert!(!strict_neural_request_is_empty(&embedding_request_with(0x00, b"")));

        // A stream of ids is not empty either, and neither is prose or a short
        // buffer: the guard fires only on a payload this arm's own parse would have
        // read as a request.
        assert!(!strict_neural_request_is_empty(&embedding_request_with(0x90, &[7u8; 4])));
        assert!(!strict_neural_request_is_empty(b"query: battery consumption profile"));
        assert!(!strict_neural_request_is_empty(&[0u8; HDR - 1]));

        // A header declaring no input with trailing bytes is not empty: those bytes
        // are what the parse takes as the query.
        let mut trailing = embedding_request_with(0x80, b"");
        trailing.extend_from_slice(b"leftover");
        assert!(!strict_neural_request_is_empty(&trailing));

        // And a payload failing the shape clauses is prose, whatever it declares:
        // `model_id` 17 is outside the table the SDK writes.
        let mut not_a_request = embedding_request_with(0x80, b"");
        not_a_request[0] = 17;
        assert!(!strict_neural_request_is_empty(&not_a_request));

        // End to end, the direction the guard must NOT fire in: a non-strict empty
        // request still reaches the labelled baseline it was always answered with.
        // On the host there is no answer channel, so the vector cannot stream and
        // the caller is told so with the baseline's own status; the strict and
        // empty refusals it was not given carry UNANSWERED_REASON_CUT instead.
        let mut tx_buf = [0u8; 1024];
        let models = probed_embedding_models();
        let payload = embedding_request_with(0x00, b"");
        handle_ipc_inference_query(0, MSG_TYPE_EMBED, &payload, &models, &mut tx_buf);
        let resp_hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(
            resp.status,
            STATUS_UNAVAILABLE,
            "the host cannot stream the baseline's vector, so the caller is told the vector was not delivered"
        );
        let reason = &tx_buf[resp_hdr_len..resp_hdr_len + resp.output_dim as usize];
        assert_eq!(reason, VECTOR_UNSTREAMED_REASON);
    }

    /// The header the generative route reads.
    ///
    /// WHY it is not the embedding helper: `extract_prompt_text` trusts a payload
    /// whose `model_id` and `flags` the SDK could have written and asks nothing of
    /// `target_dim` -- a generation names no output dimension. The cut guard has to
    /// share those clauses with the parse it guards, or the two disagree about which
    /// bytes are a request and a prompt the route would have answered goes unrefused.
    fn generative_request_with(input: &[u8]) -> alloc::vec::Vec<u8> {
        generative_request_shaped(0, input)
    }

    /// The same header with a `target_dim` the embedding route would reject.
    ///
    /// WHY `model_id` is the unspecified role: these fixtures exist to exercise
    /// the route's parse, cut guard and prompt handling with no model named, and
    /// a request whose `model_id` carries a semantic role is now resolved
    /// through the catalogue -- a different path, with its own cases below. A
    /// fixture that named a role here would be selecting a model the cases were
    /// never about.
    fn generative_request_shaped(target_dim: u32, input: &[u8]) -> alloc::vec::Vec<u8> {
        let req = std::ai::AiInferenceRequest {
            model_id: std::ai::MODEL_ROLE_UNSPECIFIED,
            target_dim,
            input_len: input.len() as u32,
            flags: 1,
            input_offset: 0,
        };
        let hdr_len = core::mem::size_of::<std::ai::AiInferenceRequest>();
        let mut payload = alloc::vec::Vec::with_capacity(hdr_len + input.len());
        payload.extend_from_slice(unsafe {
            core::slice::from_raw_parts(&req as *const _ as *const u8, hdr_len)
        });
        payload.extend_from_slice(input);
        payload
    }

    /// The same transport cut `3dcadd9d` refuses for an embedding, on the route that
    /// answers in words.
    ///
    /// WHY the generative route needed it separately: `extract_prompt_text` clamps
    /// the declared length to the bytes it has (`req.input_len.min(...)`) and hands
    /// back the prefix, so the arm never learns a prompt was cut -- it opens the
    /// model file and answers the piece that arrived as though the caller had asked
    /// that question. A wrong answer costs a generation far more than an embedding:
    /// the reader cannot see a truncated prompt the way they can see a vector of the
    /// dimension they asked for, and the reply is fluent either way.
    #[test]
    fn test_a_generative_prompt_cut_in_transit_is_refused_with_both_byte_counts() {
        let _lock = TEST_CANCEL_LOCK.lock().unwrap();
        const MAILBOX_CUT: usize = 64;
        let mut tx_buf = [0u8; 1024];
        let models = gguf::ProbedModels::empty();
        let mut payload = generative_request_with(&[b'x'; 300]);
        payload.truncate(MAILBOX_CUT);
        handle_ipc_inference_query(0, MSG_TYPE_GENERATE, &payload, &models, &mut tx_buf);

        let resp_hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(
            resp.status,
            STATUS_UNSUPPORTED,
            "a generation answered a prompt that did not arrive whole (status {})",
            resp.status
        );
        assert_eq!(resp.latency_micros, 0, "a refusal timed a run that never happened");
        let notice = &tx_buf[resp_hdr_len..resp_hdr_len + resp.output_dim as usize];
        // The sentence travels the answer channel in production; the frame the
        // host sees carries the cut marker. The sentence itself is pinned at
        // the builder, the same text the channel would carry.
        assert_eq!(notice, UNANSWERED_REASON_CUT);
        let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
        let (notice_status, sentence) = generation_overrun_notice(300, 40, &mut scratch);
        assert_eq!(notice_status, STATUS_UNSUPPORTED);
        assert_eq!(
            sentence,
            b"Generation refused: this request declares 300 prompt bytes and the transport \
              delivered 40. Nothing was answered from the piece that arrived: the bytes in \
              front of this service are the request's own header followed partway through \
              the prompt, and words made from them would be an answer to a question the \
              device never received. Re-send with a prompt no longer than the bytes that \
              arrived."
        );
    }

    /// The guard is the cut test the embedding arm already runs, against the clauses
    /// the generative route itself trusts -- and it does not fire in the directions
    /// that would refuse a prompt that arrived, or a message that never was one.
    #[test]
    fn test_a_generative_prompt_is_measured_by_the_clauses_that_route_trusts() {
        const MAILBOX_CUT: usize = 64;

        // A prompt delivered whole is not a cut one, at any length.
        assert_eq!(declared_prompt_overrun(&generative_request_with(b"Explain queues")), None);
        let whole = generative_request_with(&[b'p'; 500]);
        assert_eq!(declared_prompt_overrun(&whole), None);
        assert_eq!(
            declared_prompt_overrun(&generative_request_with(&[])),
            None,
            "an empty prompt declares nothing, so nothing went missing"
        );

        // The cut, with both counts in prompt bytes rather than payload bytes.
        let mut cut = generative_request_with(&[b'x'; 300]);
        cut.truncate(MAILBOX_CUT);
        assert_eq!(declared_prompt_overrun(&cut), Some((300, 40)));
        cut.truncate(core::mem::size_of::<std::ai::AiInferenceRequest>());
        assert_eq!(declared_prompt_overrun(&cut), Some((300, 0)));

        // A payload the route reads as prose is never a cut prompt, however long.
        assert_eq!(declared_prompt_overrun(b"GENR: explain the battery report"), None);
        assert_eq!(declared_prompt_overrun(&[b'w'; 900]), None);
        let mut not_a_request = generative_request_with(&[b'x'; 300]);
        not_a_request[0] = 17;
        not_a_request.truncate(MAILBOX_CUT);
        assert_eq!(declared_prompt_overrun(&not_a_request), None);

        // The one clause the two routes do NOT share: a generation names no output
        // dimension, so `extract_prompt_text` asks nothing of `target_dim` and the
        // guard cannot either -- while the embedding arm, which does read it, keeps
        // refusing that payload as prose. The clause sets are each their own route's.
        let mut odd_dim = generative_request_shaped(1024, &[b'x'; 300]);
        odd_dim.truncate(MAILBOX_CUT);
        assert_eq!(
            declared_prompt_overrun(&odd_dim),
            Some((300, 40)),
            "the generative guard stopped sharing its own route's clauses"
        );
        assert_eq!(
            declared_input_overrun(&odd_dim),
            None,
            "the embedding guard's shape clause moved, so the two guards are no longer \
             each their own route's"
        );

        // End to end, the direction that must not fire: a whole prompt is answered
        // by whatever the model branch holds, not refused for its length.
        let _lock = TEST_CANCEL_LOCK.lock().unwrap();
        let mut tx_buf = [0u8; 1024];
        let models = gguf::ProbedModels::empty();
        let payload = generative_request_with(b"Summarize notifications");
        handle_ipc_inference_query(0, MSG_TYPE_GENERATE, &payload, &models, &mut tx_buf);
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        let resp_hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let reason = &tx_buf[resp_hdr_len..resp_hdr_len + resp.output_dim as usize];
        // The sentence travels the answer channel in production; the frame the
        // host sees carries the cut marker. What this case pins is that a
        // whole prompt was refused for absence of weights, never for a cut.
        assert_eq!(
            reason, UNANSWERED_REASON_CUT,
            "a prompt that arrived whole was refused for a cut that did not happen"
        );
        assert_eq!(
            decide_reply_delivery(0, MSG_TYPE_GENERATE, generative_unavailable_notice().len()),
            ReplyDelivery::Channel {
                notice_type: MSG_TYPE_GENERATE_CHUNK
            }
        );
    }

    // The catalogue-driven request-level selection: a framed request's
    // `model_id` carries a semantic role, and the role is resolved through the
    // catalogue the device was built with. These cases are the host half of
    // that contract -- the selection is a pure function of the request and the
    // catalogue, and the arm's I/O half is pinned by
    // tests/test_inference_service_truth_contract.py.

    /// One catalogue entry from its JSON fields, with the state the device's
    /// own observation would have found for it.
    ///
    /// WHY the entry is wrapped in a catalogue document: the reader reads a
    /// catalogue, not an entry -- the `"models"` array is where it starts --
    /// and a fixture handed to it bare would parse to nothing.
    fn selection_entry(json: &[u8], state: u8) -> catalogue::ModelEntry {
        let mut document = br#"{"version":1,"models":["#.to_vec();
        document.extend_from_slice(json);
        document.extend_from_slice(b"]}");
        let mut entries = [catalogue::ModelEntry::EMPTY; catalogue::MAX_MODELS];
        let count = catalogue::parse(&document, &mut entries);
        assert_eq!(count, 1, "the entry fixture must parse whole");
        entries[0].state = state;
        entries[0]
    }

    /// A request that names no role -- no header, or a header that names the
    /// unspecified role -- keeps the fixed probe slots, exactly as it always
    /// has. This is the no-id fallback the selection must not disturb.
    #[test]
    fn the_selection_names_the_probe_slots_when_no_role_is_named() {
        assert!(matches!(
            framed_model_selection(None, &[]),
            FramedModelSelection::NoId
        ));
        assert!(matches!(
            framed_model_selection(Some(std::ai::MODEL_ROLE_UNSPECIFIED), &[]),
            FramedModelSelection::NoId
        ));
    }

    /// An id inside the shape the SDK could write but outside the role table
    /// names neither a semantic role nor a model: it is refused by name rather
    /// than quietly answered from the probe slots.
    #[test]
    fn the_selection_refuses_an_id_outside_the_role_table_by_name() {
        match framed_model_selection(Some(9), &[]) {
            FramedModelSelection::Refused(FramedRoleRefusal::OutsideRoleTable(9)) => {}
            _ => panic!("an id outside the role table must be refused by name"),
        }
        let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
        let (status, notice) = framed_role_refusal_notice(
            b"Generation",
            &FramedRoleRefusal::OutsideRoleTable(9),
            &mut scratch,
        );
        assert_eq!(status, STATUS_UNAVAILABLE);
        let text = core::str::from_utf8(notice).expect("the refusal is text");
        assert!(
            text.contains("model id 9"),
            "the refusal does not name the id it refused: {text}"
        );
        assert!(
            text.contains("outside the platform's role table"),
            "the refusal does not say why the id named nothing: {text}"
        );
        assert!(
            text.contains("No model was run"),
            "the refusal does not say no model ran: {text}"
        );
    }

    /// The role the catalogue serves resolves to that entry's own device path,
    /// the first such entry in the catalogue's order wins, and a role is never
    /// served by an entry of another role.
    #[test]
    fn the_selection_resolves_the_role_the_catalogue_serves() {
        let installed = selection_entry(
            br#"{"id":"embedding-one","display_name":"Embedding One","format":"gguf","architecture":"gemma-embedding2",
                "digest":"ea905fd08e8061db77a0031cbb5096d459d7cfd2bdd0ad2ba66e483f16719493",
                "size_bytes":175673856,"role":"embedding","device_path":"/storage/models/embedding-one.gguf",
                "admission":"admitted","refusal_reason":""}"#,
            catalogue::STATE_INSTALLED,
        );
        match framed_model_selection(Some(std::ai::MODEL_ROLE_EMBEDDING), &[installed]) {
            FramedModelSelection::Resolved { entry } => {
                assert_eq!(entry.id_str(), "embedding-one");
                assert_eq!(
                    entry.device_path_str(),
                    "/storage/models/embedding-one.gguf",
                    "the resolved entry is not the catalogue's own path"
                );
            }
            _ => panic!("the catalogue's installed embedding model must resolve the Embedding role"),
        }

        // The first entry that serves the role wins, in the catalogue's order.
        let second = selection_entry(
            br#"{"id":"embedding-two","display_name":"Embedding Two","format":"gguf","architecture":"gemma-embedding2",
                "digest":"2188ac1deca4b77dffefd603c2776a9d76d9d74ec01841392982ebb840b09135",
                "size_bytes":309855456,"role":"embedding","device_path":"/storage/models/embedding-two.gguf",
                "admission":"admitted","refusal_reason":""}"#,
            catalogue::STATE_INSTALLED,
        );
        match framed_model_selection(Some(std::ai::MODEL_ROLE_EMBEDDING), &[installed, second]) {
            FramedModelSelection::Resolved { entry } => {
                assert_eq!(entry.id_str(), "embedding-one");
            }
            _ => panic!("the first serving entry must win the role"),
        }

        // An embedding entry does not serve the generative role: the role is
        // the request's, and the catalogue's binding is the only answer.
        match framed_model_selection(
            Some(std::ai::MODEL_ROLE_GENERATIVE_TEXT),
            &[installed],
        ) {
            FramedModelSelection::Refused(FramedRoleRefusal::NoCatalogueEntry(role)) => {
                assert_eq!(role, std::ai::MODEL_ROLE_GENERATIVE_TEXT);
            }
            _ => panic!("an embedding entry must not serve the generative role"),
        }
    }

    /// Each way an entry of the named role can fail to serve it is its own
    /// refusal, classified by what the device found -- because each has a
    /// different next move.
    #[test]
    fn the_selection_refuses_an_unservable_role_model_by_name() {
        // Refused by the platform, however many bytes are here.
        let refused = selection_entry(
            br#"{"id":"whisper-legacy","display_name":"Whisper Legacy","format":"ggml","architecture":"whisper",
                "digest":"b5ce9d77a3fc4b3b39ccb5643c36777911cc4eb46a66962eadfa3f5f60490d63",
                "size_bytes":77704715,"role":"speech-recognition","device_path":"/storage/models/whisper.ggml",
                "admission":"refused","refusal_reason":"legacy GGML binary: no reader exists"}"#,
            catalogue::STATE_REFUSED,
        );
        match framed_model_selection(
            Some(std::ai::MODEL_ROLE_SPEECH_RECOGNITION),
            &[refused],
        ) {
            FramedModelSelection::Refused(FramedRoleRefusal::CatalogueRefused { role, entry }) => {
                assert_eq!(role, std::ai::MODEL_ROLE_SPEECH_RECOGNITION);
                assert_eq!(entry.id_str(), "whisper-legacy");
            }
            _ => panic!("a refused entry must be refused by name"),
        }

        // Artifact-only: the device has not promoted it to admitted.
        let artifact_only = selection_entry(
            br#"{"id":"gemma-mobile","display_name":"Gemma Mobile","format":"gguf","architecture":"gemma4",
                "digest":"0a5bbc20f91f92da96ab4870fa71b356c45b8500a7b8b9c3e0eb48359b72da28",
                "size_bytes":2186186784,"role":"generative-text","device_path":"/data/models/gemma4-mobile-lite.gguf",
                "admission":"artifact-only","refusal_reason":"not promoted on this device"}"#,
            catalogue::STATE_PRESENT,
        );
        match framed_model_selection(
            Some(std::ai::MODEL_ROLE_GENERATIVE_TEXT),
            &[artifact_only],
        ) {
            FramedModelSelection::Refused(FramedRoleRefusal::NotAdmitted { .. }) => {}
            _ => panic!("an artifact-only entry must be refused as not admitted"),
        }

        // Admitted, but this device does not hold the file.
        let absent = selection_entry(
            br#"{"id":"embedding-absent","display_name":"Embedding Absent","format":"gguf","architecture":"gemma-embedding2",
                "digest":"ea905fd08e8061db77a0031cbb5096d459d7cfd2bdd0ad2ba66e483f16719493",
                "size_bytes":175673856,"role":"embedding","device_path":"/storage/models/embedding-absent.gguf",
                "admission":"admitted","refusal_reason":""}"#,
            catalogue::STATE_ABSENT,
        );
        match framed_model_selection(Some(std::ai::MODEL_ROLE_EMBEDDING), &[absent]) {
            FramedModelSelection::Refused(FramedRoleRefusal::NotInstalled { .. }) => {}
            _ => panic!("an admitted entry the device does not hold must be refused as uninstalled"),
        }

        // Admitted, but the bytes on the device are not the catalogue's.
        let mismatched = selection_entry(
            br#"{"id":"embedding-mismatch","display_name":"Embedding Mismatch","format":"gguf","architecture":"gemma-embedding2",
                "digest":"2188ac1deca4b77dffefd603c2776a9d76d9d74ec01841392982ebb840b09135",
                "size_bytes":309855456,"role":"embedding","device_path":"/storage/models/embedding-mismatch.gguf",
                "admission":"admitted","refusal_reason":""}"#,
            catalogue::STATE_MISMATCHED,
        );
        match framed_model_selection(Some(std::ai::MODEL_ROLE_EMBEDDING), &[mismatched]) {
            FramedModelSelection::Refused(FramedRoleRefusal::Mismatched { .. }) => {}
            _ => panic!("an entry whose bytes are not the catalogue's must be refused as mismatched"),
        }
    }

    /// The entry-shaped refusal names the catalogue entry and the platform's
    /// own reason for it, in the route's own words.
    #[test]
    fn the_selection_refusal_names_the_entry_and_the_platforms_reason() {
        let refused = selection_entry(
            br#"{"id":"whisper-legacy","display_name":"Whisper Legacy","format":"ggml","architecture":"whisper",
                "digest":"b5ce9d77a3fc4b3b39ccb5643c36777911cc4eb46a66962eadfa3f5f60490d63",
                "size_bytes":77704715,"role":"speech-recognition","device_path":"/storage/models/whisper.ggml",
                "admission":"refused","refusal_reason":"legacy GGML binary: no reader exists"}"#,
            catalogue::STATE_REFUSED,
        );
        let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
        let (status, notice) = framed_role_refusal_notice(
            b"Embedding",
            &classify_role_refusal(&[refused], std::ai::MODEL_ROLE_SPEECH_RECOGNITION),
            &mut scratch,
        );
        assert_eq!(status, STATUS_UNAVAILABLE);
        let text = core::str::from_utf8(notice).expect("the refusal is text");
        assert!(
            text.starts_with("Embedding refused: "),
            "the refusal is not in the embedding route's words: {text}"
        );
        assert!(
            text.contains("whisper-legacy"),
            "the refusal does not name the entry it refused: {text}"
        );
        assert!(
            text.contains("legacy GGML binary: no reader exists"),
            "the refusal does not carry the platform's own reason: {text}"
        );
        assert!(
            text.contains("No model was run"),
            "the refusal does not say no model ran: {text}"
        );

        // The no-entry refusal names the role the catalogue was asked about.
        let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
        let (status, notice) = framed_role_refusal_notice(
            b"Generation",
            &FramedRoleRefusal::NoCatalogueEntry(std::ai::MODEL_ROLE_GENERATIVE_TEXT),
            &mut scratch,
        );
        assert_eq!(status, STATUS_UNAVAILABLE);
        let text = core::str::from_utf8(notice).expect("the refusal is text");
        assert!(
            text.contains("Generative Text"),
            "the refusal does not name the role: {text}"
        );
        assert!(
            text.contains("names no model"),
            "the refusal does not say the catalogue is empty: {text}"
        );
    }

    /// The id reader follows the route whose parse it sits beside: the
    /// generative route reads a header that names no output dimension, and the
    /// embedding route's clauses are the embedding route's alone.
    #[test]
    fn framed_request_model_id_reads_only_what_the_route_trusts() {
        let req = std::ai::AiInferenceRequest {
            model_id: std::ai::MODEL_ROLE_GENERATIVE_TEXT,
            // A dimension the embedding route's clauses reject, so the two
            // routes' answers to "is this a request?" must differ.
            target_dim: 1024,
            input_len: 2,
            flags: 0,
            input_offset: 0,
        };
        let hdr_len = core::mem::size_of::<std::ai::AiInferenceRequest>();
        let mut payload = [0u8; 64];
        payload[..hdr_len].copy_from_slice(unsafe {
            core::slice::from_raw_parts(&req as *const _ as *const u8, hdr_len)
        });
        payload[hdr_len..hdr_len + 2].copy_from_slice(b"hi");
        assert_eq!(
            framed_request_model_id(&payload[..hdr_len + 2], generative_payload_is_header_shaped),
            Some(std::ai::MODEL_ROLE_GENERATIVE_TEXT),
            "the generative route stopped reading the id its own parse trusts"
        );
        assert_eq!(
            framed_request_model_id(&payload[..hdr_len + 2], payload_is_header_shaped),
            None,
            "the embedding route read an id from a header its own clauses reject"
        );
        // Prose is not a request, and a payload shorter than the header names
        // nothing.
        assert_eq!(
            framed_request_model_id(
                b"explain the battery report",
                generative_payload_is_header_shaped
            ),
            None
        );
        assert_eq!(
            framed_request_model_id(&payload[..hdr_len - 1], generative_payload_is_header_shaped),
            None
        );
    }

    /// End to end on the host, where the device holds no catalogue file: a
    /// framed generation naming the generative role is refused by name, not
    /// answered from the probe slots, and leaves no session behind.
    #[test]
    fn a_framed_generation_naming_an_unservable_role_is_refused_by_name() {
        let _lock = TEST_CANCEL_LOCK.lock().unwrap();
        ACTIVE_SESSION_ID.store(0, core::sync::atomic::Ordering::SeqCst);
        let mut tx_buf = [0u8; 1024];
        let models = gguf::ProbedModels::empty();
        let req = std::ai::AiInferenceRequest {
            model_id: std::ai::MODEL_ROLE_GENERATIVE_TEXT,
            target_dim: 0,
            input_len: 2,
            flags: 0,
            input_offset: 0,
        };
        let hdr_len = core::mem::size_of::<std::ai::AiInferenceRequest>();
        let mut payload = [0u8; 64];
        payload[..hdr_len].copy_from_slice(unsafe {
            core::slice::from_raw_parts(&req as *const _ as *const u8, hdr_len)
        });
        payload[hdr_len..hdr_len + 2].copy_from_slice(b"hi");
        handle_ipc_inference_query(
            0,
            MSG_TYPE_GENERATE,
            &payload[..hdr_len + 2],
            &models,
            &mut tx_buf,
        );

        let resp_hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(
            resp.status,
            STATUS_UNAVAILABLE,
            "a role the device cannot serve was not refused as unavailable"
        );
        // The sentence is longer than the mailbox keeps, so the host frame
        // carries the cut marker; the sentence itself is pinned at the builder,
        // the same text the channel would carry.
        let reason = &tx_buf[resp_hdr_len..resp_hdr_len + resp.output_dim as usize];
        assert_eq!(reason, UNANSWERED_REASON_CUT);
        let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
        let (notice_status, sentence) = framed_role_refusal_notice(
            b"Generation",
            &FramedRoleRefusal::NoCatalogueEntry(std::ai::MODEL_ROLE_GENERATIVE_TEXT),
            &mut scratch,
        );
        assert_eq!(notice_status, STATUS_UNAVAILABLE);
        let text = core::str::from_utf8(sentence).expect("the refusal is text");
        assert!(
            text.contains("names no model"),
            "the refusal does not say the catalogue names nothing for the role: {text}"
        );
        assert!(
            text.contains("Generative Text"),
            "the refusal does not name the role the request asked for: {text}"
        );
        // The refusal left no session behind: nothing was registered that the
        // device can still be asked to cancel.
        assert_eq!(
            ACTIVE_SESSION_ID.load(core::sync::atomic::Ordering::SeqCst),
            0,
            "a refused request left a session the device can be asked to cancel"
        );
    }

    /// The same end to end on the embedding route: the refusal travels the
    /// route's own notice channel, and names the role and the empty catalogue.
    #[test]
    fn a_framed_embedding_naming_an_unservable_role_is_refused_by_name() {
        let mut tx_buf = [0u8; 1024];
        let models = gguf::ProbedModels::empty();
        let req = std::ai::AiInferenceRequest {
            model_id: std::ai::MODEL_ROLE_EMBEDDING,
            target_dim: 0,
            input_len: 7,
            flags: 0,
            input_offset: 0,
        };
        let hdr_len = core::mem::size_of::<std::ai::AiInferenceRequest>();
        let mut payload = [0u8; 64];
        payload[..hdr_len].copy_from_slice(unsafe {
            core::slice::from_raw_parts(&req as *const _ as *const u8, hdr_len)
        });
        payload[hdr_len..hdr_len + 7].copy_from_slice(b"battery");
        handle_ipc_inference_query(
            0,
            MSG_TYPE_EMBED,
            &payload[..hdr_len + 7],
            &models,
            &mut tx_buf,
        );

        let resp_hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(
            resp.status,
            STATUS_UNAVAILABLE,
            "a role the device cannot serve was not refused as unavailable"
        );
        let reason = &tx_buf[resp_hdr_len..resp_hdr_len + resp.output_dim as usize];
        assert_eq!(reason, UNANSWERED_REASON_CUT);
        let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
        let (notice_status, sentence) = framed_role_refusal_notice(
            b"Embedding",
            &FramedRoleRefusal::NoCatalogueEntry(std::ai::MODEL_ROLE_EMBEDDING),
            &mut scratch,
        );
        assert_eq!(notice_status, STATUS_UNAVAILABLE);
        let text = core::str::from_utf8(sentence).expect("the refusal is text");
        assert!(
            text.contains("names no model"),
            "the refusal does not say the catalogue names nothing for the role: {text}"
        );
        assert!(
            text.contains("Embedding"),
            "the refusal does not name the role the request asked for: {text}"
        );
    }

    /// The generative refusal is longer than the mailbox keeps, which is why it
    /// travels the way `b8af2a1d` established: whole onto an answer channel, and
    /// inline only when no channel is free.
    #[test]
    fn the_generative_refusal_is_streamed_because_the_mailbox_would_cut_it() {
        let mut out = [0u8; NOTICE_WINDOW_BYTES];
        let (status, notice) = generation_overrun_notice(300, 40, &mut out);
        assert_eq!(status, STATUS_UNSUPPORTED, "a refusal answered with a status of its own");
        assert!(
            notice.len() > MAILBOX_NOTICE_ROOM,
            "the generative refusal is now only {} bytes, at or under the {}-byte room an \
             inline reply keeps, so it no longer needs the channel -- and the wrong fix \
             would be to shorten it",
            notice.len(),
            MAILBOX_NOTICE_ROOM,
        );

        // The reader's drain, reassembled the way the app reads the answer pipe:
        // every byte the notice declared arrives, and a slot the transport refuses
        // is named as a shortfall rather than lost.
        let mut reassembled = alloc::vec::Vec::new();
        let streamed =
            stream_in_slots(notice, std::ai::ANSWER_SLOT_BYTES, |chunk| {
                reassembled.extend_from_slice(chunk);
                true
            });
        assert_eq!(streamed, notice.len(), "the drain stranded the tail of the refusal");
        assert_eq!(reassembled, notice, "a reader reassembles something other than the notice");

        // And the shape of the bug it replaces: an inline send reaches this screen
        // with the first forty bytes and no sign that the rest was dropped.
        assert_eq!(notice.len().min(MAILBOX_NOTICE_ROOM), MAILBOX_NOTICE_ROOM);
    }

    /// Installing the file changes the branch the arm takes, proved by the reply
    /// not being the baseline any more.
    ///
    /// The run itself reaches `fs_open`, which is a syscall: on the host it is
    /// refused, and the arm answers with the file-backed refusal notice. Either
    /// way it is not the labelled baseline -- which is the branch claim, and the
    /// only claim this host case is allowed to make.
    #[test]
    fn test_a_token_id_stream_takes_the_file_backed_branch_not_the_baseline() {
        let _lock = TEST_CANCEL_LOCK.lock().unwrap();
        // The arm reserves its session from the BrokerLedger before it opens the
        // file. Left unseeded, the ledger's host fallback budget depends on the
        // machine and the session can be refused for RAM, which would send a
        // non-strict request to the baseline for a reason this test does not
        // test. Seed a fixed budget so the reservation always succeeds and the
        // reply is decided by fs_open alone.
        reset_broker_ledger(64 * 1024 * 1024, 0, 16 * 1024 * 1024);
        let mut tx_buf = [0u8; 1024];
        let models = probed_embedding_models();
        let ids: alloc::vec::Vec<u8> = [1701u32, 4423, 88]
            .iter()
            .flat_map(|id| id.to_le_bytes())
            .collect();
        let payload = embedding_request_with(0x10, &ids);
        handle_ipc_inference_query(0, MSG_TYPE_EMBED, &payload, &models, &mut tx_buf);

        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_ne!(
            resp.status,
            STATUS_BASELINE_LEXICAL,
            "a request carrying ids was answered by the projection"
        );
        assert_ne!(
            resp.output_dim,
            768,
            "the reply still has the baseline's whole-width vector"
        );
    }

    /// Every refusal the loader can surface earns its own code and its own words.
    #[test]
    fn test_a_loader_refusal_maps_to_the_status_that_names_it() {
        let mut out = [0u8; NOTICE_WINDOW_BYTES];

        let (status, notice) = file_embed_notice(
            &FileEmbedError::Load(weights::LoadError::UnsupportedDtype("blk.0.attn_q.weight", 6)),
            &mut out,
        );
        assert_eq!(status, STATUS_UNSUPPORTED);
        assert_eq!(
            core::str::from_utf8(notice).unwrap(),
            "Embedding refused: the file's tensor blk.0.attn_q.weight declares quantisation 6, a dtype this engine has no row layout for."
        );

        let (status, notice) = file_embed_notice(
            &FileEmbedError::Config(InferenceError::ScratchTooLarge(125_829_120, 12)),
            &mut out,
        );
        assert_eq!(status, STATUS_UNAVAILABLE, "a shape the device cannot hold is not a bad file");
        assert!(core::str::from_utf8(notice).unwrap().contains("125829120"));

        let (status, _) = file_embed_notice(
            &FileEmbedError::Load(weights::LoadError::ShortRead(4096, 816, 512)),
            &mut out,
        );
        assert_eq!(status, STATUS_ERROR, "a short read is neither the file's shape nor the heap's");

        let (status, notice) = file_embed_notice(&FileEmbedError::IdentityMismatch, &mut out);
        assert_eq!(status, STATUS_UNAVAILABLE);
        let text = core::str::from_utf8(notice).expect("the notice is text");
        assert!(text.contains("publication"), "{text}");
        assert!(text.contains("trust decision"), "{text}");

        let (status, _) = file_embed_notice(&FileEmbedError::Open, &mut out);
        assert_eq!(status, STATUS_UNAVAILABLE);

        // A refusal that shares a code with an unrelated refusal cannot be acted on.
        let (dtype_status, _) = file_embed_notice(
            &FileEmbedError::Load(weights::LoadError::BadAlignment(3)),
            &mut out,
        );
        let (short_status, _) = file_embed_notice(
            &FileEmbedError::Load(weights::LoadError::ShortRead(0, 8, 1)),
            &mut out,
        );
        assert_ne!(dtype_status, short_status);

        // `Notice::word` appends without a separator, so a fragment that forgot
        // its own space reads as one invented word -- and a refusal a person cannot
        // parse is barely a refusal. The interleavings (name then verb, number then
        // word) are where it hides, so they are pinned as whole sentences.
        let (_, notice) = file_embed_notice(
            &FileEmbedError::Load(weights::LoadError::BadShape(
                "token_embd.weight",
                3072,
                768,
            )),
            &mut out,
        );
        assert_eq!(
            core::str::from_utf8(notice).unwrap(),
            "Embedding refused: the tensor token_embd.weight declares 3072 where the graph needs 768."
        );
        let (_, notice) = file_embed_notice(
            &FileEmbedError::Load(weights::LoadError::ShortRead(4096, 816, 512)),
            &mut out,
        );
        assert_eq!(
            core::str::from_utf8(notice).unwrap(),
            "Embedding refused: a positioned read at byte 4096 came back with 512 of the 816 bytes the descriptor states -- an install that stopped part-way."
        );

        // The two refusals a chunked read can produce, each in its own words. The
        // first is the one the device actually hit: a bounded request the platform
        // said no to. Calling that "an install that stopped part-way" -- which is
        // what it used to be called -- sends a reader to re-install a 333 MB file
        // that is whole, so the sentence and the code have to stay apart.
        let (status, notice) = file_embed_notice(
            &FileEmbedError::Load(weights::LoadError::ReadRefused(6_530_464, 65_536, -3)),
            &mut out,
        );
        assert_eq!(status, STATUS_ERROR);
        assert_eq!(
            core::str::from_utf8(notice).unwrap(),
            "Embedding refused: the platform refused a read of 65536 bytes at byte 6530464 \
             with code -3, which is the call saying no to a bounded request and not a file \
             that ran short -- re-install is the wrong next move."
        );

        let (status, notice) = file_embed_notice(
            &FileEmbedError::Load(weights::LoadError::OverDeliveredChunk(
                4_096,
                65_536,
                65_537,
            )),
            &mut out,
        );
        assert_eq!(status, STATUS_ERROR);
        assert_eq!(
            core::str::from_utf8(notice).unwrap(),
            "Embedding refused: a read at byte 4096 answered with 65537 bytes for a \
             65536-byte window, so the loader stopped rather than trust the count and \
             leave the rest of the tensor as it found it."
        );

        for error in [
            FileEmbedError::Open,
            FileEmbedError::Load(weights::LoadError::Arithmetic),
            FileEmbedError::Config(InferenceError::CorruptedWeights),
            FileEmbedError::Load(weights::LoadError::ReadRefused(1, 2, -3)),
            FileEmbedError::Load(weights::LoadError::OverDeliveredChunk(1, 2, 3)),
        ] {
            let (_, notice) = file_embed_notice(&error, &mut out);
            let text = core::str::from_utf8(notice).unwrap();
            assert!(!text.contains("  "), "{text} carries a missing space");
            assert!(text.starts_with("Embedding refused: "), "{text} does not open as a refusal");
        }
    }

    /// Builds an embedding request carrying `input` as its input, under `flags`.
    ///
    /// WHY `model_id` is the unspecified role: these cases exist to exercise the
    /// arm's planning, mapping and delivery with no model named, exactly as the
    /// Agent Manager's own framed requests name none -- a request whose
    /// `model_id` carries a semantic role is now resolved through the catalogue,
    /// a different path, with its own cases below.
    fn embedding_request_with(flags: u32, input: &[u8]) -> alloc::vec::Vec<u8> {
        let req = std::ai::AiInferenceRequest {
            model_id: std::ai::MODEL_ROLE_UNSPECIFIED,
            target_dim: 768,
            input_len: input.len() as u32,
            flags,
            input_offset: 0,
        };
        let hdr_len = core::mem::size_of::<std::ai::AiInferenceRequest>();
        let mut payload = alloc::vec::Vec::with_capacity(hdr_len + input.len());
        payload.extend_from_slice(unsafe {
            core::slice::from_raw_parts(&req as *const _ as *const u8, hdr_len)
        });
        payload.extend_from_slice(input);
        payload
    }

    #[test]
    fn test_authoritative_broker_ledger_reservation_and_reclamation() {
        let _lock = TEST_CANCEL_LOCK.lock().unwrap();
        // Configure ledger: 100 MiB free, 0 storage, 20 MiB reserve => 80 MiB available for AI
        reset_broker_ledger(100 * 1024 * 1024, 0, 20 * 1024 * 1024);

        let estimate = backend::ResourceEstimate {
            model_weights: 0,
            kv_cache: 10 * 1024 * 1024,
            activations: 10 * 1024 * 1024,
            scratch: 5 * 1024 * 1024,
            tokenizer: 0,
            embedding_indexes: 0,
            audio_buffers: 0,
            runtime_overhead: 0,
        }; // session_bytes = 25 MiB

        // Create first session for task 10
        let s1 = with_broker_ledger(|ledger| {
            ledger.create_session(10, 1, estimate)
        }).expect("session 1");

        assert_eq!(with_broker_ledger(|ledger| ledger.reserved_bytes()), 25 * 1024 * 1024);
        assert_eq!(with_broker_ledger(|ledger| ledger.active_sessions()), 1);

        // Create second session for task 20
        let _s2 = with_broker_ledger(|ledger| {
            ledger.create_session(20, 1, estimate)
        }).expect("session 2");

        assert_eq!(with_broker_ledger(|ledger| ledger.reserved_bytes()), 50 * 1024 * 1024);
        assert_eq!(with_broker_ledger(|ledger| ledger.active_sessions()), 2);

        // Third session of 40 MiB would exceed remaining 30 MiB capacity (100 - 20 - 50 = 30)
        let large_est = backend::ResourceEstimate {
            kv_cache: 20 * 1024 * 1024,
            activations: 20 * 1024 * 1024,
            scratch: 0,
            tokenizer: 0,
            embedding_indexes: 0,
            audio_buffers: 0,
            runtime_overhead: 0,
            model_weights: 0,
        };
        let rej = with_broker_ledger(|ledger| {
            ledger.create_session(30, 1, large_est)
        });
        assert_eq!(rej, Err(backend::AdmissionError::InsufficientRam));
        // No leak on rejection:
        assert_eq!(with_broker_ledger(|ledger| ledger.reserved_bytes()), 50 * 1024 * 1024);

        // Cancellation
        with_broker_ledger(|ledger| {
            assert_eq!(ledger.cancel(10, s1), Ok(()));
            assert!(ledger.is_cancelled(s1));
        });

        // Destroying session 1 reclaims its 25 MiB
        with_broker_ledger(|ledger| {
            assert_eq!(ledger.destroy_session(10, s1), Ok(()));
        });
        assert_eq!(with_broker_ledger(|ledger| ledger.reserved_bytes()), 25 * 1024 * 1024);
        assert_eq!(with_broker_ledger(|ledger| ledger.active_sessions()), 1);

        // Process reaping for task 20 reclaims its session
        reap_process(20);
        assert_eq!(with_broker_ledger(|ledger| ledger.reserved_bytes()), 0);
        assert_eq!(with_broker_ledger(|ledger| ledger.active_sessions()), 0);
    }

    #[test]
    fn test_cancel_ipc_routes_through_broker_ledger_and_backend() {
        let _lock = TEST_CANCEL_LOCK.lock().unwrap();
        reset_broker_ledger(100 * 1024 * 1024, 0, 20 * 1024 * 1024);

        let estimate = backend::ResourceEstimate {
            kv_cache: 1024,
            ..backend::ResourceEstimate::ZERO
        };
        let sess_id = with_broker_ledger(|ledger| {
            ledger.create_session(42, 1, estimate)
        }).expect("session");

        // WHY the three ids are published separately: the generation, the
        // ledger and the backend each number their sessions on their own, and
        // a cancel that named the generation's id in the ledger's table would
        // cancel nothing at all. The shipping route publishes each system's own
        // id, so the test has to publish them the same way.
        let generation_sid = sess_id.wrapping_add(1_000_000);
        let backend_sid = 9_002u64;
        {
            let mut backend = NATIVE_GGUF_BACKEND.lock();
            let slot = backend
                .sessions
                .iter_mut()
                .find(|session| !session.active)
                .expect("a free backend session slot");
            *slot = backend::BackendSessionRecord {
                id: backend_sid,
                model_handle: 1,
                owner: 42,
                active: true,
                cancelled: false,
            };
        }

        ACTIVE_SESSION_ID.store(generation_sid, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_GENERATION_TASK.store(42, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_SESSION_CANCELLED.store(0, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_LEDGER_SESSION_ID.store(sess_id, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_BACKEND_SESSION_ID.store(backend_sid, core::sync::atomic::Ordering::SeqCst);

        let mut tx_buf = [0u8; 1024];
        let empty_models = gguf::ProbedModels::empty();

        handle_ipc_inference_query(
            42,
            MSG_TYPE_CANCEL,
            b"",
            &empty_models,
            &mut tx_buf,
        );

        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(resp.status, std::ai::STATUS_SUCCESS);
        assert!(with_broker_ledger(|ledger| ledger.is_cancelled(sess_id)));
        {
            let backend = NATIVE_GGUF_BACKEND.lock();
            let session = backend
                .sessions
                .iter()
                .find(|session| session.id == backend_sid)
                .expect("the backend session the test created");
            assert!(session.cancelled);
        }

        // Clean up
        with_broker_ledger(|ledger| {
            let _ = ledger.destroy_session(42, sess_id);
        });
        {
            let mut backend = NATIVE_GGUF_BACKEND.lock();
            let _ = backend.destroy_session(backend_sid);
        }
        ACTIVE_SESSION_ID.store(0, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_GENERATION_TASK.store(0, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_SESSION_CANCELLED.store(0, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_LEDGER_SESSION_ID.store(0, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_BACKEND_SESSION_ID.store(0, core::sync::atomic::Ordering::SeqCst);
    }

    fn make_test_identity(task_id: u64, is_system: u8, name_str: &str) -> std::TaskIdentityInfo {
        let mut name = [0u8; 16];
        let bytes = name_str.as_bytes();
        let len = bytes.len().min(16);
        name[..len].copy_from_slice(&bytes[..len]);
        std::TaskIdentityInfo {
            task_id,
            user_id: 1000,
            is_system,
            is_application: if is_system == 0 { 1 } else { 0 },
            name_len: len as u8,
            pkg_len: len as u8,
            name,
            package_id: [0u8; 32],
            code_digest: [0u8; 32],
            principal_id: 0,
            parent_id: 0,
        }
    }

    #[test]
    fn test_keystore_derive_device_root_denied() {
        let sys_id = make_test_identity(1, 1, "system");
        let app_id = make_test_identity(20, 0, "calc");
        let rights = std::keystore::RIGHT_ENCRYPT | std::keystore::RIGHT_DECRYPT;

        assert_eq!(
            authorize_keystore_derive_policy(&sys_id, 1, std::keystore::DOMAIN_DEVICE_ROOT, rights),
            Err(std::keystore::KeystoreError::UnauthorizedDomain)
        );
        assert_eq!(
            authorize_keystore_derive_policy(&app_id, 20, std::keystore::DOMAIN_DEVICE_ROOT, rights),
            Err(std::keystore::KeystoreError::UnauthorizedDomain)
        );
    }

    #[test]
    fn test_keystore_derive_rights_validation() {
        let app_id = make_test_identity(20, 0, "calc");
        // Zero rights
        assert_eq!(
            authorize_keystore_derive_policy(&app_id, 20, std::keystore::DOMAIN_APP_STORAGE, 0),
            Err(std::keystore::KeystoreError::InvalidRights)
        );
        // Unknown/unsupported right bits
        assert_eq!(
            authorize_keystore_derive_policy(&app_id, 20, std::keystore::DOMAIN_APP_STORAGE, 0x8000_0000),
            Err(std::keystore::KeystoreError::InvalidRights)
        );
    }

    #[test]
    fn test_keystore_derive_semantic_search_policy() {
        let app_id = make_test_identity(20, 0, "calc");
        let agent_id = make_test_identity(std::ai::SERVICE_AGENT_TASK_ID, 1, "agentd");
        let search_id = make_test_identity(std::ai::SERVICE_SEARCH_TASK_ID, 1, "searchd");
        let rights = std::keystore::RIGHT_ENCRYPT | std::keystore::RIGHT_DECRYPT;

        // Ordinary app denied
        assert_eq!(
            authorize_keystore_derive_policy(&app_id, 20, std::keystore::DOMAIN_SEMANTIC_SEARCH, rights),
            Err(std::keystore::KeystoreError::UnauthorizedDomain)
        );
        // agentd denied search domain
        assert_eq!(
            authorize_keystore_derive_policy(&agent_id, std::ai::SERVICE_AGENT_TASK_ID, std::keystore::DOMAIN_SEMANTIC_SEARCH, rights),
            Err(std::keystore::KeystoreError::UnauthorizedDomain)
        );
        // searchd allowed
        assert_eq!(
            authorize_keystore_derive_policy(&search_id, std::ai::SERVICE_SEARCH_TASK_ID, std::keystore::DOMAIN_SEMANTIC_SEARCH, rights),
            Ok(())
        );
    }

    #[test]
    fn test_keystore_derive_companion_policy() {
        let app_id = make_test_identity(20, 0, "calc");
        let search_id = make_test_identity(std::ai::SERVICE_SEARCH_TASK_ID, 1, "searchd");
        let agent_id = make_test_identity(std::ai::SERVICE_AGENT_TASK_ID, 1, "agentd");
        let rights = std::keystore::RIGHT_ENCRYPT | std::keystore::RIGHT_DECRYPT;

        // Ordinary app denied
        assert_eq!(
            authorize_keystore_derive_policy(&app_id, 20, std::keystore::DOMAIN_COMPANION, rights),
            Err(std::keystore::KeystoreError::UnauthorizedDomain)
        );
        // searchd denied companion domain
        assert_eq!(
            authorize_keystore_derive_policy(&search_id, std::ai::SERVICE_SEARCH_TASK_ID, std::keystore::DOMAIN_COMPANION, rights),
            Err(std::keystore::KeystoreError::UnauthorizedDomain)
        );
        // agentd allowed
        assert_eq!(
            authorize_keystore_derive_policy(&agent_id, std::ai::SERVICE_AGENT_TASK_ID, std::keystore::DOMAIN_COMPANION, rights),
            Ok(())
        );
    }

    #[test]
    fn test_keystore_derive_conversation_history_policy() {
        let app_id = make_test_identity(20, 0, "calc");
        let conv_id = make_test_identity(55, 1, "conversation");
        let agent_id = make_test_identity(std::ai::SERVICE_AGENT_TASK_ID, 1, "agentd");
        let search_id = make_test_identity(std::ai::SERVICE_SEARCH_TASK_ID, 1, "searchd");
        let rights = std::keystore::RIGHT_ENCRYPT | std::keystore::RIGHT_DECRYPT;

        assert_eq!(
            authorize_keystore_derive_policy(&app_id, 20, std::keystore::DOMAIN_CONVERSATION_HISTORY, rights),
            Err(std::keystore::KeystoreError::UnauthorizedDomain)
        );
        assert_eq!(
            authorize_keystore_derive_policy(&search_id, std::ai::SERVICE_SEARCH_TASK_ID, std::keystore::DOMAIN_CONVERSATION_HISTORY, rights),
            Err(std::keystore::KeystoreError::UnauthorizedDomain)
        );
        assert_eq!(
            authorize_keystore_derive_policy(&conv_id, 55, std::keystore::DOMAIN_CONVERSATION_HISTORY, rights),
            Ok(())
        );
        assert_eq!(
            authorize_keystore_derive_policy(&agent_id, std::ai::SERVICE_AGENT_TASK_ID, std::keystore::DOMAIN_CONVERSATION_HISTORY, rights),
            Ok(())
        );
    }

    #[test]
    fn test_keystore_derive_ordinary_app_storage_rights() {
        let app_id = make_test_identity(20, 0, "calc");
        let enc_dec = std::keystore::RIGHT_ENCRYPT | std::keystore::RIGHT_DECRYPT;

        // Encrypt and decrypt allowed for ordinary app
        assert_eq!(
            authorize_keystore_derive_policy(&app_id, 20, std::keystore::DOMAIN_APP_STORAGE, enc_dec),
            Ok(())
        );
        // Derivation right denied for ordinary app
        assert_eq!(
            authorize_keystore_derive_policy(&app_id, 20, std::keystore::DOMAIN_APP_STORAGE, std::keystore::RIGHT_DERIVE),
            Err(std::keystore::KeystoreError::InvalidRights)
        );
        // Sign right denied for ordinary app
        assert_eq!(
            authorize_keystore_derive_policy(&app_id, 20, std::keystore::DOMAIN_APP_STORAGE, std::keystore::RIGHT_SIGN),
            Err(std::keystore::KeystoreError::InvalidRights)
        );
        // RIGHT_ALL denied for ordinary app
        assert_eq!(
            authorize_keystore_derive_policy(&app_id, 20, std::keystore::DOMAIN_APP_STORAGE, std::keystore::RIGHT_ALL),
            Err(std::keystore::KeystoreError::InvalidRights)
        );
    }

    #[test]
    fn test_keystore_derive_unknown_domain_denied() {
        let app_id = make_test_identity(20, 0, "calc");
        let rights = std::keystore::RIGHT_ENCRYPT | std::keystore::RIGHT_DECRYPT;
        assert_eq!(
            authorize_keystore_derive_policy(&app_id, 20, 0x1337, rights),
            Err(std::keystore::KeystoreError::UnauthorizedDomain)
        );
    }

    fn make_test_identity_with_pkg(
        task_id: u64,
        is_system: u8,
        name_str: &str,
        pkg_str: &str,
    ) -> std::TaskIdentityInfo {
        let mut info = make_test_identity(task_id, is_system, name_str);
        let pkg_bytes = pkg_str.as_bytes();
        let pkg_len = pkg_bytes.len().min(32);
        info.package_id[..pkg_len].copy_from_slice(&pkg_bytes[..pkg_len]);
        info.pkg_len = pkg_len as u8;
        info
    }

    #[test]
    fn test_bound_search_user_requires_active_unlocked_account() {
        use std::UserLockState;
        assert!(user_session_matches(1000, 1000, Some(UserLockState::Unlocked)));
        assert!(!user_session_matches(1000, 1001, Some(UserLockState::Unlocked)));
        assert!(!user_session_matches(0, 0, Some(UserLockState::Unlocked)));
        assert!(!user_session_matches(1000, 1000, Some(UserLockState::Locked)));
        assert!(!user_session_matches(1000, 1000, None));
    }

    #[test]
    fn test_search_auth_rejects_zero_sender() {
        let launcher_id = make_test_identity_with_pkg(10, 0, "launcher", "org.interos.launcher");
        assert_eq!(
            authorize_search_request(&launcher_id, 0),
            Err(SearchAuthError::InvalidSender)
        );
    }

    #[test]
    fn test_search_auth_allows_launcher_and_agentmanager() {
        let launcher_id = make_test_identity_with_pkg(25, 0, "launcher", "org.interos.launcher");
        let agent_mgr_id =
            make_test_identity_with_pkg(26, 0, "agent_manager", "org.interos.agentmanager");
        assert_eq!(authorize_search_request(&launcher_id, 25), Ok(()));
        assert_eq!(authorize_search_request(&agent_mgr_id, 26), Ok(()));
    }

    #[test]
    fn test_search_auth_allows_ai_platform_services() {
        let infer_id = make_test_identity(std::ai::SERVICE_INFERENCE_TASK_ID, 1, "inferenced");
        let agent_id = make_test_identity(std::ai::SERVICE_AGENT_TASK_ID, 1, "agentd");
        let search_id = make_test_identity(std::ai::SERVICE_SEARCH_TASK_ID, 1, "searchd");
        assert_eq!(
            authorize_search_request(&infer_id, std::ai::SERVICE_INFERENCE_TASK_ID),
            Ok(())
        );
        assert_eq!(
            authorize_search_request(&agent_id, std::ai::SERVICE_AGENT_TASK_ID),
            Ok(())
        );
        assert_eq!(
            authorize_search_request(&search_id, std::ai::SERVICE_SEARCH_TASK_ID),
            Ok(())
        );
    }

    #[test]
    fn test_search_auth_rejects_ordinary_apps_and_unrelated_services() {
        let calc_id = make_test_identity_with_pkg(30, 0, "calculator", "org.interos.calculator");
        let notes_id = make_test_identity_with_pkg(31, 0, "notes", "org.interos.notes");
        let keystore_id = make_test_identity(std::ai::SERVICE_KEYSTORE_TASK_ID, 1, "keystored");
        assert_eq!(
            authorize_search_request(&calc_id, 30),
            Err(SearchAuthError::UnauthorizedCaller)
        );
        assert_eq!(
            authorize_search_request(&notes_id, 31),
            Err(SearchAuthError::UnauthorizedCaller)
        );
        assert_eq!(
            authorize_search_request(&keystore_id, std::ai::SERVICE_KEYSTORE_TASK_ID),
            Err(SearchAuthError::UnauthorizedCaller)
        );
    }

    /// The byte-string literals in a Rust source, as the sentences they are.
    ///
    /// WHY the literals and not the whole file: a comment is prose for a
    /// reader of the source, and a user-visible string is a claim a caller
    /// reads. Only the second can make the platform say something it does not
    /// do.
    fn byte_literals(source: &str) -> alloc::vec::Vec<&str> {
        let bytes = source.as_bytes();
        let mut found = alloc::vec::Vec::new();
        let mut index = 0usize;
        while index + 1 < bytes.len() {
            if bytes[index] == b'b' && bytes[index + 1] == b'"' {
                let start = index + 2;
                let mut cursor = start;
                while cursor < bytes.len() {
                    match bytes[cursor] {
                        b'\\' => cursor += 2,
                        b'"' => break,
                        _ => cursor += 1,
                    }
                }
                if cursor < bytes.len() {
                    found.push(&source[start..cursor]);
                    index = cursor + 1;
                    continue;
                }
            }
            index += 1;
        }
        found
    }

    /// Every Rust source under `dir`, by path.
    fn collect_sources(dir: &rust_std::path::Path, out: &mut alloc::vec::Vec<rust_std::path::PathBuf>) {
        let entries = match rust_std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(_) => return,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_sources(&path, out);
            } else if path.extension().map(|ext| ext == "rs").unwrap_or(false) {
                out.push(path);
            }
        }
    }

    #[test]
    fn the_service_never_names_a_generative_provider_the_platform_does_not_have() {
        // The needles are built from two halves each so this test's own source
        // does not carry the phrases it forbids.
        let forbidden: alloc::vec::Vec<u8> = [b"on".as_slice(), b"-device".as_slice()].concat();
        let bridge: alloc::vec::Vec<u8> = [b"host".as_slice(), b"-backed".as_slice()].concat();
        let external: alloc::vec::Vec<u8> = [b"host".as_slice(), b" bridge".as_slice()].concat();
        let src = rust_std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = alloc::vec::Vec::new();
        collect_sources(&src, &mut files);
        assert!(
            !files.is_empty(),
            "the service's own sources were not found at {}",
            src.display()
        );
        let mut claims = alloc::vec::Vec::new();
        let mut providers = alloc::vec::Vec::new();
        for file in &files {
            let text = rust_std::fs::read_to_string(file)
                .expect("the service's own source is readable");
            // WHY only the service's own strings are checked for the provider
            // claim: the crate's host-side tests print their own provenance
            // (they run on a workstation, not in the guest), and a test that
            // says where it ran is not a claim the device makes.
            let is_service_surface = file.ends_with("src/lib.rs");
            for literal in byte_literals(&text) {
                let lower = literal.to_ascii_lowercase();
                if lower
                    .as_bytes()
                    .windows(forbidden.len())
                    .any(|window| window == forbidden.as_slice())
                {
                    claims.push(alloc::format!("{}: {}", file.display(), literal));
                }
                if is_service_surface
                    && (lower
                        .as_bytes()
                        .windows(bridge.len())
                        .any(|window| window == bridge.as_slice())
                        || lower
                            .as_bytes()
                            .windows(external.len())
                            .any(|window| window == external.as_slice()))
                {
                    providers.push(alloc::format!("{}: {}", file.display(), literal));
                }
            }
        }
        assert!(
            claims.is_empty(),
            "a user-visible string claims the platform answers from the device itself: {:?}",
            claims
        );
        assert!(
            providers.is_empty(),
            "a user-visible string names a generative provider the platform does not run: {:?}",
            providers
        );
    }

    #[test]
    fn an_untrusted_model_is_refused_with_an_explicit_reason() {
        let _lock = TEST_CANCEL_LOCK.lock().unwrap();
        reset_provisioned_models();
        let path = gguf::PATH_GENERATIVE_MODEL_DATA;

        // A model the registry has never heard of is refused before its file is
        // opened, and the refusal names the reason.
        assert_eq!(
            model_trust_refusal(path),
            Some(backend::TrustRefusal::NotProvisioned)
        );
        let mut tx_buf = [0u8; 1024];
        let hdr = gguf::GgufHeader {
            magic: gguf::GGUF_MAGIC,
            version: 3,
            tensor_count: 240,
            kv_count: 28,
        };
        let models = gguf::ProbedModels {
            embedding: None,
            generative: Some((hdr, path)),
        };
        handle_ipc_inference_query(
            0,
            MSG_TYPE_GENERATE,
            b"Explain quantum computing",
            &models,
            &mut tx_buf,
        );
        let resp_hdr_len = core::mem::size_of::<std::ai::AiInferenceResponse>();
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(resp.status, STATUS_UNAVAILABLE);
        // The sentence travels the answer channel in production; the frame the
        // host sees carries the cut marker. The sentence itself is pinned at
        // the builder, the same text the channel would carry.
        let reason = &tx_buf[resp_hdr_len..resp_hdr_len + resp.output_dim as usize];
        assert_eq!(reason, UNANSWERED_REASON_CUT);
        let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
        let (refusal_status, sentence) =
            trust_refusal_notice(b"Generation", path, backend::TrustRefusal::NotProvisioned, &mut scratch);
        assert_eq!(refusal_status, STATUS_UNAVAILABLE);
        let reason_text = core::str::from_utf8(sentence).expect("the refusal is text");
        assert!(
            reason_text.contains("is not a provisioned model"),
            "the refusal does not say why the model was not run: {reason_text}"
        );
        assert!(
            reason_text.contains(path),
            "the refusal does not name the model it refused: {reason_text}"
        );

        // A model the user imported but has not trusted is a different refusal,
        // with a different next move.
        {
            let mut registry = PROVISIONED_MODELS.lock();
            assert!(registry.provision(path, [1u8; 32], 4096));
        }
        assert_eq!(
            model_trust_refusal(path),
            Some(backend::TrustRefusal::UserImported)
        );
        let mut tx_buf = [0u8; 1024];
        handle_ipc_inference_query(
            0,
            MSG_TYPE_GENERATE,
            b"Explain quantum computing",
            &models,
            &mut tx_buf,
        );
        let resp = unsafe {
            core::ptr::read_unaligned(tx_buf.as_ptr() as *const std::ai::AiInferenceResponse)
        };
        assert_eq!(resp.status, STATUS_UNAVAILABLE);
        let reason = &tx_buf[resp_hdr_len..resp_hdr_len + resp.output_dim as usize];
        // The sentence travels the answer channel in production; the frame the
        // host sees carries the cut marker. The sentence itself is pinned at
        // the builder, the same text the channel would carry.
        assert_eq!(reason, UNANSWERED_REASON_CUT);
        let mut scratch = [0u8; NOTICE_WINDOW_BYTES];
        let (refusal_status, sentence) =
            trust_refusal_notice(b"Generation", path, backend::TrustRefusal::UserImported, &mut scratch);
        assert_eq!(refusal_status, STATUS_UNAVAILABLE);
        let reason_text = core::str::from_utf8(sentence).expect("the refusal is text");
        assert!(
            reason_text.contains("holds no explicit trust decision"),
            "the refusal does not say the model was never trusted: {reason_text}"
        );

        // The trust this test granted is this test's own: it does not stand for
        // the tests that run after it.
        reset_provisioned_models();
    }
}

// ---------------------------------------------------------------------------
// The durable trust ledger's host cases.
//
// WHY these run on the host: the ledger's format, its rewrite rules and the
// restore path's admission logic are pure decisions over bytes, and the host
// suite can drive all three without a device. The one leg the host cannot
// drive is the real re-validation (it opens model files and asks the kernel
// which generation a descriptor names), so the cases below inject the device
// answer as a closure -- the same seam the platform's own admission
// reconciler uses. The real device leg is the QEMU reboot journey
// (`tests/qemu/test_model_trust_reboot.py`).
// ---------------------------------------------------------------------------
#[cfg(test)]
mod trust_persistence_tests {
    extern crate std as rust_std;

    use super::*;
    use crate::backend::TrustLedgerRecord;

    /// Serializes every case that touches the process-wide trust registry, so
    /// one case's decision never stands for another's.
    fn registry_lock() -> rust_std::sync::MutexGuard<'static, ()> {
        crate::tests::TEST_CANCEL_LOCK.lock().unwrap()
    }

    fn record(path: &str, digest: u8, size: u64, generation: u64) -> TrustLedgerRecord {
        TrustLedgerRecord::new(path, [digest; 32], size, generation).expect("the record fits")
    }

    /// The journey F-2 is about: a trust decision made in one boot, the
    /// service restarted, and the run gate -- not only the listing -- now
    /// admits the model, because the decision was restored and re-validated.
    #[test]
    fn a_restart_restores_the_trust_decision_and_the_run_gate_admits() {
        let _lock = registry_lock();
        reset_provisioned_models();
        let path = "/storage/models/kokoro-82m.gguf";
        let (digest, size, generation) = ([7u8; 32], 433_590_944u64, 3u64);

        // The install decision exactly as the production flow makes it: the
        // registry holds the identity (what `trust_current_published_artifact`
        // grants), and the storage service holds the same decision in its
        // durable form (what `ledger_after_trust_record` writes).
        {
            let mut registry = PROVISIONED_MODELS.lock();
            assert!(registry.provision_artifact(path, digest, size, generation));
            assert!(registry.mark_trusted(path));
        }
        let mut ledger = [0u8; backend::TRUST_LEDGER_WINDOW_BYTES];
        let ledger_len =
            ledger_after_trust_record(&[], record(path, 7, size, generation), &mut ledger)
                .expect("the decision is recorded");

        // The restart: the process's registry is gone -- a fresh boot holds an
        // empty one -- and the restore path boot uses runs against the durable
        // ledger. The simulated device still holds exactly the publication the
        // decision named.
        reset_provisioned_models();
        assert!(
            !crate::is_model_trusted(path),
            "a fresh boot holds no trust decision of its own"
        );
        assert_eq!(
            model_trust_refusal(path),
            Some(backend::TrustRefusal::NotProvisioned),
            "before the restore the run gate refuses, which is the contradiction F-2 reports"
        );
        let mut parsed = [TrustLedgerRecord::empty(); backend::TRUST_LEDGER_MAX_RECORDS];
        let (count, refused) =
            backend::parse_trust_ledger(&ledger[..ledger_len], &mut parsed)
                .expect("the ledger is this service's own");
        assert_eq!((count, refused), (1, 0));
        let device_still_holds = |entry: &TrustLedgerRecord| {
            entry.source_str() == path && entry.expected_identity() == (digest, size, generation)
        };
        let (admitted, refused_records) =
            restore_model_trust_records(&parsed[..count], device_still_holds);
        assert_eq!((admitted, refused_records), (1, 0));

        // The run gate and the MODEL LOAD gate now agree with the device's
        // durable state: both admit the model, on the re-validated decision.
        // (The listing's "installed" state is the kernel publication's own
        // durable fact -- `tests/qemu/test_model_publication_reboot.py` proves
        // it survives a reboot -- so gate and listing no longer contradict.)
        assert!(crate::is_model_trusted(path));
        assert_eq!(model_trust_refusal(path), None);
        {
            let registry = PROVISIONED_MODELS.lock();
            assert_eq!(
                registry.expected_identity_for(path),
                Some((digest, size, generation)),
                "the restored decision does not name the identity that was made"
            );
            assert_eq!(
                registry.trust_state(path),
                Some(backend::TrustState::Trusted)
            );
        }
        // The trust this case made is this case's own.
        reset_provisioned_models();
    }

    /// A restored decision admits exactly the trust a fresh grant would: the
    /// registry state after a restore is the registry state after the install
    /// flow, field for field. WHY this matters: a restore that admitted a
    /// weaker record -- a record the run gate would later refuse, or one that
    /// skipped the registry's own binding -- would reintroduce the contradiction
    /// through the back door.
    #[test]
    fn a_restored_decision_admits_exactly_what_a_fresh_grant_admits() {
        let _lock = registry_lock();
        let path = "/data/models/gemma4-2b.gguf";
        let (digest, size, generation) = ([2u8; 32], 1024u64, 9u64);

        // The fresh grant, read as the registry states it.
        reset_provisioned_models();
        {
            let mut registry = PROVISIONED_MODELS.lock();
            assert!(registry.provision_artifact(path, digest, size, generation));
            assert!(registry.mark_trusted(path));
        }
        let fresh = {
            let registry = PROVISIONED_MODELS.lock();
            (
                registry.is_trusted(path),
                registry.expected_identity_for(path),
                registry.trust_state(path),
            )
        };

        // The same decision, restored from the ledger with a device that still
        // holds the publication.
        reset_provisioned_models();
        let mut ledger = [0u8; backend::TRUST_LEDGER_WINDOW_BYTES];
        let ledger_len =
            ledger_after_trust_record(&[], record(path, 2, size, generation), &mut ledger)
                .expect("recorded");
        let mut parsed = [TrustLedgerRecord::empty(); backend::TRUST_LEDGER_MAX_RECORDS];
        let (count, _) = backend::parse_trust_ledger(&ledger[..ledger_len], &mut parsed).expect("ledger");
        let (admitted, refused) = restore_model_trust_records(&parsed[..count], |_| true);
        assert_eq!((admitted, refused), (1, 0));
        let restored = {
            let registry = PROVISIONED_MODELS.lock();
            (
                registry.is_trusted(path),
                registry.expected_identity_for(path),
                registry.trust_state(path),
            )
        };
        assert_eq!(
            fresh, restored,
            "a restored decision is not the decision that was made"
        );
        reset_provisioned_models();
    }

    /// A model whose bytes changed does not inherit trust: the persisted
    /// decision names one identity, and the device now holds another.
    #[test]
    fn a_changed_model_does_not_inherit_trust_after_restore() {
        let _lock = registry_lock();
        reset_provisioned_models();
        let path = "/storage/models/kokoro-82m.gguf";
        let (size, generation) = (433_590_944u64, 3u64);
        let mut ledger = [0u8; backend::TRUST_LEDGER_WINDOW_BYTES];
        let ledger_len =
            ledger_after_trust_record(&[], record(path, 7, size, generation), &mut ledger)
                .expect("recorded");

        // The device now holds different bytes at the path: a different digest.
        let replaced = |entry: &TrustLedgerRecord| {
            entry.source_str() == path
                && entry.expected_identity() == ([9u8; 32], size, generation)
        };
        let mut parsed = [TrustLedgerRecord::empty(); backend::TRUST_LEDGER_MAX_RECORDS];
        let (count, _) = backend::parse_trust_ledger(&ledger[..ledger_len], &mut parsed).expect("ledger");
        let (admitted, refused) = restore_model_trust_records(&parsed[..count], replaced);
        assert_eq!((admitted, refused), (0, 1));
        assert!(!crate::is_model_trusted(path));
        assert_eq!(
            model_trust_refusal(path),
            Some(backend::TrustRefusal::NotProvisioned),
            "a changed model must refuse exactly as an untrusted model does"
        );
        reset_provisioned_models();
    }

    /// A model that is missing does not inherit trust either.
    #[test]
    fn a_missing_model_does_not_inherit_trust_after_restore() {
        let _lock = registry_lock();
        reset_provisioned_models();
        let path = "/storage/models/kokoro-82m.gguf";
        let mut ledger = [0u8; backend::TRUST_LEDGER_WINDOW_BYTES];
        let ledger_len =
            ledger_after_trust_record(&[], record(path, 7, 4096, 3), &mut ledger).expect("recorded");
        // The device holds nothing at the path: every re-validation answer is
        // "no", which is what the real validator answers for a missing file.
        let mut parsed = [TrustLedgerRecord::empty(); backend::TRUST_LEDGER_MAX_RECORDS];
        let (count, _) = backend::parse_trust_ledger(&ledger[..ledger_len], &mut parsed).expect("ledger");
        let (admitted, refused) = restore_model_trust_records(&parsed[..count], |_| false);
        assert_eq!((admitted, refused), (0, 1));
        assert!(!crate::is_model_trusted(path));
        assert_eq!(model_trust_refusal(path), Some(backend::TrustRefusal::NotProvisioned));
        reset_provisioned_models();
    }

    /// The same bytes at a later generation are a different publication, and
    /// the earlier decision does not carry over: the generation binding holds
    /// across the restart exactly as it holds within one boot.
    #[test]
    fn a_new_generation_does_not_inherit_the_earlier_decision_after_restore() {
        let _lock = registry_lock();
        reset_provisioned_models();
        let path = "/data/models/gemma4-2b.gguf";
        let (digest, size) = ([5u8; 32], 2048u64);
        let mut ledger = [0u8; backend::TRUST_LEDGER_WINDOW_BYTES];
        let ledger_len =
            ledger_after_trust_record(&[], record(path, 5, size, 4), &mut ledger).expect("recorded");
        // The device republished the same bytes at generation 5: a decision
        // about generation 4 must not admit it.
        let republished = |entry: &TrustLedgerRecord| {
            entry.source_str() == path && entry.expected_identity() == (digest, size, 5)
        };
        let mut parsed = [TrustLedgerRecord::empty(); backend::TRUST_LEDGER_MAX_RECORDS];
        let (count, _) = backend::parse_trust_ledger(&ledger[..ledger_len], &mut parsed).expect("ledger");
        let (admitted, refused) = restore_model_trust_records(&parsed[..count], republished);
        assert_eq!((admitted, refused), (0, 1));
        assert!(!crate::is_model_trusted(path));
        reset_provisioned_models();
    }

    /// A ledger line naming a path outside the model namespaces states no
    /// decision the run gate would honour, and is refused before the device is
    /// even asked -- the defense in depth for a ledger this service did not
    /// write.
    #[test]
    fn a_decision_for_a_path_outside_the_model_namespaces_is_not_admitted() {
        let _lock = registry_lock();
        reset_provisioned_models();
        let outside = record("/data/notes/not-a-model.gguf", 1, 64, 1);
        let empty = TrustLedgerRecord::empty();
        let (admitted, refused) = restore_model_trust_records(&[outside, empty], |_| true);
        assert_eq!((admitted, refused), (0, 2), "an unfit path is refused even when the device answer is yes");
        assert!(!crate::is_model_trusted("/data/notes/not-a-model.gguf"));
        reset_provisioned_models();
    }

    /// The request the inference service hands the storage service round-trips
    /// inside the kernel's 64-byte mailbox, and every bound the receiver
    /// re-checks is a bound a request must actually meet.
    #[test]
    fn the_trust_record_request_round_trips_and_refuses_what_wont_fit() {
        let mut payload = [0u8; 64];
        // The catalogue kind: a model's identifier and the generation.
        let len = build_trust_record_request(TRUST_REQUEST_KIND_CATALOGUE, "kokoro-82m", 7, &mut payload)
            .expect("the identifier fits");
        let (kind, name, generation) = parse_trust_record_request(&payload[..len]).expect("parses");
        assert_eq!(kind, TRUST_REQUEST_KIND_CATALOGUE);
        assert_eq!(name, "kokoro-82m");
        assert_eq!(generation, 7);
        // The path kind: the platform's local slot and the widest generation.
        let len = build_trust_record_request(
            TRUST_REQUEST_KIND_PATH,
            "/data/models/local_model.gguf",
            u64::MAX,
            &mut payload,
        )
        .expect("the path fits");
        let (kind, name, generation) = parse_trust_record_request(&payload[..len]).expect("parses");
        assert_eq!(kind, TRUST_REQUEST_KIND_PATH);
        assert_eq!(name, "/data/models/local_model.gguf");
        assert_eq!(generation, u64::MAX);
        // A name wider than the request's own bound is refused, not cut.
        let wide = alloc::vec![b'x'; TRUST_REQUEST_MAX_NAME_BYTES + 1];
        let wide = core::str::from_utf8(&wide).expect("text");
        assert!(build_trust_record_request(TRUST_REQUEST_KIND_PATH, wide, 1, &mut payload).is_none());
        // An empty name, a NUL, a newline and a tab are all refused.
        assert!(build_trust_record_request(TRUST_REQUEST_KIND_PATH, "", 1, &mut payload).is_none());
        assert!(build_trust_record_request(TRUST_REQUEST_KIND_PATH, "a\0b", 1, &mut payload).is_none());
        assert!(build_trust_record_request(TRUST_REQUEST_KIND_PATH, "a\nb", 1, &mut payload).is_none());
        assert!(build_trust_record_request(TRUST_REQUEST_KIND_PATH, "a\tb", 1, &mut payload).is_none());
        // An unknown kind is refused.
        assert!(build_trust_record_request(9, "a.gguf", 1, &mut payload).is_none());
        // The receiver re-checks: a truncated payload and an unknown kind each
        // state no request.
        assert!(parse_trust_record_request(&payload[..8]).is_none());
        payload[0] = 9;
        assert!(parse_trust_record_request(&payload).is_none());
    }

    /// The storage side's ledger rewrite: a later decision for a path replaces
    /// that path's line, other paths' decisions are kept, a ledger wider than
    /// the registry refuses the extra decision, and a corrupt existing line is
    /// healed rather than propagated.
    #[test]
    fn the_ledger_rewrite_replaces_a_paths_line_and_keeps_the_others() {
        let mut buf_a = [0u8; backend::TRUST_LEDGER_WINDOW_BYTES];
        let mut buf_b = [0u8; backend::TRUST_LEDGER_WINDOW_BYTES];
        // Two decisions recorded in order.
        let len = ledger_after_trust_record(&[], record("/data/models/a.gguf", 1, 100, 1), &mut buf_a)
            .expect("a fits");
        let len = ledger_after_trust_record(&buf_a[..len], record("/data/models/b.gguf", 2, 200, 2), &mut buf_b)
            .expect("b fits");
        // A later decision for `a` replaces `a`'s line; `b` survives.
        let len = ledger_after_trust_record(&buf_b[..len], record("/data/models/a.gguf", 4, 400, 9), &mut buf_a)
            .expect("a again fits");
        let mut parsed = [TrustLedgerRecord::empty(); backend::TRUST_LEDGER_MAX_RECORDS];
        let (count, refused) = backend::parse_trust_ledger(&buf_a[..len], &mut parsed).expect("ledger");
        assert_eq!((count, refused), (2, 0));
        let a = parsed.iter().find(|entry| entry.source_str() == "/data/models/a.gguf").expect("a");
        let b = parsed.iter().find(|entry| entry.source_str() == "/data/models/b.gguf").expect("b");
        assert_eq!(a.expected_identity(), ([4u8; 32], 400, 9));
        assert_eq!(b.expected_identity(), ([2u8; 32], 200, 2));

        // WHY a full ledger refuses the next decision: the registry admits four
        // models, and a fifth decision would be a decision no run gate could
        // act on. The refusal is stated, not silently dropped.
        let mut full = [0u8; backend::TRUST_LEDGER_WINDOW_BYTES];
        let mut scratch = [0u8; backend::TRUST_LEDGER_WINDOW_BYTES];
        let mut len = 0usize;
        for (index, name) in ["a", "b", "c", "d"].iter().enumerate() {
            let full_name = alloc::format!("/data/models/{}.gguf", name);
            let entry = record(&full_name, index as u8 + 10, 100, 1);
            let next = ledger_after_trust_record(&full[..len], entry, &mut scratch).expect("fits");
            full[..next].copy_from_slice(&scratch[..next]);
            len = next;
        }
        let overflow = record("/data/models/e.gguf", 99, 100, 1);
        assert!(
            ledger_after_trust_record(&full[..len], overflow, &mut buf_b).is_none(),
            "a ledger the registry cannot hold refuses the next decision"
        );

        // A corrupt existing line is healed: the valid decisions survive the
        // rewrite, the unreadable line does not.
        use alloc::format;
        let corrupt = format!(
            "{header}\n/data/models/broken.gguf\tzz\t1\t1\n",
            header = backend::TRUST_LEDGER_HEADER,
        );
        let len = ledger_after_trust_record(corrupt.as_bytes(), record("/data/models/c.gguf", 3, 300, 3), &mut buf_b)
            .expect("the rewrite fits");
        let mut parsed = [TrustLedgerRecord::empty(); backend::TRUST_LEDGER_MAX_RECORDS];
        let (count, refused) = backend::parse_trust_ledger(&buf_b[..len], &mut parsed).expect("ledger");
        assert_eq!((count, refused), (1, 0));
        assert_eq!(parsed[0].source_str(), "/data/models/c.gguf");
    }

    /// The removal half: a revoked model's line leaves the ledger, every other
    /// decision survives, and a path the ledger never named rewrites nothing.
    #[test]
    fn the_ledger_removal_drops_only_the_named_paths_line() {
        let mut buf = [0u8; backend::TRUST_LEDGER_WINDOW_BYTES];
        let mut scratch = [0u8; backend::TRUST_LEDGER_WINDOW_BYTES];
        let len = ledger_after_trust_record(&[], record("/data/models/a.gguf", 1, 100, 1), &mut buf)
            .expect("a fits");
        let len = ledger_after_trust_record(&buf[..len], record("/data/models/b.gguf", 2, 200, 2), &mut scratch)
            .expect("b fits");
        buf[..len].copy_from_slice(&scratch[..len]);
        // A path the ledger never named: nothing to rewrite.
        assert!(ledger_after_trust_removal(&buf[..len], "/data/models/zz.gguf", &mut [0u8; 8]).is_none());
        // Removing `a` keeps `b`.
        let mut out = [0u8; backend::TRUST_LEDGER_WINDOW_BYTES];
        let len = ledger_after_trust_removal(&buf[..len], "/data/models/a.gguf", &mut out).expect("removal fits");
        let mut parsed = [TrustLedgerRecord::empty(); backend::TRUST_LEDGER_MAX_RECORDS];
        let (count, refused) = backend::parse_trust_ledger(&out[..len], &mut parsed).expect("ledger");
        assert_eq!((count, refused), (1, 0));
        assert_eq!(parsed[0].source_str(), "/data/models/b.gguf");
        assert_eq!(parsed[0].expected_identity(), ([2u8; 32], 200, 2));
    }

    /// The padded rewrite: a ledger rewritten shorter than its former self is
    /// padded with newlines so no stale line survives, and a padded tail parses
    /// as no decision at all.
    #[test]
    fn a_padded_short_rewrite_leaves_no_stale_record() {
        let mut buf = [0u8; backend::TRUST_LEDGER_WINDOW_BYTES];
        let mut scratch = [0u8; backend::TRUST_LEDGER_WINDOW_BYTES];
        // The former self: two decisions.
        let old_len = ledger_after_trust_record(&[], record("/data/models/a.gguf", 1, 100, 1), &mut buf)
            .expect("a fits");
        let old_len = ledger_after_trust_record(&buf[..old_len], record("/data/models/b.gguf", 2, 200, 2), &mut scratch)
            .expect("b fits");
        buf[..old_len].copy_from_slice(&scratch[..old_len]);
        // The rewrite: one decision, over the same window, padded to the old
        // length -- what `pad_trust_ledger_write` does for the file rewrite.
        let new_len = ledger_after_trust_record(&[], record("/data/models/a.gguf", 1, 100, 1), &mut buf)
            .expect("the rewrite fits");
        assert!(new_len < old_len);
        let total = pad_trust_ledger_write(&mut buf, new_len, old_len);
        assert_eq!(total, old_len);
        let mut parsed = [TrustLedgerRecord::empty(); backend::TRUST_LEDGER_MAX_RECORDS];
        let (count, refused) = backend::parse_trust_ledger(&buf[..total], &mut parsed).expect("ledger");
        assert_eq!(
            (count, refused),
            (1, 0),
            "the padded tail states no decision and the stale line is gone"
        );
        assert_eq!(parsed[0].source_str(), "/data/models/a.gguf");
    }

    /// The framing helper the trust chokepoint consult: the request names the
    /// catalogue's identifier when the catalogue names the path, and the raw
    /// path otherwise.
    ///
    /// WHY the host case pins the fallback: the host reads no catalogue, so
    /// every path frames as the raw path -- which is the honest answer for a
    /// model the catalogue on this machine does not name. The identifier kind
    /// itself is pinned by the round-trip case above, and the device's own
    /// catalogue resolution is the QEMU journey's.
    #[test]
    fn the_request_framer_falls_back_to_the_raw_path_when_no_catalogue_names_it() {
        let mut payload = [0u8; 64];
        let len = durable_trust_request_for("/data/models/local_model.gguf", 5, &mut payload)
            .expect("the path frames");
        let (kind, name, generation) = parse_trust_record_request(&payload[..len]).expect("parses");
        assert_eq!(kind, TRUST_REQUEST_KIND_PATH);
        assert_eq!(name, "/data/models/local_model.gguf");
        assert_eq!(generation, 5);
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    // WHY one line and not three: the handler is about to exit, and the lines
    // after the first are the ones a reader of the device's transcript needs --
    // the file and the line the panic happened on. Written separately they can
    // be lost to the exit, and a panic without a place is a panic without a
    // cause.
    let mut buf = [0u8; 192];
    let prefix = b"[PANIC in system-service] ";
    buf[..prefix.len()].copy_from_slice(prefix);
    let mut cursor = prefix.len();
    if let Some(loc) = info.location() {
        let file = loc.file().as_bytes();
        let room = buf.len().saturating_sub(cursor + 12);
        let take = file.len().min(room);
        buf[cursor..cursor + take].copy_from_slice(&file[..take]);
        cursor += take;
        buf[cursor] = b':';
        cursor += 1;
        let mut line = loc.line();
        let mut digits = [0u8; 12];
        let mut index = digits.len();
        while line > 0 {
            index -= 1;
            digits[index] = b'0' + (line % 10) as u8;
            line /= 10;
        }
        let digits = &digits[index..];
        buf[cursor..cursor + digits.len()].copy_from_slice(digits);
        cursor += digits.len();
    }
    let _ = std::log(
        core::str::from_utf8(&buf[..cursor]).unwrap_or("[PANIC in system-service]"),
    );
    std::exit_with_code(139);
}

#[cfg(test)]
mod acr_component_ipc_tests {
    extern crate std as rust_std;
    use super::*;

    fn make_frame(
        kind: AcrComponentRouteKind,
        comp: &str,
        pkg: &str,
        task: u64,
    ) -> alloc::vec::Vec<u8> {
        super::build_acr_child_component_frame(kind, comp, pkg, task)
            .expect("a valid component frame")
    }

    static TEST_AUTH_KV_LOCK: rust_std::sync::Mutex<()> = rust_std::sync::Mutex::new(());

    #[test]
    fn a_component_frame_dispatched_through_the_live_le_decode_reaches_the_dispatcher() {
        // WHY: the live app-runtime loop decodes the 4-byte type LE (:2039) and
        // the coordinator writes ASCII; the dispatcher and parser must agree on
        // that LE convention. Deriving the magic here exactly as the loop does
        // pins the endianness end to end, so a BE/LE regression cannot silently
        // drop a routed frame again (the old BE constants left the live path
        // falling through to `_ => {}` while direct-call tests passed).
        let inst = interos_acr::manager::AcrAppInstance::new_with_uid(
            10001,
            42,
            0,
            "org.example.app",
            34,
            0,
            64 * 1024 * 1024,
            alloc::vec::Vec::new(),
        );
        let mut some_inst = Some(inst);
        let frame = make_frame(
            AcrComponentRouteKind::Broadcast,
            "com.victim.ACTION_PING",
            "org.example.caller",
            43,
        );
        let live_magic = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]);
        assert_eq!(live_magic, 0x5343_5242, "BRCS decoded LE");
        let via_le = dispatch_acr_component_command(&mut some_inst, live_magic, &frame);
        assert!(
            !matches!(via_le, Err("magic_mismatch") | Err("unknown_component_magic")),
            "LE dispatch must reach the dispatcher, got {via_le:?}",
        );
        // WHY the mirrored BE case: the test is only meaningful if it also
        // rejects the wrong endianness, so the convention is pinned both ways.
        let via_be = dispatch_acr_component_command(&mut some_inst, 0x4252_4353, &frame);
        assert_eq!(via_be, Err("magic_mismatch"), "BE magic must be rejected against the LE frame");
        assert!(some_inst.is_some(), "instance restored after dispatch");
    }

    #[test]
    fn acr_component_command_requires_instance_and_valid_payloads() {
        // A valid version-1 frame for an external caller (task 43 != the
        // instance's task 42), so the payload checks below are reached through
        // the wire format the coordinator actually sends.
        let valid_svce = |name: &str| {
            make_frame(
                AcrComponentRouteKind::ServiceStart,
                name,
                "org.example.caller",
                43,
            )
        };

        let mut none_inst = None;
        assert_eq!(
            dispatch_acr_component_command(&mut none_inst, 0x4543_5653, &valid_svce(".Sync")),
            Err("no_instance")
        );

        let inst = interos_acr::manager::AcrAppInstance::new_with_uid(
            10001,
            42,
            0,
            "org.example.app",
            34,
            0,
            64 * 1024 * 1024,
            alloc::vec::Vec::new(),
        );
        let mut some_inst = Some(inst);
        assert_eq!(
            dispatch_acr_component_command(&mut some_inst, 0x4543_5653, &valid_svce(".Missing")),
            Err("service_start_failed")
        );
        assert!(some_inst.is_some(), "instance must always be restored after dispatch");

        // ACR-04: a frame whose caller block is truncated, oversized, or names
        // task 0 refuses before the instance is touched -- and the instance
        // survives every refusal untouched.
        let brcs_with_caller = |action: &str| {
            make_frame(
                AcrComponentRouteKind::Broadcast,
                action,
                "org.example.caller",
                43,
            )
        };
        let truncated = &brcs_with_caller("com.victim.ACTION_PING")[..12];
        assert_eq!(
            dispatch_acr_component_command(&mut some_inst, 0x5343_5242, truncated),
            Err("malformed_caller_frame")
        );
        let mut lying_len = brcs_with_caller("com.victim.ACTION_PING");
        lying_len[5] = 200; // claims a package longer than the payload carries
        assert_eq!(
            dispatch_acr_component_command(&mut some_inst, 0x5343_5242, &lying_len),
            Err("malformed_caller_frame")
        );
        let mut task_zero = brcs_with_caller("com.victim.ACTION_PING");
        // Zero the kernel task id: task 0 is the primordial kernel thread.
        for byte in task_zero
            .iter_mut()
            .skip(6 + "org.example.caller".len())
            .take(8)
        {
            *byte = 0;
        }
        assert_eq!(
            dispatch_acr_component_command(&mut some_inst, 0x5343_5242, &task_zero),
            Err("malformed_caller_frame")
        );
        let mut wrong_version = brcs_with_caller("com.victim.ACTION_PING");
        wrong_version[4] = 2;
        assert_eq!(
            dispatch_acr_component_command(&mut some_inst, 0x5343_5242, &wrong_version),
            Err("unsupported_frame_version")
        );
        assert!(some_inst.is_some(), "a refused frame must not consume the instance");

        // Valid caller block, empty command body: the body checks still apply.
        let empty_action = make_frame(
            AcrComponentRouteKind::Broadcast,
            "",
            "org.example.caller",
            43,
        );
        assert_eq!(
            dispatch_acr_component_command(&mut some_inst, 0x5343_5242, &empty_action),
            Err("invalid_broadcast_payload")
        );
        let empty_authority = make_frame(
            AcrComponentRouteKind::ProviderQuery,
            "",
            "org.example.caller",
            43,
        );
        assert_eq!(
            dispatch_acr_component_command(&mut some_inst, 0x564F_5250, &empty_authority),
            Err("invalid_provider_payload")
        );
        assert!(some_inst.is_some(), "instance must always be restored after dispatch");
    }

    #[test]
    fn acr_child_component_frame_round_trips_the_kernel_attested_caller() {
        // WHY the round trip is the contract: the coordinator stamps the
        // frame from the kernel-attested sender identity, and the target must
        // read back exactly that identity -- package and task id -- or the
        // caller it enforces is not the caller that asked.
        let frame = make_frame(
            AcrComponentRouteKind::ServiceStart,
            ".GuardedService",
            "com.authorized.caller",
            103,
        );
        // The exact wire layout is pinned, byte for byte:
        // [magic(4)][version(1)][pkg_len(1)][pkg][task_id(8 LE)][op(1)][name]
        let mut expected = alloc::vec::Vec::new();
        expected.extend_from_slice(b"SVCE");
        expected.push(1); // frame version
        expected.push(21); // "com.authorized.caller" is 21 bytes
        expected.extend_from_slice(b"com.authorized.caller");
        expected.extend_from_slice(&103u64.to_le_bytes());
        expected.push(1); // service op: start
        expected.extend_from_slice(b".GuardedService");
        assert_eq!(frame, expected);

        let parsed = parse_acr_child_component_frame(&frame).expect("valid frame parses");
        assert_eq!(parsed.package, "com.authorized.caller");
        assert_eq!(parsed.task_id, 103);
        assert_eq!(parsed.body, b"\x01.GuardedService".as_slice());

        // The other four service ops and the broadcast/provider bodies carry
        // the same caller block; the body keeps its per-magic shape.
        for (op, kind) in [
            (2u8, AcrComponentRouteKind::ServiceStop),
            (3, AcrComponentRouteKind::ServiceBind),
            (4, AcrComponentRouteKind::ServiceUnbind),
        ] {
            let frame = make_frame(
                kind,
                ".GuardedService",
                "com.authorized.caller",
                103,
            );
            let parsed = parse_acr_child_component_frame(&frame).expect("valid frame parses");
            assert_eq!(parsed.task_id, 103);
            assert_eq!(parsed.body[0], op);
            assert_eq!(&parsed.body[1..], b".GuardedService");
        }
        let frame = make_frame(
            AcrComponentRouteKind::Broadcast,
            "com.victim.ACTION_PING",
            "com.authorized.caller",
            103,
        );
        assert_eq!(&frame[..4], b"BRCS");
        let parsed = parse_acr_child_component_frame(&frame).expect("valid frame parses");
        assert_eq!(parsed.body, b"com.victim.ACTION_PING");
        let frame = make_frame(
            AcrComponentRouteKind::ProviderQuery,
            "com.victim.notes",
            "com.authorized.caller",
            103,
        );
        assert_eq!(&frame[..4], b"PROV");
        let parsed = parse_acr_child_component_frame(&frame).expect("valid frame parses");
        assert_eq!(parsed.body, b"com.victim.notes");
    }

    #[test]
    fn acr_child_component_frame_refuses_malformed_caller_blocks() {
        // WHY each refusal exists: the frame is checked, not trusted. A
        // truncated frame, a length byte that lies, a task-0 caller, an
        // unknown version, or a package the platform's own rule rejects must
        // each refuse with an honest status and never read past the payload.
        let good = make_frame(
            AcrComponentRouteKind::ServiceStart,
            ".Svc",
            "org.example.caller",
            42,
        );

        // Truncated: the caller block claims a package the payload lacks.
        assert_eq!(
            parse_acr_child_component_frame(&good[..10]).err(),
            Some("malformed_caller_frame")
        );
        // Oversized length byte.
        let mut lying = good.clone();
        lying[5] = 250;
        assert_eq!(
            parse_acr_child_component_frame(&lying).err(),
            Some("malformed_caller_frame")
        );
        // Caller task id 0: the primordial kernel thread is not an app caller.
        let mut zero_task = good.clone();
        let task_off = 6 + "org.example.caller".len();
        for byte in zero_task.iter_mut().skip(task_off).take(8) {
            *byte = 0;
        }
        assert_eq!(
            parse_acr_child_component_frame(&zero_task).err(),
            Some("malformed_caller_frame")
        );
        // Unknown frame version.
        let mut versioned = good.clone();
        versioned[4] = 9;
        assert_eq!(
            parse_acr_child_component_frame(&versioned).err(),
            Some("unsupported_frame_version")
        );
        // Empty package.
        let empty_pkg = make_frame(
            AcrComponentRouteKind::ServiceStart,
            ".Svc",
            "",
            42,
        );
        assert_eq!(
            parse_acr_child_component_frame(&empty_pkg).err(),
            Some("invalid_caller_package")
        );
        // A package the platform's rule rejects (single segment, path-like).
        for bad_pkg in ["singlesegment", "org.example../etc", "org.1nvalid.x"] {
            let frame = make_frame(
                AcrComponentRouteKind::ServiceStart,
                ".Svc",
                bad_pkg,
                42,
            );
            assert_eq!(
                parse_acr_child_component_frame(&frame).err(),
                Some("invalid_caller_package"),
                "package {bad_pkg} must fail the platform's identity rule"
            );
        }
        // Bare magic, no caller block at all.
        assert_eq!(
            parse_acr_child_component_frame(b"SVCE").err(),
            Some("malformed_caller_frame")
        );
    }

    #[test]
    fn a_child_frame_must_match_the_requested_command_magic() {
        let brcs = make_frame(
            AcrComponentRouteKind::Broadcast,
            "com.victim.ACTION_PING",
            "org.example.caller",
            43,
        );
        assert_eq!(
            parse_acr_child_component_frame_expected(0x4543_5653, &brcs).err(),
            Some("magic_mismatch"),
            "a broadcast frame must not be read as a service command"
        );
        let svce = make_frame(
            AcrComponentRouteKind::ServiceStart,
            ".Svc",
            "org.example.caller",
            43,
        );
        assert_eq!(
            parse_acr_child_component_frame_expected(0x5343_5242, &svce).err(),
            Some("magic_mismatch"),
            "a service frame must not be read as a broadcast"
        );

        // The dispatcher refuses before it takes the instance or touches it.
        let inst = interos_acr::manager::AcrAppInstance::new_with_uid(
            10001,
            42,
            0,
            "org.example.target",
            34,
            0,
            64 * 1024 * 1024,
            alloc::vec::Vec::new(),
        );
        let mut some_inst = Some(inst);
        assert_eq!(
            dispatch_acr_component_command(&mut some_inst, 0x4543_5653, &brcs),
            Err("magic_mismatch")
        );
        assert!(some_inst.is_some(), "a refused frame must not consume the instance");
    }

    #[test]
    fn the_child_frame_ipc_limit_refuses_only_oversized_frames() {
        let small = make_frame(
            AcrComponentRouteKind::Broadcast,
            "com.victim.ACTION_PING",
            "org.example.caller",
            43,
        );
        assert!(super::child_frame_fits_ipc(&small));
        let big = make_frame(
            AcrComponentRouteKind::Broadcast,
            &"a".repeat(200),
            "org.example.caller",
            43,
        );
        assert!(
            !super::child_frame_fits_ipc(&big),
            "a frame above the kernel's 64-byte IPC limit must be refused before send"
        );
    }

    #[test]
    fn coordinator_resolves_the_full_registered_package_for_a_long_name() {
        // The kernel's identity struct carries the package in a fixed 32-byte
        // field, while the platform accepts APK names up to 128 bytes. A long
        // caller stamped from the raw identity would be truncated and authorized
        // under a different name than the registry granted. The coordinator
        // resolves the full registered name from the kernel-attested task id.
        use interos_android_format::manifest::DeclaredComponents;

        let long_package = "com.example.a.really.long.package.name.over.thirtytwo.bytes";
        assert!(long_package.len() > 32);
        let truncated: alloc::string::String = long_package.chars().take(32).collect();
        assert_ne!(truncated, long_package);

        let mut coord = AcrComponentCoordinator::new();
        coord.register_app(
            long_package,
            4242,
            10001,
            DeclaredComponents::default(),
            alloc::vec![alloc::string::String::from("android.permission.CAMERA")],
        );
        assert_eq!(
            coord.registered_package_for_task(4242),
            Some(long_package),
            "the full registered name must survive the 32-byte kernel identity field"
        );
        assert_eq!(
            coord.registered_package_for_task(1),
            None,
            "an unmapped task id must not resolve to a stale or truncated name"
        );
    }

    #[test]
    fn acrd_component_coordinator_enforces_exported_and_permissions() {
        use interos_android_format::manifest::{
            DeclaredComponents, IntentFilter, ProviderDeclaration, ReceiverDeclaration,
            ServiceDeclaration,
        };

        let mut coord = AcrComponentCoordinator::new();
        let target_components = DeclaredComponents {
            services: alloc::vec![
                ServiceDeclaration {
                    name: alloc::string::String::from(".PrivateService"),
                    class_name: alloc::string::String::from("com.victim.app.PrivateService"),
                    exported: Some(false),
                    enabled: Some(true),
                    permission: None,
                    intent_filters: alloc::vec::Vec::new(),
                },
                ServiceDeclaration {
                    name: alloc::string::String::from(".GuardedService"),
                    class_name: alloc::string::String::from("com.victim.app.GuardedService"),
                    exported: Some(true),
                    enabled: Some(true),
                    permission: Some(alloc::string::String::from("com.victim.PERM_SYNC")),
                    intent_filters: alloc::vec::Vec::new(),
                },
            ],
            receivers: alloc::vec![ReceiverDeclaration {
                name: alloc::string::String::from(".BootReceiver"),
                class_name: alloc::string::String::from("com.victim.app.BootReceiver"),
                exported: None,
                enabled: Some(true),
                permission: None,
                intent_filters: alloc::vec![IntentFilter {
                    actions: alloc::vec![alloc::string::String::from("com.victim.ACTION_PING")],
                    categories: alloc::vec::Vec::new(),
                    schemes: alloc::vec::Vec::new(),
                    mime_types: alloc::vec::Vec::new(),
                }],
            }],
            providers: alloc::vec![ProviderDeclaration {
                name: alloc::string::String::from(".NotesProvider"),
                class_name: alloc::string::String::from("com.victim.app.NotesProvider"),
                exported: Some(true),
                enabled: Some(true),
                read_permission: Some(alloc::string::String::from("com.victim.READ_NOTES")),
                write_permission: None,
                authorities: alloc::vec![alloc::string::String::from("com.victim.notes")],
            }],
        };

        // ACR-03: the registry holds what the audit GRANTED. The
        // "authorized" caller's entry is the granted set -- the permissions
        // the platform's audit approved for it -- and the route decisions
        // below consult exactly this set, never a manifest's declarations.
        coord.register_app("com.victim.app", 101, 10001, target_components, alloc::vec::Vec::new());
        coord.register_app(
            "com.unprivileged.caller",
            102,
            10002,
            DeclaredComponents::default(),
            alloc::vec::Vec::new(),
        );
        coord.register_app(
            "com.authorized.caller",
            103,
            10003,
            DeclaredComponents::default(),
            alloc::vec![
                alloc::string::String::from("com.victim.PERM_SYNC"),
                alloc::string::String::from("com.victim.READ_NOTES"),
            ],
        );

        // Same-app access to non-exported service succeeds.
        assert_eq!(
            coord.authorize_route(
                Some("com.victim.app"),
                false,
                AcrComponentRouteKind::ServiceStart,
                "com.victim.app",
                ".PrivateService",
            ),
            Ok(101)
        );
        // Cross-app access to non-exported service is refused.
        assert_eq!(
            coord.authorize_route(
                Some("com.authorized.caller"),
                false,
                AcrComponentRouteKind::ServiceStart,
                "com.victim.app",
                ".PrivateService",
            ),
            Err(AcrComponentRouteStatus::NotExported)
        );
        // Cross-app access to exported guarded service without permission is refused.
        assert_eq!(
            coord.authorize_route(
                Some("com.unprivileged.caller"),
                false,
                AcrComponentRouteKind::ServiceStart,
                "com.victim.app",
                ".GuardedService",
            ),
            Err(AcrComponentRouteStatus::PermissionDenied)
        );
        // Cross-app access with declared permission routes to target task and builds SVCE frame.
        assert_eq!(
            coord.authorize_route(
                Some("com.authorized.caller"),
                false,
                AcrComponentRouteKind::ServiceStart,
                "com.victim.app",
                ".GuardedService",
            ),
            Ok(101)
        );
        // The forwarded frame carries the real caller's kernel-attested
        // identity beside the command (ACR-04), in the pinned wire layout.
        assert_eq!(
            make_frame(
                AcrComponentRouteKind::ServiceStart,
                ".GuardedService",
                "com.authorized.caller",
                103,
            ),
            [
                b'S', b'V', b'C', b'E', 0x01, 0x15, b'c', b'o', b'm', b'.', b'a', b'u', b't',
                b'h', b'o', b'r', b'i', b'z', b'e', b'd', b'.', b'c', b'a', b'l', b'l', b'e',
                b'r', 0x67, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, b'.', b'G', b'u',
                b'a', b'r', b'd', b'e', b'd', b'S', b'e', b'r', b'v', b'i', b'c', b'e',
            ]
        );
        // Exported broadcast via intent filter and guarded provider query enforce permissions.
        assert_eq!(
            coord.authorize_route(
                Some("com.unprivileged.caller"),
                false,
                AcrComponentRouteKind::Broadcast,
                "com.victim.app",
                "com.victim.ACTION_PING",
            ),
            Ok(101)
        );
        assert_eq!(
            coord.authorize_route(
                Some("com.unprivileged.caller"),
                false,
                AcrComponentRouteKind::ProviderQuery,
                "com.victim.app",
                "com.victim.notes",
            ),
            Err(AcrComponentRouteStatus::PermissionDenied)
        );
        assert_eq!(
            coord.authorize_route(
                Some("com.authorized.caller"),
                false,
                AcrComponentRouteKind::ProviderQuery,
                "com.victim.app",
                "com.victim.notes",
            ),
            Ok(101)
        );
        assert_eq!(
            make_frame(
                AcrComponentRouteKind::ProviderQuery,
                "com.victim.notes",
                "com.authorized.caller",
                103,
            ),
            [
                b'P', b'R', b'O', b'V', 0x01, 0x15, b'c', b'o', b'm', b'.', b'a', b'u', b't',
                b'h', b'o', b'r', b'i', b'z', b'e', b'd', b'.', b'c', b'a', b'l', b'l', b'e',
                b'r', 0x67, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, b'c', b'o', b'm', b'.',
                b'v', b'i', b'c', b't', b'i', b'm', b'.', b'n', b'o', b't', b'e', b's',
            ]
        );
    }

    #[test]
    fn acrd_registry_refuses_declared_but_denied_permissions() {
        // ACR-03, hostile scenario (a): an attacker DECLARES a permission the
        // audit does not grant. The registration-time audit derives the
        // registry's grants from the same manifest the attacker wrote; the
        // denied declaration never reaches the registry, so the route that
        // requires it is refused with PermissionDenied -- while the route the
        // audit DID grant routes. The chain here is the production chain:
        // signed fixture manifest -> audit_and_create_container -> registry ->
        // authorize_route.
        use interos_android_format::apk::{create_signed_test_apk, ApkPackage};

        let attacker_apk = create_signed_test_apk(
            "com.attacker.app",
            &[
                "android.permission.CAMERA",       // allowlisted: granted
                "android.permission.SEND_SMS",     // not allowlisted: denied
                "android.permission.INSTALL_PACKAGES", // forbidden ambient: whole-container refusal
            ],
        );
        // WHY the forbidden declaration is part of this fixture: an attacker
        // declaring ambient authority must not merely lose that one request --
        // the audit refuses the whole container, so registration itself is a
        // refusal point and no registry entry can exist at all.
        let attacker_pkg = ApkPackage::parse(&attacker_apk).expect("parse attacker APK");
        let attacker_profile = attacker_pkg.audit_and_create_container(10004);
        assert_eq!(
            attacker_profile.status,
            interos_android_format::apk::AcrAuditStatus::AmbientAuthorityDenied,
            "a forbidden ambient declaration refuses the whole container"
        );

        // A second attacker that declares only non-forbidden permissions: one
        // granted, one denied. Its registry entry carries ONLY the grant.
        let mixed_apk = create_signed_test_apk(
            "com.mixed.attacker",
            &["android.permission.CAMERA", "android.permission.SEND_SMS"],
        );
        let mixed_pkg = ApkPackage::parse(&mixed_apk).expect("parse mixed APK");
        let mixed_profile = mixed_pkg.audit_and_create_container(10005);
        assert_eq!(
            mixed_profile.status,
            interos_android_format::apk::AcrAuditStatus::Approved
        );
        assert_eq!(
            mixed_profile.granted_permissions,
            alloc::vec![alloc::string::String::from("android.permission.CAMERA")],
            "the registry derives only from granted permissions"
        );

        let mut coord = AcrComponentCoordinator::new();
        use interos_android_format::manifest::{
            DeclaredComponents, ServiceDeclaration,
        };
        let guarded_components = DeclaredComponents {
            services: alloc::vec![
                ServiceDeclaration {
                    name: alloc::string::String::from(".CameraService"),
                    class_name: alloc::string::String::from("com.victim.app.CameraService"),
                    exported: Some(true),
                    enabled: Some(true),
                    permission: Some(alloc::string::String::from("android.permission.CAMERA")),
                    intent_filters: alloc::vec::Vec::new(),
                },
                ServiceDeclaration {
                    name: alloc::string::String::from(".SmsService"),
                    class_name: alloc::string::String::from("com.victim.app.SmsService"),
                    exported: Some(true),
                    enabled: Some(true),
                    permission: Some(alloc::string::String::from("android.permission.SEND_SMS")),
                    intent_filters: alloc::vec::Vec::new(),
                },
            ],
            receivers: alloc::vec::Vec::new(),
            providers: alloc::vec::Vec::new(),
        };
        coord.register_app(
            "com.victim.app",
            101,
            10001,
            guarded_components,
            alloc::vec::Vec::new(),
        );
        coord.register_app(
            "com.mixed.attacker",
            105,
            10005,
            DeclaredComponents::default(),
            mixed_profile.granted_permissions,
        );

        // The granted permission routes...
        assert_eq!(
            coord.authorize_route(
                Some("com.mixed.attacker"),
                false,
                AcrComponentRouteKind::ServiceStart,
                "com.victim.app",
                ".CameraService",
            ),
            Ok(101),
        );
        // ...and the declared-but-denied one does not, however loudly the
        // manifest asked for it.
        assert_eq!(
            coord.authorize_route(
                Some("com.mixed.attacker"),
                false,
                AcrComponentRouteKind::ServiceStart,
                "com.victim.app",
                ".SmsService",
            ),
            Err(AcrComponentRouteStatus::PermissionDenied),
        );
    }

    #[test]
    fn layer_two_rechecks_exported_and_enabled_for_external_packages() {
        // ACR-04, Layer 2: the target's OWN parsed manifest is the only
        // authority a frame-dispatched caller meets. A buggy or compromised
        // frame -- one that names a plausible package, or even the target's
        // own package -- cannot force a non-exported or disabled component.
        // The target does NOT re-verify the caller's grants: that is Layer
        // 1's documented responsibility (acrd's kernel-registered registry,
        // derived only from kernel-verified artifacts).
        use interos_acr::manager::{
            AcrAppInstance, AcrError, AcrManager, ComponentCaller, IntentRequest,
        };
        use interos_android_format::manifest::{DeclaredComponents, ServiceDeclaration};

        let mut target = AcrAppInstance::new_with_uid(
            10001,
            42,
            10001,
            "org.example.target",
            34,
            0,
            64 * 1024 * 1024,
            alloc::vec::Vec::new(),
        );
        target.declared_components = DeclaredComponents {
            services: alloc::vec![
                ServiceDeclaration {
                    name: alloc::string::String::from(".PrivateService"),
                    class_name: alloc::string::String::from("org.example.target.PrivateService"),
                    exported: Some(false),
                    enabled: Some(true),
                    permission: None,
                    intent_filters: alloc::vec::Vec::new(),
                },
                ServiceDeclaration {
                    name: alloc::string::String::from(".DisabledService"),
                    class_name: alloc::string::String::from("org.example.target.DisabledService"),
                    exported: Some(true),
                    enabled: Some(false),
                    permission: None,
                    intent_filters: alloc::vec::Vec::new(),
                },
                ServiceDeclaration {
                    name: alloc::string::String::from(".OpenService"),
                    class_name: alloc::string::String::from("org.example.target.OpenService"),
                    exported: Some(true),
                    enabled: Some(true),
                    permission: None,
                    intent_filters: alloc::vec::Vec::new(),
                },
                ServiceDeclaration {
                    name: alloc::string::String::from(".GuardedOpenService"),
                    class_name: alloc::string::String::from("org.example.target.GuardedOpenService"),
                    exported: Some(true),
                    enabled: Some(true),
                    permission: Some(alloc::string::String::from("org.example.PERF")),
                    intent_filters: alloc::vec::Vec::new(),
                },
            ],
            receivers: alloc::vec::Vec::new(),
            providers: alloc::vec::Vec::new(),
        };
        let mut mgr = AcrManager::new();
        mgr.apps.insert(10001, target);

        let external = ComponentCaller::ExternalPackage {
            package: alloc::string::String::from("org.example.attacker"),
            task_id: 77,
        };

        // Non-exported: refused at Layer 2.
        assert!(matches!(
            mgr.resolve_service_intent(
                external.clone(),
                10001,
                &IntentRequest::explicit("", ".PrivateService"),
            ),
            Err(AcrError::ComponentNotExported)
        ));
        // WHY the spoofed-package case matters: the frame's caller package is
        // a coordinator stamp, not a kernel attestation at this layer, so an
        // ExternalPackage that names the target's own package gets NO
        // same-package exemption. Same-task callers arrive as App, selected
        // by the kernel-attested task id at dispatch.
        let spoofed = ComponentCaller::ExternalPackage {
            package: alloc::string::String::from("org.example.target"),
            task_id: 78,
        };
        assert!(matches!(
            mgr.resolve_service_intent(
                spoofed,
                10001,
                &IntentRequest::explicit("", ".PrivateService"),
            ),
            Err(AcrError::ComponentNotExported)
        ));
        // Disabled: refused before the caller is even consulted.
        assert!(matches!(
            mgr.resolve_service_intent(
                external.clone(),
                10001,
                &IntentRequest::explicit("", ".DisabledService"),
            ),
            Err(AcrError::ComponentDisabled)
        ));
        // Exported + enabled: allowed.
        assert!(
            mgr.resolve_service_intent(
                external.clone(),
                10001,
                &IntentRequest::explicit("", ".OpenService"),
            )
            .is_ok(),
            "an exported+enabled component resolves for an external caller"
        );
        // WHY the guarded component still resolves: the target does not
        // re-verify the caller's grants -- the required permission was
        // Layer 1's decision, made by acrd's registry from kernel-verified
        // artifacts before the frame was ever built. (Who started the
        // component is recorded by the dispatch layer's attribution log,
        // pinned by tests/test_acr_permission_wiring_contract.py.)
        assert!(
            mgr.resolve_service_intent(
                external,
                10001,
                &IntentRequest::explicit("", ".GuardedOpenService"),
            )
            .is_ok(),
            "Layer 2 enforces the declaration, not the caller's grants"
        );
        // Same-task callers are unaffected: App(own pid) reaches the
        // instance's own non-exported components.
        assert!(
            mgr.resolve_service_intent(
                ComponentCaller::App(10001),
                10001,
                &IntentRequest::explicit("", ".PrivateService"),
            )
            .is_ok(),
            "a same-task App caller is unaffected by the exported check"
        );
    }

    /// The production child loop must dispatch the guest's own Looper work.
    ///
    /// WHY this is the case that matters: the loop pumps `inst.looper`, which is
    /// the manager's queue, and `Looper::loop_once` invokes nothing. A guest
    /// `Handler.post` enqueues into `vm.main_looper`, and `pump_looper` is the
    /// only path that drains that queue and invokes the guest's callback -- so
    /// before this was wired, a posted Runnable reported `true` and never ran,
    /// and an application's deferred work accumulated with nothing dispatching
    /// it.
    ///
    /// WHAT IS COVERED: the guest queue's posting path, the delayed-message
    /// deadline, and the dispatch itself, driven through the same
    /// `dispatch_framework_method` API a guest's bytecode reaches. What is NOT
    /// covered here is the production `run_acr_app_runtime` frame loop, because
    /// it is a `no_main` daemon that reads the kernel's candidate store and
    /// blocks on IPC; the call it makes is the one this case pins.
    #[test]
    fn the_acr_child_loop_pumps_the_guest_looper_the_manager_queue_does_not() {
        // The Runnable the guest posts, compiled into a DEX the runtime can
        // resolve: `pump_looper` looks for the object's class in the DEX's
        // method list and invokes `run` on it.
        let dex_bytes = interos_android_format::dex::create_test_dex(
            "Lorg/interos/MyRunnable;",
            "run",
            "ran",
        );
        let dex = interos_android_format::dex::DexPackage::parse(&dex_bytes)
            .expect("the guest's own DEX parses");

        let mut vm = interos_acr::runtime::DalvikVmState::new();

        // The queue the guest posts into is the VM's, and it starts empty.
        assert_eq!(
            vm.main_looper.queue.len(),
            0,
            "a fresh guest has posted nothing yet"
        );

        // A Handler bound to the guest's own main Looper, then two posts: one
        // due now and one delayed past this frame's tick.
        let looper = vm
            .dispatch_framework_method(&dex, "Landroid/os/Looper;", "getMainLooper", &[], &[])
            .expect("the guest's main Looper exists");
        let handler = vm
            .allocate_object("Landroid/os/Handler;")
            .expect("a Handler object");
        vm.dispatch_framework_method(
            &dex,
            "Landroid/os/Handler;",
            "<init>",
            &[0, 1],
            &[handler, looper],
        )
        .expect("the Handler binds to that Looper");

        let due_now = vm
            .allocate_object("Lorg/interos/MyRunnable;")
            .expect("a Runnable object");
        let due_later = vm
            .allocate_object("Lorg/interos/MyRunnable;")
            .expect("a second Runnable object");
        vm.dispatch_framework_method(
            &dex,
            "Landroid/os/Handler;",
            "postDelayed",
            &[0, 1, 2, 3],
            &[handler, due_later, 50, 0],
        )
        .expect("a delayed post is accepted");
        vm.dispatch_framework_method(
            &dex,
            "Landroid/os/Handler;",
            "post",
            &[0, 1],
            &[handler, due_now],
        )
        .expect("an immediate post is accepted");

        assert_eq!(
            vm.main_looper.queue.len(),
            2,
            "the guest's posts are on the VM's queue, not the manager's"
        );

        // The production loop's order: the scheduler slice stamps the tick the
        // deadlines are measured against, then the pump drains what is due.
        vm.wake_timed_waiters(10);
        let dispatched = vm.pump_looper(&dex).expect("the pump runs");
        assert_eq!(
            dispatched, 1,
            "the Runnable due at this tick is dispatched and the delayed one is not"
        );
        assert_eq!(
            vm.main_looper.queue.len(),
            1,
            "the delayed Runnable is still queued for a later frame"
        );

        // The delayed message runs on the frame its deadline falls in, which is
        // the whole of a delayed task's contract.
        vm.wake_timed_waiters(50);
        assert_eq!(vm.pump_looper(&dex).expect("the pump runs"), 1);
        assert_eq!(
            vm.main_looper.queue.len(),
            0,
            "nothing is left queued once its deadline has passed"
        );
        assert_eq!(
            vm.main_looper.messages_dispatched, 2,
            "each accepted message is dispatched exactly once"
        );
    }

    /// The child path refuses a DEX that fails the bytecode audit BEFORE the
    /// DEX can be attached to the VM.
    ///
    /// WHY this case exists: parsing a DEX validates its structure and
    /// checksum, not its instruction stream. A crafted DEX with an illegal
    /// opcode or an out-of-range branch used to reach the VM's attach points
    /// in the production child loop and fail -- if at all -- inside the
    /// interpreter at execution time. The admission seam `admit_child_dex`
    /// now runs the SAME bytecode audit the host `install_and_launch` path
    /// runs, so the child refuses such a DEX at launch with a named error,
    /// exactly as the host path refuses it.
    ///
    /// WHAT IS COVERED: the seam the child loop calls for every shipped DEX
    /// -- a DEX that parses but fails the audit is refused with the named
    /// `AuditFailed` error (so no `DexPackage` exists to attach or run), a
    /// malformed file with `ParseFailed`, and a well-formed DEX is admitted
    /// (the positive control below). WHAT IS NOT COVERED here: the full
    /// `run_acr_app_runtime` daemon loop, which is a `no_main` task that
    /// reads the kernel's candidate store and blocks on IPC -- the same
    /// ceiling the looper case above documents. The source pin
    /// `child_runtime_audits_every_dex_before_vm_attach` proves the loop
    /// consults this seam for every DEX and that every VM attach sits
    /// downstream of it.
    #[test]
    fn the_child_dex_seam_refuses_an_unaudited_dex_before_vm_attach() {
        // Fixture in the dex.rs audit-test style: a well-formed DEX whose
        // first instruction byte is replaced with the unused Dalvik opcode
        // 0x3E, with the Adler-32 checksum recomputed so the STRUCTURE still
        // parses. The refusal must therefore come from the audit's
        // instruction walk -- not from the parser -- which is exactly the
        // gap the child path used to have.
        let mut raw = interos_android_format::dex::create_test_dex(
            "Lorg/interos/Child;",
            "onCreate",
            "child",
        );
        let parsed = interos_android_format::dex::DexPackage::parse(&raw)
            .expect("the unmodified fixture parses");
        let code_offset = parsed.methods[0].code_offset;
        raw[code_offset + 16] = 0x3E;
        let checksum = interos_android_format::dex::compute_adler32(&raw[12..]);
        raw[8..12].copy_from_slice(&checksum.to_le_bytes());

        // The corrupted DEX still parses: magic, structure, and checksum are
        // valid; only the instruction stream is illegal.
        assert!(
            interos_android_format::dex::DexPackage::parse(&raw).is_ok(),
            "the fixture must parse so the refusal provably comes from the audit"
        );

        // The seam refuses it with the named audit error: no DexPackage is
        // produced, so the loop's attach points (downstream of the seam) can
        // never see it and the lifecycle can never run it.
        match admit_child_dex(&raw) {
            Err(ChildDexAdmissionError::AuditFailed) => {}
            Ok(_) => panic!(
                "the child seam must refuse an unaudited DEX, but it was admitted"
            ),
            Err(other) => panic!(
                "the child seam must refuse an unaudited DEX with AuditFailed, got {other:?}"
            ),
        }

        // Mirroring the child loop's decision shape -- the VM receives a DEX
        // only from the seam's Ok arm -- a refused DEX leaves nothing to
        // attach and nothing to run.
        let mut vm = interos_acr::runtime::DalvikVmState::new();
        let mut attached = false;
        if let Ok(dex) = admit_child_dex(&raw) {
            vm.set_primary_dex(dex);
            attached = true;
        }
        assert!(!attached, "a refused DEX is never attached to the VM");

        // A malformed file is refused with its own named error, distinct
        // from the audit refusal.
        match admit_child_dex(b"not a dex file at all") {
            Err(ChildDexAdmissionError::ParseFailed) => {}
            Ok(_) => panic!(
                "the child seam must refuse a malformed DEX, but it was admitted"
            ),
            Err(other) => panic!(
                "the child seam must refuse a malformed DEX with ParseFailed, got {other:?}"
            ),
        }
    }

    /// Positive control for the child DEX admission seam: a well-formed DEX
    /// -- the same fixture the runtime lifecycle and looper cases use --
    /// passes the seam, so the audit added to the child path does not
    /// false-positive on the DEX real applications ship.
    #[test]
    fn the_child_dex_seam_admits_a_well_formed_dex() {
        let raw =
            interos_android_format::dex::create_test_dex("Lorg/interos/Child;", "onCreate", "child");
        match admit_child_dex(&raw) {
            Ok(dex) => assert!(
                dex.methods.iter().any(|m| m.method_name == "onCreate"),
                "the admitted DEX is the application's own parse"
            ),
            Err(err) => panic!("a well-formed DEX must pass the child seam, got {err:?}"),
        }
    }

    /// The input router keeps the gestures the shell depends on.
    #[test]
    fn acr_input_router_preserves_pan_cancel_scroll_and_key_sync() {
        use interos_acr::view::{LayoutDimension, MeasureMode, MeasureSpec, View, ViewGroupKind, ViewType};

        let mut inst = interos_acr::manager::AcrAppInstance::new_with_uid(
            10001, 42, 0, "org.example.input", 34, 0, 64 * 1024 * 1024, alloc::vec::Vec::new(),
        );
        let mut sv = View::new(1, ViewType::ViewGroup { kind: ViewGroupKind::ScrollView, children: alloc::vec::Vec::new() });
        sv.layout_width = LayoutDimension::Exact(300);
        sv.layout_height = LayoutDimension::Exact(400);

        let mut col = View::linear_layout(2, true);
        col.layout_width = LayoutDimension::Exact(300);
        col.layout_height = LayoutDimension::Exact(900);

        let mut ed = View::new(10, ViewType::EditText { hint: alloc::string::String::from("Name"), text: alloc::string::String::new() });
        ed.is_clickable = true;
        ed.layout_width = LayoutDimension::Exact(240);
        ed.layout_height = LayoutDimension::Exact(50);

        let mut btn = View::button(11, "Save", 14, 0xFFFFFFFF);
        btn.layout_width = LayoutDimension::Exact(240);
        btn.layout_height = LayoutDimension::Exact(50);

        col.add_child(ed);
        col.add_child(btn);
        sv.add_child(col);
        sv.measure(MeasureSpec::make(300, MeasureMode::Exactly), MeasureSpec::make(400, MeasureMode::Exactly));
        sv.layout(0, 0, 300, 400);

        inst.root_view = Some(sv);
        let mut instance = Some(inst);

        // Pan (kind=4) over button must NOT fire a synthetic click!
        let pan_evt = std::InputEvent { kind: 4, x: 50, y: 70, dx: 0, dy: -120, scale_milli: 1000 };
        assert!(route_acr_input_event(&mut instance, &pan_evt, 10).unwrap());
        assert_eq!(instance.as_ref().unwrap().root_view.as_ref().unwrap().scroll_y, 120);
        if let ViewType::ViewGroup { children, .. } = &instance.as_ref().unwrap().root_view.as_ref().unwrap().view_type {
            if let ViewType::ViewGroup { children: col_children, .. } = &children[0].view_type {
                assert_eq!(col_children[1].clicked_count, 0, "Pan must not fire synthetic click");
            }
        }

        // Scroll back to top, tap EditText (kind=1), and type Unicode + backspace (kind=11)
        let pan_up = std::InputEvent { kind: 4, x: 50, y: 70, dx: 0, dy: 120, scale_milli: 1000 };
        assert!(route_acr_input_event(&mut instance, &pan_up, 20).unwrap());
        assert_eq!(instance.as_ref().unwrap().root_view.as_ref().unwrap().scroll_y, 0);

        let tap_ed = std::InputEvent { kind: 1, x: 50, y: 20, dx: 0, dy: 0, scale_milli: 1000 };
        assert!(route_acr_input_event(&mut instance, &tap_ed, 30).unwrap());
        assert_eq!(instance.as_ref().unwrap().root_view.as_ref().unwrap().focused_edit_text(), Some((10, "")));

        for ch in ['O', 'K', '!', '\x08'] {
            let key_evt = std::InputEvent { kind: std::INPUT_EVENT_KIND_KEY, x: ch as u32, y: 0, dx: 0, dy: 0, scale_milli: 1000 };
            assert!(route_acr_input_event(&mut instance, &key_evt, 40).unwrap());
        }
        assert_eq!(instance.as_ref().unwrap().root_view.as_ref().unwrap().focused_edit_text(), Some((10, "OK")));

        // Cancel (kind=9) on button must NOT increment clicked_count
        let cancel_evt = std::InputEvent { kind: 9, x: 50, y: 70, dx: 0, dy: 0, scale_milli: 1000 };
        assert!(route_acr_input_event(&mut instance, &cancel_evt, 50).unwrap());
        if let ViewType::ViewGroup { children, .. } = &instance.as_ref().unwrap().root_view.as_ref().unwrap().view_type {
            if let ViewType::ViewGroup { children: col_children, .. } = &children[0].view_type {
                assert_eq!(col_children[1].clicked_count, 0, "Cancel must not fire click");
            }
        }
    }

    #[test]
    fn test_rank_search_index_with_vector_uses_hybrid_lexical_and_neural_fusion() {
        let mut index = rag::RagIndex::new(true);
        assert!(index.bind_neural_artifact([0x55u8; 32], 1, 1024, 100));

        let mut vec_match = [0i8; rag::RAG_VECTOR_DIM];
        vec_match[0] = 100;
        let mut chunk_a = rag::RagChunk::default();
        chunk_a.id = 1;
        chunk_a.vector_space = rag::VectorSpace::NeuralGemmaQ7;
        chunk_a.source_path[..16].copy_from_slice(b"/notes/alpha.txt");
        chunk_a.source_path_len = 16;
        chunk_a.text[..16].copy_from_slice(b"budget rent note");
        chunk_a.text_len = 16;
        chunk_a.embedding = vec_match;
        assert!(index.add_chunk(chunk_a));

        let mut chunk_b = rag::RagChunk::default();
        chunk_b.id = 2;
        chunk_b.vector_space = rag::VectorSpace::NeuralGemmaQ7;
        chunk_b.source_path[..15].copy_from_slice(b"/notes/beta.txt");
        chunk_b.source_path_len = 15;
        chunk_b.text[..15].copy_from_slice(b"unrelated topic");
        chunk_b.text_len = 15;
        chunk_b.embedding = vec_match;
        assert!(index.add_chunk(chunk_b));

        let mut out = [rag::RagMatch::default(); 2];
        let count = rank_search_index_with_vector(
            &index,
            b"rent",
            &vec_match,
            rag::RAG_VECTOR_DIM,
            2,
            10,
            &mut out,
        );
        assert_eq!(count, 2);
        assert_eq!(out[0].chunk_id, 1);
        assert!(out[0].score_q15 > out[1].score_q15);
    }

    #[test]
    fn test_voice_asr_vad_and_mel_pipeline_and_tts_pcm16_synthesis() {
        // Silence returns None from VAD.
        let silence = [0i16; 800];
        let mut norm_buf = [0.0f32; 1024];
        let mut mel_frames = [[0.0f32; inference::speech::WHISPER_N_MELS]; 8];
        assert!(extract_voice_asr_features(&silence, &mut norm_buf, &mut mel_frames).is_none());

        // Active 16 kHz speech tone returns VAD span and Whisper mel frames.
        let mut speech_pcm = [0i16; 960];
        for (i, slot) in speech_pcm[160..800].iter_mut().enumerate() {
            let s = inference::f32_sin(2.0 * core::f32::consts::PI * 1000.0 * (i as f32) / 16_000.0);
            *slot = (s * 16384.0) as i16;
        }
        let (vad_start, vad_end, frames) =
            extract_voice_asr_features(&speech_pcm, &mut norm_buf, &mut mel_frames)
                .expect("voice activity detected");
        assert!(vad_start <= 240);
        assert!(vad_end >= 640);
        assert!(frames >= 2);

        // Kokoro TTS synthesis produces real non-zero PCM16 energy.
        let mut mags = [[0.0f32; inference::speech::KOKORO_ISTFT_FREQS]; 6];
        let mut phases = [[0.0f32; inference::speech::KOKORO_ISTFT_FREQS]; 6];
        for frame_idx in 0..6 {
            mags[frame_idx][2] = 2.5;
            phases[frame_idx][2] = (frame_idx as f32) * core::f32::consts::PI;
        }
        let mut float_scratch = [0.0f32; 64];
        let mut norm_scratch = [0.0f32; 64];
        let mut pcm16 = [0i16; 64];
        let written = synthesize_kokoro_tts_audio(
            &mags,
            &phases,
            &mut float_scratch,
            &mut norm_scratch,
            &mut pcm16,
        )
        .expect("tts synthesis succeeds");
        assert_eq!(written, 45);
        assert!(pcm16[..written].iter().any(|&s| s.abs() > 1000));
    }

    #[test]
    fn test_streamed_speech_asr_and_kokoro_tts_lifecycle() {
        let silence = [0i16; 640];
        let mut norm_buf = [0.0f32; 1024];
        let mut mel_frames = [[0.0f32; inference::speech::WHISPER_N_MELS]; 8];
        assert!(extract_voice_asr_features_streamed(&silence, &mut norm_buf, &mut mel_frames).is_none());

        // Short voiced segment (<400 samples) still emits 1 flushed finite mel frame.
        let mut short_pcm = [0i16; 640];
        for (i, slot) in short_pcm[160..440].iter_mut().enumerate() {
            let s = inference::f32_sin(2.0 * core::f32::consts::PI * 800.0 * (i as f32) / 16_000.0);
            *slot = (s * 16384.0) as i16;
        }
        let (_, _, frames) =
            extract_voice_asr_features_streamed(&short_pcm, &mut norm_buf, &mut mel_frames)
                .expect("streamed VAD + flush emits frame");
        assert!(frames >= 1);
        assert!(mel_frames[0].iter().all(|v| v.is_finite()));

        // Streamed Kokoro TTS matches batch synthesis length and rejects mismatched/short outputs.
        let mut mags = [[0.0f32; inference::speech::KOKORO_ISTFT_FREQS]; 6];
        let mut phases = [[0.0f32; inference::speech::KOKORO_ISTFT_FREQS]; 6];
        for frame_idx in 0..6 {
            mags[frame_idx][2] = 2.5;
            phases[frame_idx][2] = (frame_idx as f32) * core::f32::consts::PI;
        }
        let mut pcm_streamed = [0i16; 64];
        let written = synthesize_kokoro_tts_streamed(&mags, &phases, &mut pcm_streamed)
            .expect("streamed tts succeeds");
        assert_eq!(written, 45);
        assert!(pcm_streamed[..written].iter().any(|&s| s.abs() > 1000));

        assert!(matches!(
            synthesize_kokoro_tts_streamed(&mags, &phases[..5], &mut pcm_streamed),
            Err(inference::InferenceError::BufferTooSmall)
        ));
        assert!(matches!(
            synthesize_kokoro_tts_streamed(&mags, &phases, &mut pcm_streamed[..10]),
            Err(inference::InferenceError::BufferTooSmall)
        ));
    }

    #[test]
    fn test_upsert_search_document_neural_replaces_evicts_and_compacts() {
        let mut index = rag::RagIndex::new(true);
        let mut embed = |text: &[u8]| -> Option<[i8; rag::RAG_VECTOR_DIM]> {
            let mut v = [0i8; rag::RAG_VECTOR_DIM];
            v[0] = (text.first().copied().unwrap_or(1) % 100) as i8 + 1;
            Some(v)
        };

        // Negative: unbound neural index rejects upsert.
        assert_eq!(
            upsert_search_document_neural(&mut index, b"/storage/notes/a.txt", b"hello", 2, &mut embed),
            0
        );

        assert!(index.bind_neural_artifact([0x44u8; 32], 1, 1024, 10));
        // Negative: excluded path is refused.
        assert_eq!(
            upsert_search_document_neural(&mut index, b"/vault/secret.txt", b"secret", 2, &mut embed),
            0
        );

        // Fill index to capacity across 48 distinct documents.
        for i in 0..rag::MAX_RAG_CHUNKS {
            let path = alloc::format!("/storage/notes/doc_{i}.txt");
            let added = upsert_search_document_neural(
                &mut index,
                path.as_bytes(),
                b"initial content",
                1,
                &mut embed,
            );
            assert_eq!(added, 1);
        }
        assert_eq!(index.count, rag::MAX_RAG_CHUNKS);
        assert_eq!(index.remaining_capacity(), 0);

        // Upsert at full capacity evicts oldest document (doc_0.txt) and inserts new doc.
        let added_new = upsert_search_document_neural(
            &mut index,
            b"/storage/notes/latest.txt",
            b"brand new content",
            1,
            &mut embed,
        );
        assert_eq!(added_new, 1);
        assert_eq!(index.count, rag::MAX_RAG_CHUNKS);
        assert!(!index.has_document(b"/storage/notes/doc_0.txt"));
        assert!(index.has_document(b"/storage/notes/latest.txt"));
    }

    #[test]
    fn test_resident_kv_cache_reuse_and_invalidation() {
        let _lock = TEST_AUTH_KV_LOCK.lock().unwrap();
        invalidate_resident_kv_cache();
        let cfg = inference::ModelConfig::default_test_config();
        let epoch_a = current_auth_epoch();
        let owner_a = Some(KvCacheOwner {
            model_handle: 101,
            user_id: 0,
            principal_id: 10,
            task_id: 21,
            auth_epoch: epoch_a,
        });

        let (mut kv1, reused1) = take_or_alloc_resident_kv_cache(owner_a, true, &cfg).expect("cold alloc");
        assert!(!reused1);
        kv1.record_token(0, 7);
        kv1.record_token(1, 9);
        store_resident_kv_cache(owner_a, true, kv1);

        // Same owner + unlocked + same model_handle + same auth_epoch -> warm reuse.
        let (kv2, reused2) = take_or_alloc_resident_kv_cache(owner_a, true, &cfg).expect("warm reuse");
        assert!(reused2);
        assert_eq!(kv2.cached_tokens(), &[7, 9]);
        store_resident_kv_cache(owner_a, true, kv2);

        // Adversarial 1: Cross-user switch (user_id 0 -> 1) must refuse reuse and zero.
        let owner_other_user = Some(KvCacheOwner {
            model_handle: 101,
            user_id: 1,
            principal_id: 10,
            task_id: 21,
            auth_epoch: current_auth_epoch(),
        });
        let (kv_u, reused_u) = take_or_alloc_resident_kv_cache(owner_other_user, true, &cfg).expect("other user");
        assert!(!reused_u);
        assert!(kv_u.cached_tokens().is_empty());

        // Adversarial 2: Cross-principal / cross-app (principal_id 10 -> 11) must refuse reuse.
        let mut kv_seed = kv_u;
        kv_seed.record_token(0, 5);
        store_resident_kv_cache(owner_a, true, kv_seed);
        let owner_other_principal = Some(KvCacheOwner {
            model_handle: 101,
            user_id: 0,
            principal_id: 11,
            task_id: 21,
            auth_epoch: current_auth_epoch(),
        });
        let (kv_p, reused_p) = take_or_alloc_resident_kv_cache(owner_other_principal, true, &cfg).expect("other principal");
        assert!(!reused_p);
        assert!(kv_p.cached_tokens().is_empty());

        // Adversarial 3: Cross-task (task_id 21 -> 22) must refuse reuse.
        let mut kv_seed2 = kv_p;
        kv_seed2.record_token(0, 6);
        store_resident_kv_cache(owner_a, true, kv_seed2);
        let owner_other_task = Some(KvCacheOwner {
            model_handle: 101,
            user_id: 0,
            principal_id: 10,
            task_id: 22,
            auth_epoch: current_auth_epoch(),
        });
        let (kv_t, reused_t) = take_or_alloc_resident_kv_cache(owner_other_task, true, &cfg).expect("other task");
        assert!(!reused_t);
        assert!(kv_t.cached_tokens().is_empty());

        // Adversarial 4: Device lock (unlocked = false) must deny reuse and refuse storing.
        let mut kv_seed3 = kv_t;
        kv_seed3.record_token(0, 8);
        store_resident_kv_cache(owner_a, true, kv_seed3);
        let (kv_locked, reused_locked) = take_or_alloc_resident_kv_cache(owner_a, false, &cfg).expect("locked");
        assert!(!reused_locked);
        assert!(kv_locked.cached_tokens().is_empty());
        store_resident_kv_cache(owner_a, false, kv_locked);
        let owner_after_lock = Some(KvCacheOwner {
            model_handle: 101,
            user_id: 0,
            principal_id: 10,
            task_id: 21,
            auth_epoch: current_auth_epoch(),
        });
        let (_kv_after_lock, reused_after_lock) = take_or_alloc_resident_kv_cache(owner_after_lock, true, &cfg).expect("after lock");
        assert!(!reused_after_lock);

        // Adversarial 5: Unauthenticated caller (None) cannot store or reuse.
        let mut kv_anon = take_or_alloc_resident_kv_cache(None, true, &cfg).expect("anon").0;
        kv_anon.record_token(0, 3);
        store_resident_kv_cache(None, true, kv_anon);
        let (_kv_anon2, reused_anon) = take_or_alloc_resident_kv_cache(None, true, &cfg).expect("anon2");
        assert!(!reused_anon);

        // User/task/model invalidation helpers clear matching owner only.
        let owner_b = Some(KvCacheOwner {
            model_handle: 202,
            user_id: 2,
            principal_id: 30,
            task_id: 40,
            auth_epoch: current_auth_epoch(),
        });
        let kv_b = take_or_alloc_resident_kv_cache(owner_b, true, &cfg).expect("owner_b").0;
        store_resident_kv_cache(owner_b, true, kv_b);
        invalidate_resident_kv_cache_for_user(0);
        let (kv_b2, reused_b2) = take_or_alloc_resident_kv_cache(owner_b, true, &cfg).expect("b preserved");
        assert!(reused_b2);
        store_resident_kv_cache(owner_b, true, kv_b2);
        invalidate_resident_kv_cache_for_task(40);
        let (_kv_b3, reused_b3) = take_or_alloc_resident_kv_cache(owner_b, true, &cfg).expect("b cleared");
        assert!(!reused_b3);
        invalidate_resident_kv_cache();
    }

    #[test]
    fn test_redacted_token_log_omits_raw_token_text_and_keeps_acceptance_prefix() {
        let answer = b"a secret answer";
        let digest = sha256_hex(answer);
        let line = format_redacted_token_log(3, 14, &digest);
        assert!(line.starts_with("[aid] transformer: token 3 is generated:"));
        assert!(!line.contains("secret"));
        // WHY the digest is the answer's own: an acceptance run on another
        // machine has to be able to say whether the device produced the
        // reference answer, and a redacted answer can still be proved by a
        // commitment to its bytes.
        let digest = std::crypto::Sha256::digest(answer);
        let expected_bytes = sha256_hex(answer);
        let expected = core::str::from_utf8(&expected_bytes).unwrap();
        assert_eq!(
            line,
            alloc::format!(
                "[aid] transformer: token 3 is generated: [redacted; 14 bytes; answer digest sha256:{expected}]"
            )
        );
        assert_eq!(expected.len(), 64);
        assert_eq!(digest.len(), 32);
    }

    /// WHY the digest commits to the bytes and not to their count: a run that
    /// produced a different sentence of the same length would have the same
    /// count, and the commitment has to tell those two runs apart.
    #[test]
    fn test_the_answer_digest_tells_two_answers_of_the_same_length_apart() {
        let first = sha256_hex(b"! How are you doing today");
        let second = sha256_hex(b"! How are you doing tomorow");
        assert_ne!(first, second);
        assert_eq!(first.len(), 64);
        assert_eq!(second.len(), 64);
        // WHY the empty answer has a digest too: a run that produced nothing is
        // a run, and its commitment must not be the commitment of no run at all.
        assert_ne!(sha256_hex(b""), first);
    }

    /// The running commitment must equal the one-shot commitment over the same
    /// bytes, for every way the answer could have been cut into pieces.
    ///
    /// WHY this is the case that matters: the redacted token log's digest is what
    /// an acceptance run on another machine compares the device's answer by, and
    /// that published reference is produced by the HOST path as the one-shot
    /// digest of the whole answer (`weights.rs`' `sha256_hex(&text)`). A running
    /// state that arrived at a different 32 bytes would leave the recorded run's
    /// evidence resting on a digest the device no longer prints, and nothing
    /// else in the tree would notice -- the old test only proved the digest
    /// tells two *different* answers apart, which says nothing about two
    /// *routes to the same* answer.
    ///
    /// WHY the boundaries are spelled out: SHA-256 absorbs input in 64-byte
    /// blocks, so the sequences that stress the incremental path are the ones
    /// that straddle a block edge or a buffer-fill edge. A commitment that only
    /// agreed for whole-block input would still be wrong for a run whose first
    /// token landed mid-block.
    #[test]
    fn the_running_answer_digest_equals_the_one_shot_digest_of_the_same_bytes() {
        // An empty answer, a one-byte answer, a whole 64-byte block, one byte
        // past a block, and something long enough to cross several blocks --
        // each computed as the one-shot digest the host reference uses.
        let whole = b"a longer answer that crosses several sha256 blocks, because the run's own tokens do not care where the block edges fall";
        let sequences: [&[u8]; 5] = [b"", b"!", &whole[..64], &whole[..65], whole];

        for (index, answer) in sequences.iter().enumerate() {
            let one_shot = sha256_hex(answer);
            let mut running = RunningAnswerDigest::new();
            running.absorb(answer);
            assert_eq!(
                running.hex(),
                one_shot,
                "sequence {} ({} bytes) absorbed whole must match its one-shot digest",
                index,
                answer.len()
            );
        }

        // WHICH the empty answer is: a commitment to nothing is still a
        // commitment, and it must not be a special case that only the one-shot
        // path reaches.
        assert_eq!(
            RunningAnswerDigest::new().hex(),
            RunningAnswerDigest::new().hex(),
            "a fresh state must be reproducible, or the commitment is not a function of the bytes"
        );
        assert_eq!(
            RunningAnswerDigest::new().hex(),
            sha256_hex(b""),
            "an empty running commitment is the digest of nothing"
        );

        // THE SAME ANSWER, CUT EVERY WAY: the bytes the device produced are the
        // bytes whichever way the pieces were cut, so the digest must not move.
        // The device's own pieces are one per decoded token, and a token can be
        // one byte or `MAX_PIECE_BYTES` of them, so the cuts exercised here are
        // one byte at a time, a whole block at a time, and sizes that leave the
        // hasher's buffer partly filled at the end of the answer.
        let cuts: [usize; 6] = [1, 7, 63, 64, 65, whole.len() - 1];
        for cut in cuts {
            if cut == 0 || cut > whole.len() {
                continue;
            }
            let mut running = RunningAnswerDigest::new();
            let mut absorbed = 0usize;
            while absorbed < whole.len() {
                let end = (absorbed + cut).min(whole.len());
                running.absorb(&whole[absorbed..end]);
                absorbed = end;
            }
            assert_eq!(
                running.len(),
                whole.len(),
                "the state must have absorbed every byte"
            );
            assert_eq!(
                running.hex(),
                sha256_hex(whole),
                "the same bytes cut into pieces of {} must commit to the same digest",
                cut
            );
        }
    }

    #[test]
    fn test_auth_epoch_lock_then_unlock_invalidates_kv_cache_and_blocks_republish() {
        let _lock = TEST_AUTH_KV_LOCK.lock().unwrap();
        invalidate_resident_kv_cache();
        let cfg = inference::ModelConfig::default_test_config();

        // Establish unlocked foreground user 1000.
        let epoch_initial = observe_auth_state_snapshot(1000, Some(std::UserLockState::Unlocked));
        let owner_before_lock = KvCacheOwner {
            model_handle: 501,
            user_id: 1000,
            principal_id: 77,
            task_id: 88,
            auth_epoch: epoch_initial,
        };

        let (mut kv, reused) =
            take_or_alloc_resident_kv_cache(Some(owner_before_lock), true, &cfg).expect("cold");
        assert!(!reused);
        kv.record_token(0, 42);
        store_resident_kv_cache(Some(owner_before_lock), true, kv);

        // Lock then immediately unlock user 1000 before the stale owner returns.
        let epoch_locked = observe_auth_state_snapshot(1000, Some(std::UserLockState::Locked));
        assert!(epoch_locked > epoch_initial);
        let epoch_unlocked = observe_auth_state_snapshot(1000, Some(std::UserLockState::Unlocked));
        assert!(epoch_unlocked > epoch_locked);

        // Even though user 1000 is unlocked again, stale owner_before_lock cannot reuse...
        let (kv_stale, reused_stale) =
            take_or_alloc_resident_kv_cache(Some(owner_before_lock), true, &cfg).expect("stale miss");
        assert!(!reused_stale);
        assert!(kv_stale.cached_tokens().is_empty());

        // ...and cannot republish KV state even if unlocked == true is passed!
        let mut kv_tainted = kv_stale;
        kv_tainted.record_token(0, 99);
        store_resident_kv_cache(Some(owner_before_lock), true, kv_tainted);

        let owner_fresh = KvCacheOwner {
            model_handle: 501,
            user_id: 1000,
            principal_id: 77,
            task_id: 88,
            auth_epoch: current_auth_epoch(),
        };
        let (kv_after, reused_after) =
            take_or_alloc_resident_kv_cache(Some(owner_fresh), true, &cfg).expect("after");
        assert!(!reused_after, "stale KV cache must never be republished across lock/unlock");
        assert!(kv_after.cached_tokens().is_empty());
        invalidate_resident_kv_cache();
    }

    #[test]
    fn test_auth_epoch_active_generation_lock_unlock_prevents_kv_republish_and_delivery() {
        let _lock = TEST_AUTH_KV_LOCK.lock().unwrap();
        invalidate_resident_kv_cache();
        let cfg = inference::ModelConfig::default_test_config();

        // Scenario 1: Lock -> Unlock during an active generation run.
        let start_epoch = observe_auth_state_snapshot(1000, Some(std::UserLockState::Unlocked));
        let owner = KvCacheOwner {
            model_handle: 700,
            user_id: 1000,
            principal_id: 12,
            task_id: 34,
            auth_epoch: start_epoch,
        };
        let active = ActiveGenerationAuth::new(Some(owner), start_epoch);
        assert!(active.is_valid(true));

        let (mut kv_run1, _) =
            take_or_alloc_resident_kv_cache(Some(owner), true, &cfg).expect("run1 alloc");
        kv_run1.record_token(0, 11);
        let mut generated1 = alloc::vec::Vec::from(b"sensitive secret reply".as_slice());

        // Adversarial transition: lock -> unlock while generation was in flight.
        let _ = observe_auth_state_snapshot(1000, Some(std::UserLockState::Locked));
        let _ = observe_auth_state_snapshot(1000, Some(std::UserLockState::Unlocked));

        assert!(
            !active.is_valid(true),
            "in-flight generation must be invalidated after lock-then-unlock even if unlocked again"
        );
        let delivered1 = active.finish_kv_and_authorize_delivery(
            true,
            true,
            kv_run1,
            &mut generated1,
        );
        assert!(!delivered1, "response delivery must be refused after lock-then-unlock");
        assert!(generated1.iter().all(|&b| b == 0), "generated bytes must be zeroed");

        // Fresh turn with new epoch must see cold KV cache (no stale KV republished).
        let fresh_epoch = current_auth_epoch();
        let fresh_owner = KvCacheOwner {
            model_handle: 700,
            user_id: 1000,
            principal_id: 12,
            task_id: 34,
            auth_epoch: fresh_epoch,
        };
        let (kv_fresh, reused_fresh) =
            take_or_alloc_resident_kv_cache(Some(fresh_owner), true, &cfg).expect("fresh");
        assert!(!reused_fresh);
        assert!(kv_fresh.cached_tokens().is_empty());

        // Scenario 2: User switch (1000 -> 1001 -> 1000) during active generation.
        let active2 = ActiveGenerationAuth::new(Some(fresh_owner), fresh_epoch);
        let mut kv_run2 = kv_fresh;
        kv_run2.record_token(0, 22);
        let mut generated2 = alloc::vec::Vec::from(b"another secret".as_slice());
        let _ = observe_auth_state_snapshot(1001, Some(std::UserLockState::Unlocked));
        let _ = observe_auth_state_snapshot(1000, Some(std::UserLockState::Unlocked));
        assert!(!active2.is_valid(true));
        assert!(!active2.finish_kv_and_authorize_delivery(true, true, kv_run2, &mut generated2));
        assert!(generated2.iter().all(|&b| b == 0));

        // Scenario 3: Logout (1000 -> 0 -> 1000) during active generation.
        let epoch3 = current_auth_epoch();
        let owner3 = KvCacheOwner {
            model_handle: 700,
            user_id: 1000,
            principal_id: 12,
            task_id: 34,
            auth_epoch: epoch3,
        };
        let active3 = ActiveGenerationAuth::new(Some(owner3), epoch3);
        let (mut kv_run3, _) =
            take_or_alloc_resident_kv_cache(Some(owner3), true, &cfg).expect("run3");
        kv_run3.record_token(0, 33);
        let mut generated3 = alloc::vec::Vec::from(b"logout secret".as_slice());
        let _ = observe_auth_state_snapshot(0, None);
        let _ = observe_auth_state_snapshot(1000, Some(std::UserLockState::Unlocked));
        assert!(!active3.is_valid(true));
        assert!(!active3.finish_kv_and_authorize_delivery(true, true, kv_run3, &mut generated3));
        assert!(generated3.iter().all(|&b| b == 0));

        invalidate_resident_kv_cache();
    }

    #[test]
    fn test_gemma4_e2b_streamed_admission_promotes_valid_registry_entries_and_blocks_invalid() {
        let mut gemma4_info = gguf::GgufModelInfo::empty();
        gemma4_info.architecture[..6].copy_from_slice(b"gemma4");
        gemma4_info.architecture_reading = gguf::StringReading::Read(6);
        gemma4_info.hidden_dim = Some(1536);
        gemma4_info.num_layers = Some(35);
        gemma4_info.num_heads = Some(8);
        gemma4_info.num_kv_heads = Some(1);
        gemma4_info.head_dim = Some(512);
        gemma4_info.head_dim_swa = Some(256);
        gemma4_info.value_length = Some(512);
        gemma4_info.value_length_swa = Some(256);
        gemma4_info.shared_kv_layers = Some(20);
        gemma4_info.sliding_window = Some(512);
        gemma4_info.embedding_length_per_layer_input = Some(256);
        gemma4_info.final_logit_softcapping = Some(30.0);
        gemma4_info.vocab_size = Some(262_144);
        gemma4_info.context_length = Some(131_072);
        for i in 0..35 {
            gemma4_info.ffn_per_layer.values[i] = if i < 15 { 6144 } else { 12288 };
            gemma4_info.sliding_window_pattern.values[i] = (i % 5) != 4;
        }
        gemma4_info.ffn_per_layer.len = 35;
        gemma4_info.sliding_window_pattern.len = 35;

        // Post-vocab identity supplies general.file_type = 2 (Q4_0) as in Gemma 4 E2B.
        let mut post_vocab_identity = gguf::GgufFileIdentity::empty();
        post_vocab_identity.file_type = Some(2);
        gemma4_info.merge_identity(&post_vocab_identity);

        let address_budget_2gb =
            inference::compute_dynamic_address_space_budget(2 * 1024 * 1024 * 1024);
        assert!(is_streamed_gemma4_executable_against(
            &gemma4_info,
            address_budget_2gb,
            inference::SCRATCH_BYTE_BUDGET,
        ));

        // Invalid/non-gemma4 or unwalkable metadata must never be admitted.
        let mut wrong_arch = gemma4_info;
        wrong_arch.architecture[..6].copy_from_slice(b"gemma2");
        assert!(!is_streamed_gemma4_executable_against(
            &wrong_arch,
            address_budget_2gb,
            inference::SCRATCH_BYTE_BUDGET,
        ));
        let mut unwalkable = gemma4_info;
        unwalkable.attention_causal = Some(false);
        assert!(!is_streamed_gemma4_executable_against(
            &unwalkable,
            address_budget_2gb,
            inference::SCRATCH_BYTE_BUDGET,
        ));

        let catalogue_json = br#"{"version":1,"models":[
            {"id":"gemma-4-e2b-it-qat-mobile-q2k","display_name":"Gemma 4 E2B","format":"gguf","architecture":"gemma4",
             "digest":"0a5bbc20f91f92da96ab4870fa71b356c45b8500a7b8b9c3e0eb48359b72da28",
             "size_bytes":2186186784,"role":"generative-text","device_path":"/data/models/gemma4-mobile-lite.gguf",
             "admission":"artifact-only","refusal_reason":"no verified token yet"},
            {"id":"gemma-4-e2b-mtp-drafter","display_name":"Gemma 4 E2B MTP","format":"gguf","architecture":"gemma4-assistant",
             "digest":"586f2460b909008640981ec34060aa864e03c144fbabfb3173c4335087e4aae0",
             "size_bytes":59235648,"role":"planning","device_path":"/storage/models/gemma-4-e2b-mtp-drafter.gguf",
             "admission":"artifact-only","refusal_reason":"drafter only"}]}"#;
        let mut entries = [catalogue::ModelEntry::EMPTY; catalogue::MAX_MODELS];
        let count = catalogue::parse(catalogue_json, &mut entries);
        assert_eq!(count, 2);

        // Absent E2B artifact stays artifact-only even if streamed check would pass.
        entries[0].state = catalogue::STATE_ABSENT;
        entries[1].state = catalogue::STATE_INSTALLED;
        assert!(!reconcile_streamed_registry_admissions_with(
            &mut entries,
            count,
            |_| true,
        ));
        assert_eq!(entries[0].admission, catalogue::ADMISSION_ARTIFACT_ONLY);
        assert_eq!(entries[1].admission, catalogue::ADMISSION_ARTIFACT_ONLY);

        // Installed/present E2B artifact whose GGUF fails streamed admission stays artifact-only.
        entries[0].state = catalogue::STATE_INSTALLED;
        assert!(!reconcile_streamed_registry_admissions_with(
            &mut entries,
            count,
            |_| false,
        ));
        assert_eq!(entries[0].admission, catalogue::ADMISSION_ARTIFACT_ONLY);

        // Installed valid E2B artifact is promoted to ADMISSION_ADMITTED, while drafter stays artifact-only.
        assert!(reconcile_streamed_registry_admissions_with(
            &mut entries,
            count,
            |path| {
                path == "/data/models/gemma4-mobile-lite.gguf"
                    && is_streamed_gemma4_executable_against(
                        &gemma4_info,
                        address_budget_2gb,
                        inference::SCRATCH_BYTE_BUDGET,
                    )
            },
        ));
        assert_eq!(entries[0].admission, catalogue::ADMISSION_ADMITTED);
        assert_eq!(entries[0].refusal_reason_len, 0);
        assert_eq!(entries[1].admission, catalogue::ADMISSION_ARTIFACT_ONLY);

        // WHY the drafter is relieved of its role guard as well: the entry above
        // is refused twice -- by its `planning` role at the role check, which
        // short-circuits before the architecture test is ever reached, and by
        // the architecture test itself. A case that only moves its bytes to
        // installed and its probe to `true` would prove the first and never
        // reach the second, so the guard that has to hold when the catalogue
        // relabels the module would be the one nobody has tested. This case
        // takes the role away and leaves the architecture as the only
        // remaining refusal, which is the state an editor who widens the
        // architecture test into a family match would create on purpose.
        let mut drafter_with_generative_role = entries[1];
        drafter_with_generative_role.role = catalogue::ROLE_GENERATIVE_TEXT;
        let mut role_relieved = [drafter_with_generative_role, drafter_with_generative_role];
        assert!(!reconcile_streamed_registry_admissions_with(
            &mut role_relieved,
            1,
            |_| true,
        ));
        assert_eq!(
            role_relieved[0].admission,
            catalogue::ADMISSION_ARTIFACT_ONLY,
            "an auxiliary module must not be promoted because it says it is generative"
        );
        // WHY the same entry with a generative architecture is promoted: the
        // refusal above is the module's architecture and nothing else, so a
        // genuine generative entry of the same shape still goes through. The
        // architecture family prefix alone would have carried the drafter.
        let mut promoted = drafter_with_generative_role;
        promoted.architecture[..6].copy_from_slice(STREAMED_GENERATIVE_ARCHITECTURE.as_bytes());
        promoted.architecture_len = 6;
        let mut arch_relieved = [promoted, promoted];
        assert!(reconcile_streamed_registry_admissions_with(
            &mut arch_relieved,
            1,
            |_| true,
        ));
        assert_eq!(arch_relieved[0].admission, catalogue::ADMISSION_ADMITTED);
        // WHY the file-level gate is checked here too: the promotion gate reads the
        // catalogue's own `architecture` field, and the engine's own streamed gate
        // reads the header the file declares. The drafter's header declares
        // `gemma4-assistant` (`models/registry.json`: "Its header declares
        // gemma4-assistant because that is the auxiliary module's own
        // architecture"), so the same exclusion has to hold on both routes, from
        // the same exact test, or the guard would depend on which side of the
        // comparison the bytes arrived from.
        let drafter_architecture = b"gemma4-assistant";
        let mut drafter_info = gguf::GgufModelInfo::empty();
        drafter_info.architecture[..drafter_architecture.len()]
            .copy_from_slice(drafter_architecture);
        drafter_info.architecture_reading =
            gguf::StringReading::Read(drafter_architecture.len());
        assert!(!is_streamed_gemma4_executable_against(
            &drafter_info,
            address_budget_2gb,
            inference::SCRATCH_BYTE_BUDGET,
        ));
        // WHY the generative graph is still walkable through the same gate: the
        // exclusion is the auxiliary module's architecture and nothing else, so
        // a genuine `gemma4` file of otherwise identical shape is not refused
        // by it. The family prefix alone would have carried the drafter.
        assert!(is_streamed_gemma4_executable_against(
            &gemma4_info,
            address_budget_2gb,
            inference::SCRATCH_BYTE_BUDGET,
        ));

        let mut rendered = [0u8; catalogue::MAX_STATE_BYTES];
        let rendered_len = catalogue::render_state(&entries, count, 0, &mut rendered);
        let text = core::str::from_utf8(&rendered[..rendered_len]).unwrap();
        // WHY the role is in the expected line: the record says which job each
        // model does, so a reader that binds a provider to a model does so from
        // the catalogue's own binding instead of guessing it from the name.
        let expected =
            "gemma-4-e2b-it-qat-mobile-q2k\tinstalled\tadmitted\tgenerative-text\t2186186784";
        assert!(text.contains(expected));
        let drafter = "gemma-4-e2b-mtp-drafter\tinstalled\tartifact-only\tplanning\t59235648";
        assert!(text.contains(drafter));
    }

    #[test]
    fn test_auth_epoch_invalidation_on_task_exit_and_user_revocation_mid_generation() {
        let _lock = TEST_AUTH_KV_LOCK.lock().unwrap();
        let _cancel_lock = crate::tests::TEST_CANCEL_LOCK.lock().unwrap();
        invalidate_resident_kv_cache();
        reset_broker_ledger(100 * 1024 * 1024, 0, 20 * 1024 * 1024);
        let cfg = inference::ModelConfig::default_test_config();

        let start_epoch = observe_auth_state_snapshot(1000, Some(std::UserLockState::Unlocked));
        let owner = KvCacheOwner {
            model_handle: 801,
            user_id: 1000,
            principal_id: 55,
            task_id: 4242,
            auth_epoch: start_epoch,
        };
        let active_sid = 77_001u64;
        ACTIVE_SESSION_ID.store(active_sid, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_GENERATION_TASK.store(4242, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_SESSION_CANCELLED.store(0, core::sync::atomic::Ordering::SeqCst);

        let active = ActiveGenerationAuth::new(Some(owner), start_epoch);
        let (mut kv_run, _) =
            take_or_alloc_resident_kv_cache(Some(owner), true, &cfg).expect("in-flight alloc");
        kv_run.record_token(0, 17);
        let mut generated = alloc::vec::Vec::from(b"private task output".as_slice());

        // Mid-generation task exit -> reap_process(4242) must bump AUTH_EPOCH, cancel session,
        // clear active_owner, and block KV republish / output delivery.
        reap_process(4242);
        assert!(current_auth_epoch() > start_epoch);
        assert_eq!(
            ACTIVE_SESSION_CANCELLED.load(core::sync::atomic::Ordering::SeqCst),
            active_sid
        );
        assert!(!active.is_valid(true));
        assert!(!active.finish_kv_and_authorize_delivery(true, true, kv_run, &mut generated));
        assert!(generated.iter().all(|&b| b == 0));

        // Fresh generation by another task for user 1000 gets a cold KV cache.
        let epoch2 = current_auth_epoch();
        let owner2 = KvCacheOwner {
            model_handle: 801,
            user_id: 1000,
            principal_id: 55,
            task_id: 4243,
            auth_epoch: epoch2,
        };
        ACTIVE_SESSION_ID.store(77_002, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_GENERATION_TASK.store(4243, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_SESSION_CANCELLED.store(0, core::sync::atomic::Ordering::SeqCst);
        let active2 = ActiveGenerationAuth::new(Some(owner2), epoch2);
        let (mut kv_run2, reused2) =
            take_or_alloc_resident_kv_cache(Some(owner2), true, &cfg).expect("cold after exit");
        assert!(!reused2);
        kv_run2.record_token(0, 29);
        let mut generated2 = alloc::vec::Vec::from(b"account switch output".as_slice());

        // Mid-generation user revocation / account switch while KV cache was taken in-flight!
        invalidate_resident_kv_cache_for_user(1000);
        assert!(current_auth_epoch() > epoch2);
        assert_eq!(
            ACTIVE_SESSION_CANCELLED.load(core::sync::atomic::Ordering::SeqCst),
            77_002
        );
        assert!(!active2.is_valid(true));
        assert!(!active2.finish_kv_and_authorize_delivery(true, true, kv_run2, &mut generated2));
        assert!(generated2.iter().all(|&b| b == 0));

        ACTIVE_SESSION_ID.store(0, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_GENERATION_TASK.store(0, core::sync::atomic::Ordering::SeqCst);
        ACTIVE_SESSION_CANCELLED.store(0, core::sync::atomic::Ordering::SeqCst);
        invalidate_resident_kv_cache();
    }

    #[test]
    fn test_sync_search_documents_upserts_new_and_prunes_deleted_documents() {
        let mut index = rag::RagIndex::new(true);
        assert!(index.bind_neural_artifact([0x77u8; 32], 1, 2048, 55));

        let mut embed = |text: &[u8]| -> Option<[i8; rag::RAG_VECTOR_DIM]> {
            let mut v = [0i8; rag::RAG_VECTOR_DIM];
            v[0] = (text.first().copied().unwrap_or(1) % 90) as i8 + 10;
            Some(v)
        };

        let records_initial = [
            std::content::DocumentRecord {
                id: 1,
                path: "/storage/notes/keep.txt",
                mime: "text/plain",
                provenance: "user",
                length: 16,
                mtime: 1,
            },
            std::content::DocumentRecord {
                id: 2,
                path: "/storage/notes/remove.txt",
                mime: "text/plain",
                provenance: "user",
                length: 16,
                mtime: 2,
            },
            std::content::DocumentRecord {
                id: 3,
                path: "/storage/photo.png",
                mime: "image/png",
                provenance: "user",
                length: 1024,
                mtime: 3,
            },
        ];

        let mut read_doc = |path: &str, out: &mut [u8]| -> usize {
            let bytes: &[u8] = match path {
                "/storage/notes/keep.txt" => b"retained budget note",
                "/storage/notes/remove.txt" => b"obsolete reminder note",
                "/storage/notes/added.txt" => b"freshly added architecture note",
                "/vault/excluded.txt" => b"must never be indexed",
                _ => b"",
            };
            let n = bytes.len().min(out.len());
            out[..n].copy_from_slice(&bytes[..n]);
            n
        };

        assert!(sync_search_documents_from_records(
            &mut index,
            &records_initial,
            2,
            &mut read_doc,
            &mut embed,
        ));
        assert!(index.has_document(b"/storage/notes/keep.txt"));
        assert!(index.has_document(b"/storage/notes/remove.txt"));
        assert!(!index.has_document(b"/storage/photo.png"));

        // Second pass with identical records makes no changes.
        assert!(!sync_search_documents_from_records(
            &mut index,
            &records_initial,
            2,
            &mut read_doc,
            &mut embed,
        ));

        // Remove `remove.txt`, add `added.txt`, and list an excluded vault path.
        let records_updated = [
            records_initial[0],
            std::content::DocumentRecord {
                id: 4,
                path: "/storage/notes/added.txt",
                mime: "text/markdown",
                provenance: "user",
                length: 31,
                mtime: 4,
            },
            std::content::DocumentRecord {
                id: 5,
                path: "/vault/excluded.txt",
                mime: "text/plain",
                provenance: "user",
                length: 21,
                mtime: 5,
            },
        ];
        assert!(sync_search_documents_from_records(
            &mut index,
            &records_updated,
            2,
            &mut read_doc,
            &mut embed,
        ));
        assert!(index.has_document(b"/storage/notes/keep.txt"));
        assert!(!index.has_document(b"/storage/notes/remove.txt"));
        assert!(index.has_document(b"/storage/notes/added.txt"));
        assert!(!index.has_document(b"/vault/excluded.txt"));
    }
}

/// ACR-09 regression pin: acrd must never carry the unauthenticated inline
/// "ACR\0" install arm again.
///
/// WHY a source-level pin: `run_acr()` is an infinite `no_main` daemon loop
/// that blocks on the kernel's IPC receive syscall, so a host unit test
/// cannot drive it the way the cases in `acr_component_ipc_tests` drive the
/// extracted pure functions; reading this file's own shipped source with
/// `include_str!` is the convention this crate already uses to test shipped
/// source (see `tokenizer.rs` and `gguf.rs`). The case pins the deletion
/// itself and the verified paths that replace it, so a re-introduction of
/// the arm fails the suite.
///
/// WHY the scan stops at this module's declaration: every needle below
/// appears in this module as a string literal, so scanning the whole file
/// would let the pin satisfy itself against its own bytes. Everything up
/// to the module declaration is the production dispatch and its remediation
/// comment -- exactly the region the invariant is about.
#[cfg(test)]
mod acr09_inline_install_removal_tests {
    #[test]
    fn acrd_dispatch_no_longer_carries_the_unauthenticated_inline_acr_install_arm() {
        let source = include_str!("lib.rs");
        let (production, _) = source
            .split_once("mod acr09_inline_install_removal_tests")
            .expect("this pin module must exist in the file it pins");

        // Negative: the inline install match arm must be gone. Before the
        // ACR-09 remediation this file carried an arm for the "ACR\0"
        // payload magic that parsed, stored, and registered an inline APK
        // with no task_identity_query sender check. This dispatch keys on
        // the payload magic, so any task able to deliver an IPC message to
        // acrd -- including a hostile APK child, whose only IpcSend
        // capability targets its parent acrd -- could make acrd spend its
        // PackageInstall capability on an attacker-supplied artifact.
        assert!(
            !production.contains("0x0052_4341 =>"),
            "ACR-09 regression: the unauthenticated inline \"ACR\\0\" install arm is back; \
             it must stay removed -- the verified paths are the out-of-band INST arm \
             (0x5453_4E49), the host-side AcrManager::install_and_launch, and the \
             parent-authenticated LNCH launch descriptor"
        );

        // The remediation marker stays in the source next to the dispatch.
        assert!(
            production.contains("ACR-09 remediation"),
            "ACR-09 remediation comment must document why the inline arm was removed"
        );

        // Positive controls: the verified out-of-band install arm remains,
        // the acrd->child envelopes (whose receivers authenticate the
        // sender) remain, and the parent-acrd sender authentication the
        // sibling child handlers use remains.
        assert!(
            production.contains("0x5453_4E49 =>"),
            "the verified out-of-band INST install arm must remain"
        );
        assert!(
            production.contains("0x0052_4341, &lnch"),
            "the acrd->child LNCH launch envelope must remain"
        );
        assert!(
            production.contains("0x0052_4341, &child_frame"),
            "the acrd->child component route envelope must remain"
        );
        assert!(
            production.contains("sender != self_id.parent_id"),
            "the child runtime's parent-acrd sender authentication must remain"
        );
    }
}

/// ACR-09 follow-up pin: the out-of-band "INST" install arm must authenticate
/// its sender before it touches the kernel candidate store.
///
/// WHY this case exists in two halves: the admission decision itself is the
/// extracted pure predicate `inst_install_sender_admitted`, so the host suite
/// tests its policy directly -- a foreign sender is refused, the kernel-direct
/// class proceeds. But the decision is only *consulted* inside `run_acr()`,
/// an infinite `no_main` daemon loop that blocks on the kernel's IPC receive
/// syscall and cannot be driven from a host test -- the same ceiling the
/// `acr09_inline_install_removal_tests` pin documents -- so the wiring and
/// its position (refusal before the first candidate-store read) are pinned
/// from this file's own shipped source with `include_str!`.
///
/// WHY the scan stops at this module's declaration: the needles below appear
/// in this module as string literals, so scanning the whole file would let
/// the pin satisfy itself against its own bytes. Everything up to the module
/// declaration is the production dispatch and its helpers.
#[cfg(test)]
mod inst_sender_authentication_tests {
    /// The extracted admission decision: only the kernel-direct sender class
    /// (TaskId(0), the id under which the serial APK_STAGE_COMMIT flow
    /// delivers INST via `send_direct(TaskId(0), ...)`) is admitted; every
    /// userspace task id is refused.
    ///
    /// WHAT IS COVERED: the policy -- foreign senders are refused, the
    /// kernel class proceeds. WHAT IS NOT: that the daemon loop consults the
    /// policy before candidate-store access; that is the source pin below,
    /// because `run_acr()` cannot run on the host.
    #[test]
    fn only_the_kernel_direct_sender_class_is_admitted() {
        // Negative: a foreign sender is refused. Spawned tasks draw ids from
        // 1 up (kernel TaskId::new), and a hostile APK child's IpcSend
        // capability targets its parent acrd under the child's own non-zero
        // id, so every id a userspace sender can present is refused here.
        for foreign in [1u64, 2, 17, 4096, u64::MAX] {
            assert!(
                !super::inst_install_sender_admitted(foreign),
                "a foreign sender (task id {}) must be refused by the INST arm",
                foreign
            );
        }
        // Positive control: the kernel-direct class proceeds -- the serial
        // APK_STAGE_COMMIT provisioning flow must remain admissible, or the
        // QEMU ACR provisioning journey would break.
        assert!(
            super::inst_install_sender_admitted(0),
            "the kernel-direct INST sender (TaskId(0)) must remain admissible"
        );
    }

    /// The production INST arm consults the admission decision and refuses
    /// foreign senders before any candidate-store access.
    #[test]
    fn the_production_inst_arm_refuses_before_candidate_store_access() {
        let source = include_str!("lib.rs");
        let (production, _) = source
            .split_once("mod inst_sender_authentication_tests")
            .expect("this pin module must exist in the file it pins");

        // Isolate the INST arm: from its match head to the COMP arm that
        // follows it. The predicate's own definition sits above the dispatch
        // and is excluded by this window; this module's literals are excluded
        // by the production split above.
        let (_before, after_head) = production
            .split_once("0x5453_4E49 => {")
            .expect("the out-of-band INST install arm must exist");
        let (inst_arm, _after) = after_head
            .split_once("0x504D_4F43")
            .expect("the COMP arm must follow the INST arm");

        // The arm consults the tested admission predicate ...
        let guard = inst_arm
            .find("inst_install_sender_admitted(sender)")
            .expect("the INST arm must consult inst_install_sender_admitted");
        // ... and refuses a foreign sender ...
        let reject = inst_arm
            .find("REJECT INST from unauthorized sender")
            .expect("the INST arm must log a refusal for an unauthorized sender");
        // ... before the first candidate-store read, so a refused message can
        // never make acrd read (or spend effort on) a claimed candidate.
        let store = inst_arm
            .find("candidate_artifact_read")
            .expect("the INST arm must still read the kernel candidate store");
        assert!(
            guard < reject && reject < store,
            "the INST arm's sender refusal must fire before any candidate-store access \
             (guard at {guard}, refusal at {reject}, first store read at {store})"
        );

        // Positive control: the arm is not gutted by the check -- the
        // kernel-admissible path still reads the store and still answers with
        // the INST response frame.
        assert!(
            inst_arm.contains("0x5453_4E49u32.to_le_bytes()"),
            "the INST arm's success response must remain"
        );
    }
}

#[cfg(test)]
mod artifact_measurement_tests {
    use super::*;

    #[test]
    fn hash_requires_all_and_only_the_recorded_bytes() {
        let data = b"real model bytes";
        let read = |offset: u64, out: &mut [u8]| {
            let tail = data.get(offset as usize..)?;
            let n = tail.len().min(out.len()).min(3);
            out[..n].copy_from_slice(&tail[..n]);
            Some(n)
        };
        assert_eq!(hash_exact_model_bytes(data.len() as u64, read), Some(std::crypto::Sha256::digest(data)));
        assert!(hash_exact_model_bytes(data.len() as u64 + 1, read).is_none());
        assert!(hash_exact_model_bytes(data.len() as u64 - 1, read).is_none());
        assert!(hash_exact_model_bytes(4, |_, out| Some(out.len() + 1)).is_none());
        assert!(hash_exact_model_bytes(4, |_, _| None).is_none());
    }
}

/// §5.1 wiring pin: the `acrd` and `acr-app-runtime` daemon loops must
/// consult the ACR resource budget at the exact points the production
/// wiring declares -- committed-storage admission between the kernel
/// registration commit and the launch, the child's artifact charge BEFORE
/// the artifact allocation, the REAL tracked extraction, the DEX admission,
/// a rollback at every failure exit, and `install_live` at instance
/// replacement.
///
/// WHY a source-level pin: `run_acr()` and `run_acr_app_runtime()` are
/// infinite `no_main` daemon loops that block on the kernel's IPC receive
/// syscall, so a host unit test cannot drive them -- the same ceiling the
/// ACR-09 pins document. The pure decision logic they consult IS driven
/// directly by the host suite (`acr_child_budget_tests` below); this pin
/// proves the loops still consult it, and where.
///
/// WHY the scans are windowed: the needles below appear in this module as
/// string literals, so each window is cut between two production landmarks
/// and everything from the first module declaration onward is excluded --
/// a pin can never satisfy itself against its own bytes or a sibling test
/// module's.
#[cfg(test)]
mod acr_budget_wiring_pins {
    /// The `acrd` loop's budget contract: one budget for every installed-app
    /// scope, the committed-storage charge between the registration commit
    /// and the launch, a fail-closed refusal, and an aggregate-only
    /// diagnostics emission.
    #[test]
    fn acrd_charges_committed_storage_between_commit_and_launch() {
        let source = include_str!("lib.rs");
        let (_, after_head) = source
            .split_once("pub fn run_acr() -> !")
            .expect("the acrd daemon entry point must exist");
        let (acrd, _) = after_head
            .split_once("pub fn run_acr_app_runtime")
            .expect("the child runtime must follow the acrd daemon");

        // ONE budget contract for every installed-app scope ...
        assert!(
            acrd.contains("let mut resource_budget = AcrResourceBudget::new();"),
            "acrd must hold the one ACR resource budget contract"
        );
        assert!(
            acrd.contains("committed_storage: alloc::collections::BTreeMap<u32, Reservation>"),
            "acrd must keep the committed-storage reservation handles by app uid"
        );

        // ... and the charge sits BETWEEN the irreversible kernel commit and
        // the launch it gates.
        let commit = acrd
            .find("std::package_register_apk_ext(")
            .expect("acrd must still register the verified package");
        let charge = acrd
            .find("acrd_charge_committed_storage(")
            .expect("acrd must charge the committed artifact through the budget");
        let launch = acrd
            .find("std::app_launch(&apk.manifest.package_name)")
            .expect("acrd must still launch the registered package");
        assert!(
            commit < charge && charge < launch,
            "the committed-storage charge must follow the kernel commit (the uid \
             scope is assigned inside it) and precede the launch it gates \
             (commit at {commit}, charge at {charge}, launch at {launch})"
        );

        // A refused charge blocks the launch: the refusal path (which ends in
        // `continue`) textually precedes the launch, so a refused scope can
        // never reach it.
        let refusal = acrd
            .find("REJECT package storage budget")
            .expect("acrd must log a refusal when the budget refuses the charge");
        assert!(
            refusal < launch,
            "the storage-budget refusal must precede the launch (refusal at \
             {refusal}, launch at {launch})"
        );

        // The diagnostics path emits the aggregate-only formatter.
        assert!(
            acrd.contains("BudgetFormatter::format(&resource_budget.snapshot())"),
            "acrd must emit the aggregate budget snapshot on the serial path"
        );
    }

    /// The child loop's budget contract: its own budget scoped to its own
    /// uid, the artifact charge BEFORE the allocation, the REAL tracked
    /// extraction (never the untracked one), the DEX admission, rollbacks at
    /// the failure exits, `install_live` at instance replacement, and the
    /// aggregate-only diagnostics.
    #[test]
    fn child_runtime_routes_launch_through_its_own_budget() {
        let source = include_str!("lib.rs");
        let (_, after_head) = source
            .split_once("pub fn run_acr_app_runtime")
            .expect("the child runtime entry point must exist");
        let (child, _) = after_head
            .split_once("pub fn route_acr_input_event")
            .expect("the input router must follow the child runtime");

        // The child holds its OWN budget, scoped to its own kernel-attested
        // uid ("scope = self").
        assert!(
            child.contains("AcrChildBudget::new(u64::from(self_id.user_id))"),
            "the child must build its own budget scoped to its own uid"
        );

        // §5.1 rule: reserve BEFORE the allocation -- the artifact charge
        // precedes the artifact buffer's allocation.
        let reserve = child
            .find("child_budget.reserve_artifact(total_bytes)")
            .expect("the child must charge the measured artifact before allocating it");
        let allocate = child
            .find("alloc::vec::Vec::with_capacity(total_bytes)")
            .expect("the child must still allocate the artifact buffer once");
        assert!(
            reserve < allocate,
            "the artifact charge must precede the artifact allocation \
             (reserve at {reserve}, allocate at {allocate})"
        );

        // The REAL extraction runs through the budget -- the untracked call
        // shape is gone from the child.
        assert!(
            child.contains("child_budget.extract_runtime_resources_tracked("),
            "the child must route its resource extraction through its budget"
        );
        assert!(
            !child.contains("extract_apk_runtime_resources_for_memory_quota(&full_artifact"),
            "the child must not call the untracked extraction any more"
        );

        // The DEX stage is admitted and charged.
        assert!(
            child.contains("child_budget.charge_dex_files(dex_file_count)"),
            "the child must admit the DEX cardinality before parsing DEX"
        );
        assert!(
            child.contains("child_budget.reserve_dex_parse_working_set("),
            "the child must charge each DEX parse's working set"
        );

        // Every failure exit after the first admission rolls back exactly
        // what the attempt took. The count is a floor, not an equality: the
        // wiring must not lose rollback sites.
        let rollbacks = child.matches("child_budget.rollback_attempt()").count();
        assert!(
            rollbacks >= 8,
            "the child's failure exits must roll back the attempt \
             (found {rollbacks} rollback sites, expected at least 8)"
        );

        // Instance replacement releases the old accounting and adopts the
        // new attempt; the diagnostics path emits the aggregate snapshot.
        assert!(
            child.contains("child_budget.install_live();"),
            "the child must release the replaced instance's accounting at replacement"
        );
        assert!(
            child.contains("child_budget.diagnostics()"),
            "the child must emit its aggregate budget snapshot on the serial path"
        );
    }

    /// The child loop's bytecode-audit contract: every shipped DEX passes
    /// through `admit_child_dex` -- the parse AND the host path's bytecode
    /// audit -- and every VM attach sits downstream of the seam, so a DEX
    /// the audit refuses can never be attached to the VM or run.
    ///
    /// WHY a source-level pin: same ceiling as the budget pins above --
    /// `run_acr_app_runtime()` is a `no_main` daemon loop a host test cannot
    /// drive. The seam's decision logic IS driven directly by the host suite
    /// (`the_child_dex_seam_refuses_an_unaudited_dex_before_vm_attach` and
    /// its positive control); this pin proves the loop still consults the
    /// seam, and where. The window is cut between the same production
    /// landmarks as the budget pin, so the seam's own definition (which
    /// precedes `run_acr_app_runtime`) can never satisfy the pin.
    #[test]
    fn child_runtime_audits_every_dex_before_vm_attach() {
        let source = include_str!("lib.rs");
        let (_, after_head) = source
            .split_once("pub fn run_acr_app_runtime")
            .expect("the child runtime entry point must exist");
        let (child, _) = after_head
            .split_once("pub fn route_acr_input_event")
            .expect("the input router must follow the child runtime");

        // The primary AND the secondary DEXes go through the seam.
        let admits = child.matches("admit_child_dex(").count();
        assert!(
            admits >= 2,
            "the child must admit every shipped DEX through the parse+audit \
             seam (found {admits} admit sites, expected at least 2)"
        );

        // Every VM attach is downstream of the last admission: the attach
        // points are reachable only from the seam's Ok flow.
        let last_admit = child
            .rfind("admit_child_dex(")
            .expect("the child must admit its DEXes through the seam");
        let attach_primary = child
            .find("inst.vm.set_primary_dex(")
            .expect("the child must still attach the parsed primary DEX");
        let attach_secondary = child
            .find("inst.vm.set_secondary_dexes(")
            .expect("the child must still attach the parsed secondary DEXes");
        assert!(
            last_admit < attach_primary && last_admit < attach_secondary,
            "the bytecode audit must precede every VM attach (last admission \
             at {last_admit}, attaches at {attach_primary}/{attach_secondary})"
        );

        // A refused DEX fails closed with a NAMED error, never a silent skip.
        assert!(
            child.contains("Failed(DexAuditFailed)"),
            "the child must name the bytecode-audit refusal in its state log"
        );
    }
}

/// Host-driven cases for the §5.1 budget decision logic the daemon loops
/// consult: the child's attempt/live accounting state machine, the transient
/// working-set discipline, the scope reap, and the acrd committed-storage
/// charge. These fail if the wiring logic is wrong even when the pins hold.
#[cfg(test)]
mod acr_child_budget_tests {
    use super::*;
    use interos_acr::budget::{ALL_CATEGORIES, ReleaseOutcome};

    /// WHY: a refused artifact charge commits nothing -- the caller then
    /// allocates nothing and fails closed (the §5.1 reserve-before-allocation
    /// rule seen from the child side).
    #[test]
    fn artifact_refusal_commits_nothing() {
        let mut per_app = PerAppLimits::canonical();
        per_app.apk_bytes = 1024;
        let mut child = AcrChildBudget::with_limits(7, per_app, SystemLimits::canonical());

        let refusal = child
            .reserve_artifact(1025)
            .expect_err("an artifact over the per-app limit must refuse");
        assert_eq!(refusal.category, BudgetCategory::ApkBytes);
        assert_eq!(child.budget().used(7, BudgetCategory::ApkBytes), 0);
        assert_eq!(child.budget().system_used(BudgetCategory::ApkBytes), 0);
        assert_eq!(child.budget().tracked_reservations(), 0);
        assert!(child.budget().invariant_holds());
    }

    /// WHY: the attempt/live state machine accounts exactly what a launch
    /// took, rolls a failed launch back exactly, and -- on re-launch
    /// replacement -- releases the old instance's accounting at the point
    /// its resources are gone while both instances are genuinely alive the
    /// system aggregate holds both.
    #[test]
    fn launch_accounting_rolls_back_and_replaces_exactly() {
        let mut child = AcrChildBudget::new(7);

        // First launch attempt: artifact + DEX + a synthetic retained set
        // (the real extraction mints those handles; the state machine is
        // what is under test here).
        child.reserve_artifact(1000).expect("grant");
        child.charge_dex_files(2).expect("grant");
        let retained = child
            .budget_mut()
            .reserve_tracked(7, BudgetCategory::RetainedResources, 500)
            .expect("grant");
        let files = child
            .budget_mut()
            .reserve_tracked(7, BudgetCategory::RetainedFileCount, 2)
            .expect("grant");
        child.attach_resource_reservations(RuntimeResourceReservations {
            retained_resources: retained,
            retained_file_count: files,
            dex_class_metadata: None,
        });
        assert_eq!(child.budget().used(7, BudgetCategory::ApkBytes), 1000);
        assert_eq!(child.budget().used(7, BudgetCategory::DexClassMetadata), 2);
        assert_eq!(child.budget().used(7, BudgetCategory::RetainedResources), 500);

        // A failed launch rolls back exactly what the attempt took.
        child.rollback_attempt();
        for category in ALL_CATEGORIES {
            assert_eq!(child.budget().used(7, category), 0);
        }
        assert_eq!(child.budget().tracked_reservations(), 0);
        assert_eq!(child.budget().release_mismatch_total(), 0);
        assert!(child.budget().invariant_holds());

        // Second attempt, installed live.
        child.reserve_artifact(2000).expect("grant");
        let retained2 = child
            .budget_mut()
            .reserve_tracked(7, BudgetCategory::RetainedResources, 600)
            .expect("grant");
        let files2 = child
            .budget_mut()
            .reserve_tracked(7, BudgetCategory::RetainedFileCount, 3)
            .expect("grant");
        child.attach_resource_reservations(RuntimeResourceReservations {
            retained_resources: retained2,
            retained_file_count: files2,
            dex_class_metadata: None,
        });
        child.install_live();

        // Re-launch: the new attempt charges while the old instance is
        // still alive -- both are genuinely in memory, so both are accounted.
        child.reserve_artifact(3000).expect("grant");
        let retained3 = child
            .budget_mut()
            .reserve_tracked(7, BudgetCategory::RetainedResources, 700)
            .expect("grant");
        let files3 = child
            .budget_mut()
            .reserve_tracked(7, BudgetCategory::RetainedFileCount, 4)
            .expect("grant");
        child.attach_resource_reservations(RuntimeResourceReservations {
            retained_resources: retained3,
            retained_file_count: files3,
            dex_class_metadata: None,
        });
        assert_eq!(
            child.budget().used(7, BudgetCategory::ApkBytes),
            5000,
            "the old and new instances are alive at once and both must be accounted"
        );

        // Replacement: the caller drops the old instance, THEN installs the
        // live accounting -- the old charge is released at exactly that
        // point and the new attempt becomes live.
        child.install_live();
        assert_eq!(child.budget().used(7, BudgetCategory::ApkBytes), 3000);
        assert_eq!(child.budget().used(7, BudgetCategory::RetainedResources), 700);
        assert_eq!(child.budget().used(7, BudgetCategory::RetainedFileCount), 4);
        assert_eq!(child.budget().system_used(BudgetCategory::RetainedResources), 700);
        assert_eq!(child.budget().release_mismatch_total(), 0);
        assert!(child.budget().invariant_holds());
    }

    /// WHY: the transient per-parse working set is exact and a stale release
    /// of it is detected, never absorbed.
    #[test]
    fn transient_dex_working_set_is_exact_and_stale_releases_detected() {
        let mut child = AcrChildBudget::new(7);
        let token = child
            .reserve_dex_parse_working_set(4096)
            .expect("grant");
        assert_eq!(child.budget().used(7, BudgetCategory::ParserWorkingSet), 4096);

        child.release_transient_reservation(token);
        assert_eq!(child.budget().used(7, BudgetCategory::ParserWorkingSet), 0);
        assert_eq!(child.budget().release_mismatch_total(), 0);

        // Stale token: detected, nothing moves, invariant holds.
        child.release_transient_reservation(token);
        assert_eq!(child.budget().used(7, BudgetCategory::ParserWorkingSet), 0);
        assert_eq!(child.budget().invalid_release_total(), 1);
        assert!(child.budget().invariant_holds());
    }

    /// WHY: scope reap zeros the scope AND consumes its handles; a later
    /// release of the consumed handles is a detected no-op.
    #[test]
    fn scope_reap_consumes_handles_and_zeros_the_scope() {
        let mut child = AcrChildBudget::new(7);
        child.reserve_artifact(100).expect("grant");
        let retained = child
            .budget_mut()
            .reserve_tracked(7, BudgetCategory::RetainedResources, 50)
            .expect("grant");
        let files = child
            .budget_mut()
            .reserve_tracked(7, BudgetCategory::RetainedFileCount, 1)
            .expect("grant");
        let reservations = RuntimeResourceReservations {
            retained_resources: retained,
            retained_file_count: files,
            dex_class_metadata: None,
        };
        let stale = reservations; // Copy: a consumed-handle check for after the reap
        child.attach_resource_reservations(reservations);
        assert_eq!(child.budget().used(7, BudgetCategory::ApkBytes), 100);
        assert_eq!(child.budget().used(7, BudgetCategory::RetainedResources), 50);

        assert!(child.reap_scope());
        for category in ALL_CATEGORIES {
            assert_eq!(child.budget().used(7, category), 0);
            assert_eq!(child.budget().system_used(category), 0);
        }
        assert_eq!(child.budget().tracked_reservations(), 0);

        let [o1, o2, o3] = stale.release(child.budget_mut());
        assert_eq!(o1, ReleaseOutcome::UnknownReservation);
        assert_eq!(o2, ReleaseOutcome::UnknownReservation);
        assert_eq!(o3, ReleaseOutcome::Released(0));
        assert_eq!(child.budget().invalid_release_total(), 2);
        assert!(child.budget().invariant_holds());
    }

    /// WHY: the acrd committed-storage charge accounts the measured artifact
    /// under the kernel-assigned scope, releases the replaced charge exactly
    /// when a replacement makes the old artifact gone, and a refused charge
    /// commits nothing while leaving other scopes' accounting intact.
    #[test]
    fn acrd_committed_storage_charge_replacement_and_refusal() {
        let mut budget = AcrResourceBudget::new();
        let mut committed: alloc::collections::BTreeMap<u32, Reservation> =
            alloc::collections::BTreeMap::new();

        // First registration: the measured artifact is accounted.
        acrd_charge_committed_storage(&mut budget, &mut committed, 10001, 4096)
            .expect("the canonical budget admits the artifact");
        assert_eq!(budget.used(10001, BudgetCategory::PackageStorage), 4096);
        assert_eq!(budget.system_used(BudgetCategory::PackageStorage), 4096);

        // Replacement: the old blob is gone (the kernel store replaces it),
        // so the old charge is released and the new one charged -- exact.
        acrd_charge_committed_storage(&mut budget, &mut committed, 10001, 6144)
            .expect("the replacement is admitted");
        assert_eq!(budget.used(10001, BudgetCategory::PackageStorage), 6144);
        assert_eq!(budget.system_used(BudgetCategory::PackageStorage), 6144);
        assert_eq!(budget.release_mismatch_total(), 0);
        assert!(budget.invariant_holds());

        // Two scopes share one system aggregate: a tight system limit refuses
        // the second charge without touching the first's accounting, and the
        // refusal is recorded against the category.
        let mut system = SystemLimits::canonical();
        system.package_storage = 5000;
        let mut tight =
            AcrResourceBudget::with_limits(PerAppLimits::canonical(), system);
        let mut committed2: alloc::collections::BTreeMap<u32, Reservation> =
            alloc::collections::BTreeMap::new();
        acrd_charge_committed_storage(&mut tight, &mut committed2, 1, 3000)
            .expect("the first scope is admitted");
        assert!(
            acrd_charge_committed_storage(&mut tight, &mut committed2, 2, 3000).is_err(),
            "the second scope must be refused by the system limit"
        );
        assert_eq!(tight.used(2, BudgetCategory::PackageStorage), 0);
        assert!(!committed2.contains_key(&2), "a refused charge holds no handle");
        assert_eq!(tight.used(1, BudgetCategory::PackageStorage), 3000);
        assert_eq!(tight.system_used(BudgetCategory::PackageStorage), 3000);
        assert_eq!(tight.refusals_by(BudgetCategory::PackageStorage), 1);
        assert!(tight.invariant_holds());
    }

    /// WHY: the diagnostics line is the aggregate-only formatter -- measured
    /// usage is observable and no scope identity or per-app breakdown is
    /// rendered into the serial path.
    #[test]
    fn diagnostics_are_aggregate_only_and_measured() {
        let mut child = AcrChildBudget::new(7);
        child.reserve_artifact(4096).expect("grant");
        let text = child.diagnostics();
        assert!(
            text.contains("ACR resource budget (aggregate, no per-app identities):"),
            "the diagnostics must be the aggregate-only formatter output"
        );
        assert!(
            text.contains("used=4096"),
            "the snapshot must report the MEASURED usage"
        );
        assert!(text.contains("apk_bytes"));
    }
}
