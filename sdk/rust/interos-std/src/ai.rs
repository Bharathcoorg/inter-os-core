// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Inference-Service Wire Contract and Lexical Vector Primitives
//!
//! WHAT THIS FILE IS FOR: the shared vocabulary between a Ring-3 application
//! and the system inference service. It publishes the service id and ABI
//! version the platform's registry reports, the message tags a query carries,
//! the status codes a reply answers with, the `repr(C)` request, response and
//! search layouts both sides read byte-for-byte, and the fixed-point
//! arithmetic an app runs over whatever comes back -- integer square root,
//! software `f32` square root, Q7 quantisation and Q15 cosine similarity, all
//! allocation-free.
//!
//! WHAT THE EMBEDDING FUNCTIONS HERE ACTUALLY COMPUTE: a projection, not a
//! model's output. `compute_text_embedding_dim_f32` hashes the prompt's
//! unigrams, bigrams and trigrams onto the requested dimension and
//! L2-normalises the result in software; the one thing it reads is the bytes
//! its caller handed it. No weight of no model file enters into it, which is
//! why [`STATUS_BASELINE_LEXICAL`] exists as a status of its own and why a
//! reply carrying it must never be scored as a neural answer. The four
//! Matryoshka dimensions named by [`MatryoshkaDim`] are the widths a request
//! may ask for; asking for one says nothing about who computed it.
//!
//! REACHING THE SERVICE IS NOT IMPLEMENTED HERE. This module defines the
//! shapes a call travels in. It issues no syscall, opens no channel and holds
//! no client, so nothing in it connects to `aid` or to any other process, and
//! the ids and tags below are names rather than evidence that anything
//! answers them. A caller that needs the service asks the registry for its
//! state and reports what it is told, including `STATUS_UNAVAILABLE`.
//!
//! WHY no model family is named here either: this crate carries no weights,
//! no vocabulary and no runner, so it could neither make a model's embedding
//! nor tell one that arrived over the wire from the projection it computes
//! itself. Only the reply's own status says which arithmetic ran.

// -----------------------------------------------------------------------------
// The inference service interface
// -----------------------------------------------------------------------------

/// The version of the inference service interface this SDK speaks.
///
/// WHY a version at all: the platform's service registry reports an ABI
/// version for every service it knows, so a service can change its
/// contract without the device pretending it did not. An app that speaks
/// one version can be told that the service speaks another, which is a
/// fact it can report, rather than sending a request that will be
/// misread.
pub const INFERENCE_ABI_VERSION: u16 = 1;

/// The service id the platform's inference service answers to.
///
/// WHY a service id and not a new kind of object: the platform's service
/// registry already carries an id, a state and an ABI version per
/// service. A narrow, versioned service interface therefore needs
/// nothing but an id and a version to be discoverable, and it is
/// discoverable by the same call that finds every other service.
///
/// WHY the id is 12: the platform defines services 0 through 11, and an
/// inference service is the next one. The id is a name, not a claim that
/// such a service exists.
pub const SERVICE_INFERENCE: u8 = 12;

/// Virtual TaskId used to route IPC directly to the system inference service (`aid`, Service #12).
pub const SERVICE_INFERENCE_TASK_ID: u64 = 0xFFFF_000C;

/// The service id the platform's semantic search service answers to.
pub const SERVICE_SEARCH: u8 = 13;

/// Virtual TaskId used to route IPC directly to the semantic search service (Service #13).
pub const SERVICE_SEARCH_TASK_ID: u64 = 0xFFFF_000D;

/// The service id the platform's companion orchestration service answers to.
pub const SERVICE_AGENT: u8 = 14;

/// Virtual TaskId used to route IPC directly to the companion runtime service (Service #14).
pub const SERVICE_AGENT_TASK_ID: u64 = 0xFFFF_000E;

/// The service id the platform's dedicated keystore and key custody service answers to.
///
/// WHY 16 and not 15: the voice service holds id 15 in the platform's
/// service registry, and two services sharing one id meant the keystore's
/// alias resolved to whichever service the registry happened to hold under
/// that number. The keystore therefore takes the next free id, and the
/// voice service keeps the one it was declared with.
pub const SERVICE_KEYSTORE: u8 = 16;

/// Virtual TaskId used to route IPC directly to the keystore service (Service #16).
pub const SERVICE_KEYSTORE_TASK_ID: u64 = 0xFFFF_0010;

/// The service id the platform's audio manager answers to.
pub const SERVICE_AUDIO: u8 = crate::audio::SERVICE_AUDIO;

/// Virtual TaskId used to route IPC directly to the audio service (`audiod`, Service #7).
pub const SERVICE_AUDIO_TASK_ID: u64 = crate::audio::SERVICE_AUDIO_TASK_ID;

/// The service id the platform's voice / speech service answers to.
pub const SERVICE_VOICE: u8 = crate::audio::SERVICE_VOICE;

/// Virtual TaskId used to route IPC directly to the voice service (`voiced`, Service #15).
pub const SERVICE_VOICE_TASK_ID: u64 = crate::audio::SERVICE_VOICE_TASK_ID;

/// Virtual TaskId used to route IPC directly to the storage service (Service #3).
///
/// WHY the storage service and not the inference service writes a model file:
/// `aid` is the service a model's words reach, and it holds the filesystem
/// read-only on purpose. Placing bytes in the model namespace is a storage
/// operation, and the one service the platform grants filesystem write to is
/// the storage service, so an install asks the service that already owns the
/// authority instead of widening the AI service's.
pub const SERVICE_STORAGE_TASK_ID: u64 = 0xFFFF_0003;

/// IPC message type for vector embedding queries: `0x454D_4244` (ASCII `b"EMBD"`).
pub const MSG_TYPE_EMBED: u32 = 0x454D_4244;

/// IPC message type naming an embedding refusal waiting on a shared-memory
/// channel: `0x454D_434B` (ASCII `b"EMCK"`).
///
/// WHY it is a type of its own: an embedding refusal is a sentence of the
/// service's own, and the mailbox cuts a message at sixty-four bytes -- after the
/// twenty-four-byte reply header that leaves forty, less than the length a real
/// refusal runs to. The words therefore go on the same channel a model's answer
/// uses, and only this short pointer travels by mailbox. A reader that cannot tell
/// a refusal notice from a vector would stamp a sentence's byte count as a
/// dimension, so the two travel on different types.
pub const MSG_TYPE_EMBED_CHUNK: u32 = 0x454D_434B;

/// IPC message type for GGUF model metadata / header queries: `0x4747_5546` (ASCII `b"GGUF"`).
pub const MSG_TYPE_GGUF: u32 = 0x4747_5546;

/// IPC message type for generative token stream queries: `0x4745_4E52` (ASCII `b"GENR"`).
///
/// WHY the name says "stream" and the transport does not stream tokens: this
/// type has carried a request for a generative answer since before the
/// transport grew a shared-memory route, and renaming a wire value would
/// break every deployed peer. What the name must not do is mislead a caller
/// into expecting a token to arrive as it is decoded. On this route the
/// service decodes the model's whole answer first and only then delivers it,
/// so the answer arrives complete. A caller that wants the first token
/// sooner needs a token-frame protocol, which this platform does not have;
/// the Agent Manager says so in its own UI rather than implying otherwise.
pub const MSG_TYPE_GENERATE: u32 = 0x4745_4E52;

/// Alternate ASCII alias for generative queries: `0x4745_4E45` (ASCII `b"GENE"`).
pub const MSG_TYPE_GENERATE_ALT: u32 = 0x4745_4E45;

/// IPC message type for semantic search & RAG queries: `0x5352_4348` (ASCII `b"SRCH"`).
pub const MSG_TYPE_SEARCH: u32 = 0x5352_4348;

/// IPC message type for streaming generation chunks: `0x4745_4E43` (ASCII `b"GENC"`).
///
/// WHY a refusal travels on this type as well as an answer: a generative refusal
/// names the two byte counts of a prompt the transport cut, and that sentence runs
/// past the forty bytes an inline mailbox reply keeps -- the same reason
/// [`MSG_TYPE_EMBED_CHUNK`] exists, with this route's type. A reader that drains an
/// answer drains a refusal the same way and tells them apart by the status the
/// notice carries, not by the channel it arrived on.
///
/// WHY "chunk" here means a piece of a finished answer: the notice names a
/// shared-memory channel and the byte counts of the answer already written to
/// it. The pieces are the answer's own bytes cut to fit the channel's slots;
/// they are not decoded tokens arriving as the model produces them. A caller
/// must therefore not assume that draining the channel earlier gets it an
/// earlier part of the model's reasoning - it gets an earlier part of a
/// complete answer.
pub const MSG_TYPE_GENERATE_CHUNK: u32 = 0x4745_4E43;

/// IPC message type naming a retrieval frame waiting on a shared-memory
/// channel: `0x5352_434B` (ASCII `b"SRCK"`).
///
/// WHY it is a type of its own: a retrieval reply is a frame of records, not
/// text, and an app that reads a chat answer cannot tell one from the other.
/// The two notices travel apart so each reader takes only what it asked for.
pub const MSG_TYPE_SEARCH_CHUNK: u32 = 0x5352_434B;

/// IPC message type asking the platform to install the model file the device
/// already holds: `0x494E_534C` (ASCII `b"INSL"`).
///
/// WHY a request of its own: a model file arrives as a document the person
/// downloaded, and moving it into the model namespace is a write the asking
/// application is not allowed to do. The request therefore names an operation
/// on the platform rather than a path the caller may touch.
pub const MSG_TYPE_INSTALL: u32 = 0x494E_534C;

/// IPC message type naming an install outcome waiting on a shared-memory
/// channel: `0x494E_5343` (ASCII `b"INSC"`).
///
/// WHY it is a type of its own: an install answer is the platform's own report
/// about a file, and a reader that cannot tell it from a model's words would
/// paint "installed" as though the model said so.
pub const MSG_TYPE_INSTALL_CHUNK: u32 = 0x494E_5343;

/// IPC message type asking the inference service for the device's model registry:
/// `0x4D44_4C53` (ASCII `b"MDLS"`).
///
/// WHY a listing is a service operation and not a file read: the record that
/// says which models this device holds is the platform's own comparison of the
/// published catalogue against the bytes on the device. An app that read the
/// model tree itself would be counting files, and a file count cannot say
/// whether the file is the one the platform published or whether the platform
/// will run it.
pub const MSG_TYPE_MODEL_LIST: u32 = 0x4D44_4C53;

/// IPC message type asking the inference service to install one named model:
/// `0x4D44_494E` (ASCII `b"MDIN"`).
///
/// WHY installing is a request and not a path: the model namespace is the
/// platform's, and a caller that could name a path there could put any file
/// into it. The request names a model the catalogue published, and the service
/// resolves that name to the path the catalogue gave it.
pub const MSG_TYPE_MODEL_INSTALL: u32 = 0x4D44_494E;

/// IPC message type asking the inference service to remove one named model:
/// `0x4D44_554E` (ASCII `b"MDUN"`).
pub const MSG_TYPE_MODEL_UNINSTALL: u32 = 0x4D44_554E;

/// IPC message type asking the inference service to make one named model
/// resident: `0x4D44_4C44` (ASCII `b"MDLD"`).
pub const MSG_TYPE_MODEL_LOAD: u32 = 0x4D44_4C44;

/// IPC message type asking the inference service to release one resident model:
/// `0x4D44_554C` (ASCII `b"MDUL"`).
pub const MSG_TYPE_MODEL_UNLOAD: u32 = 0x4D44_554C;

/// IPC message type naming a model-management answer waiting on a shared-memory
/// channel: `0x4D44_434B` (ASCII `b"MDCK"`).
///
/// WHY the answer travels on a channel of its own: the registry record names
/// every model this device holds, and a record for four models is far past the
/// forty bytes an inline mailbox reply keeps. The bytes go over the channel and
/// only this pointer travels by mailbox, so a reader that cannot tell a model
/// record from a model's words never mistakes one for the other.
pub const MSG_TYPE_MODEL_NOTICE: u32 = 0x4D44_434B;

/// IPC message type by which the platform asks an app to perform one model
/// verb: `0x4D44_4354` (ASCII `b"MDCT"`).
///
/// WHY a command of its own and not one of the five verbs: the verbs are the
/// platform's own message types and are routed to the inference service, so a
/// message carrying one of them would be answered by the service and not by the
/// app the platform asked. This type names the request the platform makes of an
/// app, and the payload carries the verb and the model it names.
pub const MSG_TYPE_MODEL_COMMAND: u32 = 0x4D44_4354;

/// IPC message type for cancelling active streaming generation: `0x4341_4E43` (ASCII `b"CANC"`).
///
/// WHY the cancellation is prompt even though the answer is not streamed: the
/// service polls its mailbox between decoded tokens, so a cancellation takes
/// effect while the model is still working, before any answer exists to
/// deliver. What the caller cannot do is cancel a half-delivered answer and
/// keep the part already written - the notice reports a cancellation as the
/// end of that run.
pub const MSG_TYPE_CANCEL: u32 = 0x4341_4E43;

/// IPC message type for proposing and executing interactive agent plans: `0x504C_414E` (ASCII `b"PLAN"`).
pub const MSG_TYPE_AGENT_PLAN: u32 = 0x504C_414E;

/// IPC message type for querying or updating companion state / privacy settings: `0x434F_4D50` (ASCII `b"COMP"`).
pub const MSG_TYPE_COMPANION_QUERY: u32 = 0x434F_4D50;

/// IPC message type for executing an AppMCP dynamic tool through the capability broker: `0x544F_4F4C` (ASCII `b"TOOL"`).
pub const MSG_TYPE_TOOL_EXEC: u32 = 0x544F_4F4C;

/// IPC message type for resolving semantic ModelRole to configured model artifact: `0x524F_4C45` (ASCII `b"ROLE"`).
pub const MSG_TYPE_ROLE_RESOLVE: u32 = 0x524F_4C45;

/// IPC message type for Whisper streaming speech recognition (`b"VASR"`).
pub const MSG_TYPE_VOICE_ASR: u32 = crate::audio::MSG_TYPE_VOICE_ASR;

/// IPC message type for Kokoro streaming speech synthesis (`b"VTTS"`).
pub const MSG_TYPE_VOICE_TTS: u32 = crate::audio::MSG_TYPE_VOICE_TTS;

/// IPC message type for voice activity detection probes and state notices (`b"VVAD"`).
pub const MSG_TYPE_VOICE_VAD: u32 = crate::audio::MSG_TYPE_VOICE_VAD;

/// IPC message type for live microphone PCM16 audio capture control and chunks (`b"ACAP"`).
pub const MSG_TYPE_AUDIO_CAPTURE: u32 = crate::audio::MSG_TYPE_AUDIO_CAPTURE;

/// IPC message type for audio playback / stream control notices (`b"APLY"`).
pub const MSG_TYPE_AUDIO_PLAYBACK: u32 = crate::audio::MSG_TYPE_AUDIO_PLAYBACK;

/// Status code: Success.
pub const STATUS_SUCCESS: u32 = 0;
/// Status code: Model weights unavailable or absent from storage.
pub const STATUS_UNAVAILABLE: u32 = 1;
/// Status code: Execution error (e.g. corrupted tensor or internal failure).
pub const STATUS_ERROR: u32 = 2;
/// Status code: Unsupported architecture or quantization format.
pub const STATUS_UNSUPPORTED: u32 = 3;
/// Status code: Generation cancelled or timed out.
pub const STATUS_CANCELLED: u32 = 4;

/// Semantic roles requested by client applications to decouple from physical model IDs:
pub const MODEL_ROLE_UNSPECIFIED: u32 = 0;
pub const MODEL_ROLE_EMBEDDING: u32 = 1;
pub const MODEL_ROLE_GENERATIVE_TEXT: u32 = 2; // Decoupled GenerativeText semantic role
pub const MODEL_ROLE_SPEECH_RECOGNITION: u32 = 3;
pub const MODEL_ROLE_SPEECH_SYNTHESIS: u32 = 4;
pub const MODEL_ROLE_VISION: u32 = 5;
pub const MODEL_ROLE_PLANNING: u32 = 6;

/// Canonical semantic model roles for decoupling application requests from physical artifacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ModelRole {
    Unspecified = MODEL_ROLE_UNSPECIFIED,
    Embedding = MODEL_ROLE_EMBEDDING,
    GenerativeText = MODEL_ROLE_GENERATIVE_TEXT,
    SpeechRecognition = MODEL_ROLE_SPEECH_RECOGNITION,
    SpeechSynthesis = MODEL_ROLE_SPEECH_SYNTHESIS,
    Vision = MODEL_ROLE_VISION,
    Planning = MODEL_ROLE_PLANNING,
}

impl ModelRole {
    #[allow(non_upper_case_globals)]
    pub const TextGeneration: Self = Self::GenerativeText;
    #[allow(non_upper_case_globals)]
    pub const TextEmbedding: Self = Self::Embedding;
    #[allow(non_upper_case_globals)]
    pub const SpeechToText: Self = Self::SpeechRecognition;
    #[allow(non_upper_case_globals)]
    pub const TextToSpeech: Self = Self::SpeechSynthesis;
    #[allow(non_upper_case_globals)]
    pub const VisionUnderstanding: Self = Self::Vision;

    pub const ALL: [Self; 6] = [
        Self::GenerativeText,
        Self::Embedding,
        Self::SpeechRecognition,
        Self::SpeechSynthesis,
        Self::Vision,
        Self::Planning,
    ];

    pub const fn from_u32(val: u32) -> Option<Self> {
        match val {
            MODEL_ROLE_UNSPECIFIED => Some(Self::Unspecified),
            MODEL_ROLE_EMBEDDING => Some(Self::Embedding),
            MODEL_ROLE_GENERATIVE_TEXT => Some(Self::GenerativeText),
            MODEL_ROLE_SPEECH_RECOGNITION => Some(Self::SpeechRecognition),
            MODEL_ROLE_SPEECH_SYNTHESIS => Some(Self::SpeechSynthesis),
            MODEL_ROLE_VISION => Some(Self::Vision),
            MODEL_ROLE_PLANNING => Some(Self::Planning),
            _ => None,
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Unspecified => "Unspecified",
            Self::GenerativeText => "Generative Text",
            Self::Embedding => "Embedding",
            Self::SpeechRecognition => "Speech Recognition",
            Self::SpeechSynthesis => "Speech Synthesis",
            Self::Vision => "Vision",
            Self::Planning => "Planning",
        }
    }
}
/// Status code: the answer is the service's own, and it is not the model's.
///
/// WHAT IT MEANS: an embedding came back, and it was produced by the lexical
/// hash projection in `interos_std::ai::compute_text_embedding_dim_f32` -- a
/// deterministic function of the prompt's bytes and nothing else. No tensor of
/// any model file was read to make it.
///
/// WHY it is not `STATUS_SUCCESS`: the projection answers a query, so the call
/// did succeed, and it is not unavailable, so `STATUS_UNAVAILABLE` would be
/// wrong too. What the old reply destroyed is the one thing a reader has to know
/// -- that a number this service produced carries no model behind it -- and a
/// reader that cannot tell the two apart will score a lexical match and call it
/// a neural one. A reply that says which arithmetic ran is the whole contract.
pub const STATUS_BASELINE_LEXICAL: u32 = 5;

/// Request flag (bit 4): the input is a little-endian `u32` token-id stream.
///
/// WHY the ids come from the caller: the service holds no mapping from text to
/// this file's vocabulary. `tokenizer::encode` matches thirty hard-coded subwords
/// and falls back to `4 + byte`; nothing in it was ever checked against the
/// `tokenizer.ggml.tokens` array the installed file states, and that array is
/// deliberately never walked. Feeding those ids to the engine would return real
/// arithmetic over real weights for tokens that mean something else, and report
/// it as the model's embedding of the prompt -- a worse defect than the lexical
/// projection it would have replaced. So the file-backed branch runs on ids the
/// caller owns, and the reply names them and their count; text with no ids is
/// answered by the baseline or by a refusal, and never by a guess.
pub const FLAG_INPUT_TOKEN_IDS: u32 = 0x10;

/// Request flag (bit 7): answer only from physical weights, never from the baseline.
pub const FLAG_STRICT_NEURAL: u32 = 0x80;

/// Valid Matryoshka representation dimensions for EmbeddingGemma 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum MatryoshkaDim {
    Dim128 = 128,
    Dim256 = 256,
    Dim512 = 512,
    Dim768 = 768,
}

impl MatryoshkaDim {
    pub const fn as_usize(self) -> usize {
        self as usize
    }

    pub const fn from_u32(val: u32) -> Option<Self> {
        match val {
            128 => Some(Self::Dim128),
            256 => Some(Self::Dim256),
            512 => Some(Self::Dim512),
            768 => Some(Self::Dim768),
            _ => None,
        }
    }
}

/// Computes integer square root via binary restoration / Newton's method.
pub const fn integer_sqrt(val: u64) -> u64 {
    if val == 0 {
        return 0;
    }
    let mut x0 = val / 2;
    if x0 == 0 {
        return 1;
    }
    let mut x1 = (x0 + val / x0) / 2;
    while x1 < x0 {
        x0 = x1;
        x1 = (x0 + val / x0) / 2;
    }
    x0
}

/// Computes the cosine similarity between two unit-normalized Q7 quantized vectors.
///
/// Returns a Q15 fixed-point integer in range -32768 to 32767 representing -1.0 to +1.0.
/// Does not allocate any heap memory. Truncates comparison to the shortest vector length
/// or matching Matryoshka dimension.
pub fn cosine_similarity_q7(a: &[i8], b: &[i8]) -> i16 {
    let len = if a.len() < b.len() { a.len() } else { b.len() };
    if len == 0 {
        return 0;
    }

    let mut dot: i128 = 0;
    let mut norm_a: u128 = 0;
    let mut norm_b: u128 = 0;

    for i in 0..len {
        let va = a[i] as i128;
        let vb = b[i] as i128;
        dot += va * vb;
        norm_a += (va * va) as u128;
        norm_b += (vb * vb) as u128;
    }

    if norm_a == 0 || norm_b == 0 { return 0; }
    let Some(product) = norm_a.checked_mul(norm_b) else { return 0; };
    let denom = if product <= u64::MAX as u128 {
        integer_sqrt(product as u64) as u128
    } else {
        // Restoring integer square root, with two input bits per iteration.
        let mut remainder = product;
        let mut root = 0u128;
        let mut bit = 1u128 << 126;
        while bit > remainder { bit >>= 2; }
        while bit != 0 {
            if remainder >= root + bit {
                remainder -= root + bit;
                root = (root >> 1) + bit;
            } else {
                root >>= 1;
            }
            bit >>= 2;
        }
        root
    };
    if denom == 0 { return 0; }
    let scaled = (dot * 32767) / denom as i128;
    scaled.clamp(-32767, 32767) as i16
}

/// Software single-precision floating-point square root via Newton-Raphson.
pub fn f32_sqrt(val: f32) -> f32 {
    if val <= 0.0 {
        return 0.0;
    }
    let i = val.to_bits();
    let i = (i >> 1) + 0x1fbb4000;
    let mut x = f32::from_bits(i);
    x = 0.5 * (x + val / x);
    x = 0.5 * (x + val / x);
    x = 0.5 * (x + val / x);
    x = 0.5 * (x + val / x);
    x
}

#[inline]
fn hash_bytes_with_seed(bytes: &[u8], seed: u64) -> u64 {
    let mut h = seed;
    for &b in bytes {
        let c = b.to_ascii_lowercase();
        h ^= c as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58476d1ce4e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d049bb133111eb);
    h ^= h >> 31;
    h
}

const PROJECTION_SEEDS: [u64; 12] = [
    0x517cc1b727220a95,
    0x6c62272e07bb0142,
    0x9e3779b97f4a7c15,
    0x243f6a8885a308d3,
    0x13198a2e03707344,
    0xa4093822299f31d0,
    0x712feb58476d1ce4,
    0x3c6ef372fe94f82b,
    0xbb67ae8584caa73b,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

#[inline]
fn is_token_boundary(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'\n' | b'\r' | b'.' | b',' | b';' | b':' | b'!' | b'?' | b'/' | b'\\'
            | b'-' | b'_' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'"' | b'\''
    )
}

fn project_token(token: &[u8], token_idx: usize, out: &mut [f32], dim: usize) {
    if token.is_empty() || dim == 0 {
        return;
    }
    let pos_weight = 1.0f32 / (1.0f32 + 0.03f32 * (token_idx as f32));
    for &seed in &PROJECTION_SEEDS {
        let h = hash_bytes_with_seed(token, seed);
        let idx = (h as usize) % dim;
        let sign = if (h >> 32) & 1 == 0 { 1.0f32 } else { -1.0f32 };
        out[idx] += sign * pos_weight;
    }
    if token.len() >= 2 {
        for j in 0..=token.len() - 2 {
            let bigram = &token[j..j + 2];
            let h = hash_bytes_with_seed(bigram, 0x3c6ef372fe94f82b);
            let idx = (h as usize) % dim;
            let sign = if (h >> 32) & 1 == 0 { 0.35f32 } else { -0.35f32 };
            out[idx] += sign * pos_weight;
        }
    }
    if token.len() >= 3 {
        for j in 0..=token.len() - 3 {
            let trigram = &token[j..j + 3];
            let h = hash_bytes_with_seed(trigram, 0x9e3779b97f4a7c15);
            let idx = (h as usize) % dim;
            let sign = if (h >> 32) & 1 == 0 { 0.5f32 } else { -0.5f32 };
            out[idx] += sign * pos_weight;
        }
    }
}

/// Computes an L2-normalized float embedding vector for arbitrary target dimensions.
pub fn compute_text_embedding_dim_f32(text: &[u8], out: &mut [f32], target_dim: usize) {
    let dim = target_dim.min(out.len());
    if dim == 0 {
        return;
    }
    for v in out[..dim].iter_mut() {
        *v = 0.0;
    }
    if text.is_empty() {
        return;
    }
    let mut token_start = 0usize;
    let mut in_token = false;
    let mut token_index = 0usize;
    let len = text.len();
    for i in 0..=len {
        let is_end = i == len || is_token_boundary(text[i]);
        if is_end {
            if in_token {
                let token = &text[token_start..i];
                project_token(token, token_index, out, dim);
                token_index = token_index.saturating_add(1);
                in_token = false;
            }
        } else if !in_token {
            token_start = i;
            in_token = true;
        }
    }
    let mut sum_sq = 0.0f32;
    for &v in out[..dim].iter() {
        sum_sq += v * v;
    }
    let norm = f32_sqrt(sum_sq);
    if norm > 1e-12 {
        let inv_norm = 1.0 / norm;
        for v in out[..dim].iter_mut() {
            *v *= inv_norm;
        }
    }
}

/// Quantizes an L2-normalized float embedding slice into Q7 fixed-point representation (`[-127, 127]`).
pub fn quantize_f32_to_q7(f32_vec: &[f32], q7_out: &mut [i8]) {
    let len = f32_vec.len().min(q7_out.len());
    for i in 0..len {
        let scaled = f32_vec[i] * 127.0f32;
        let rounded = if scaled >= 0.0 { scaled + 0.5f32 } else { scaled - 0.5f32 };
        let clamped = if rounded > 127.0 { 127.0 } else if rounded < -127.0 { -127.0 } else { rounded };
        q7_out[i] = clamped as i8;
    }
}

/// Computes a normalized Q7 fixed-point embedding directly from input text into `out`.
pub fn compute_text_embedding_q7(text: &[u8], out: &mut [i8]) {
    let dim = out.len().min(768);
    let mut temp = [0.0f32; 768];
    compute_text_embedding_dim_f32(text, &mut temp[..dim], dim);
    quantize_f32_to_q7(&temp[..dim], &mut out[..dim]);
}

/// The most bytes of a model identifier a management request may carry.
///
/// WHY the window is here and not in the service: a mailbox message carries
/// sixty-four bytes, and the identifier has to fit inside one. A catalogue
/// identifier is at most forty bytes, so a request naming a longer one is not
/// naming a model this platform published.
pub const MODEL_REQUEST_ID_BYTES: usize = 56;

/// The identifier the model-management verbs use for the platform's own local
/// model slot.
///
/// WHY the slot has a name of its own: the catalogue names the models the
/// platform publishes, and the local slot holds whatever the person imported
/// onto the device. It is a model the device holds, it has a publication of its
/// own, and the verbs have to be able to name it -- a request that could name
/// a path instead would let a caller choose which file the platform removes.
pub const MODEL_LOCAL_SLOT_ID: &str = "local-model";

/// A model-management request: the identifier of one model, or nothing for a
/// listing.
///
/// WHY the payload is the identifier and nothing else: a request that could
/// carry a path would let the caller choose which file the platform acts on,
/// and the catalogue's own `device_path` is the only path the platform acts on.
#[derive(Clone, Copy)]
pub struct ModelRequest {
    /// The identifier's bytes.
    pub id: [u8; MODEL_REQUEST_ID_BYTES],
    /// How much of `id` is text.
    pub id_len: u16,
}

impl ModelRequest {
    /// A request that names no model, for a listing.
    pub const fn for_list() -> Self {
        ModelRequest {
            id: [0; MODEL_REQUEST_ID_BYTES],
            id_len: 0,
        }
    }

    /// A request that names one model.
    ///
    /// Returns `None` when the identifier does not fit the window: a request
    /// carrying a cut identifier would name a model the catalogue does not
    /// have, and the service would answer about a model nobody published.
    pub fn for_id(id: &str) -> Option<Self> {
        let bytes = id.as_bytes();
        if bytes.is_empty() || bytes.len() > MODEL_REQUEST_ID_BYTES {
            return None;
        }
        let mut request = Self::for_list();
        request.id[..bytes.len()].copy_from_slice(bytes);
        request.id_len = bytes.len() as u16;
        Some(request)
    }

    /// The identifier as text.
    pub fn id_str(&self) -> &str {
        self.id.get(..self.id_len as usize).and_then(|id| core::str::from_utf8(id).ok()).unwrap_or("")
    }

    /// Writes the request's payload and reports how many bytes it took.
    ///
    /// Returns zero when the buffer cannot hold the identifier: a half-written
    /// request would name a model the service cannot resolve.
    pub fn to_bytes(&self, out: &mut [u8]) -> usize {
        let len = self.id_len as usize;
        if len > self.id.len() || out.len() < len || core::str::from_utf8(&self.id[..len]).is_err() {
            return 0;
        }
        out[..len].copy_from_slice(&self.id[..len]);
        len
    }
}

/// Zero-copy wire descriptor for sending inference requests to Ring-3 `aid`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AiInferenceRequest {
    /// Target model identifier (e.g., 1 = EmbeddingGemma 2 740M, 2 = Gemma 4 2B).
    pub model_id: u32,
    /// Requested output Matryoshka dimension (128, 256, 512, 768).
    pub target_dim: u32,
    /// Input byte length in shared memory buffer.
    pub input_len: u32,
    /// Modality and execution flags (bit 0: text, bit 1: image, bit 2: audio).
    pub flags: u32,
    /// Byte offset into the shared memory zero-copy DMA ring pipe.
    pub input_offset: u64,
}

/// Zero-copy wire descriptor for receiving inference responses from Ring-3 `aid`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AiInferenceResponse {
    /// Execution status code (0 = Success, non-zero = error).
    pub status: u32,
    /// Resulting vector dimension produced.
    pub output_dim: u32,
    /// Cold/warm inference latency in microseconds.
    pub latency_micros: u64,
    /// Byte offset into shared memory holding the output embedding vector.
    pub output_offset: u64,
}

/// The first shared-memory channel id a service may claim for its own answers.
///
/// WHY the number is published: the platform compiles the channels below this one
/// in at boot, so a service that picks an id by guesswork can only guess wrong,
/// and a wrong guess is a refused transfer it cannot tell the person about.
pub const ANSWER_PIPE_FIRST: u32 = 5;

/// How many answer channels exist at once, which is how many apps the device can
/// be carrying an answer for at the same moment.
pub const ANSWER_PIPE_COUNT: u32 = 3;

/// The most one ring slot of an answer channel carries.
pub const ANSWER_SLOT_BYTES: usize = 1024;

/// No channel: the answer could not be streamed at all.
pub const NO_ANSWER_PIPE: u32 = u32::MAX;

/// The notice that says an answer is waiting on a shared-memory channel.
///
/// WHY the answer does not travel by IPC: a mailbox message carries 64 bytes, and
/// a model's answer is not 64 bytes. Sent through the mailbox alone, everything
/// past the 64th byte is dropped by the kernel while the response header goes on
/// reporting the full length. The bytes therefore go over the channel the platform
/// already provides, and this short pointer is what travels by IPC: which channel,
/// how many bytes, and whether the answer succeeded at all.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AiStreamNotice {
    /// Execution status, using the same codes as [`AiInferenceResponse`].
    pub status: u32,
    /// The channel the answer was streamed onto, or [`NO_ANSWER_PIPE`].
    pub pipe_id: u32,
    /// Bytes the service actually handed to the channel.
    pub streamed_len: u32,
    /// The answer's full length, which can exceed what the channel could carry.
    pub total_len: u32,
}

impl AiStreamNotice {
    /// The notice's length on the wire.
    pub const WIRE_LEN: usize = 16;

    /// Writes the notice into `out` and reports how many bytes it took.
    ///
    /// Returns zero when the buffer cannot hold a notice, because a half-written
    /// pointer is worse than none: the reader would act on a channel id it invented.
    pub fn to_bytes(&self, out: &mut [u8]) -> usize {
        if out.len() < Self::WIRE_LEN {
            return 0;
        }
        out[0..4].copy_from_slice(&self.status.to_le_bytes());
        out[4..8].copy_from_slice(&self.pipe_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.streamed_len.to_le_bytes());
        out[12..16].copy_from_slice(&self.total_len.to_le_bytes());
        Self::WIRE_LEN
    }

    /// Reads a notice, or reports that the bytes are not one.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::WIRE_LEN {
            return None;
        }
        let read = |offset: usize| u32::from_le_bytes([bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]]);
        let notice = Self {
            status: read(0),
            pipe_id: read(4),
            streamed_len: read(8),
            total_len: read(12),
        };
        if notice.streamed_len > notice.total_len {
            return None;
        }
        if notice.pipe_id == NO_ANSWER_PIPE {
            if notice.streamed_len != 0 { return None; }
        } else if !(ANSWER_PIPE_FIRST..ANSWER_PIPE_FIRST + ANSWER_PIPE_COUNT).contains(&notice.pipe_id) {
            return None;
        }
        Some(notice)
    }
}

/// The notice that names a model-management answer waiting on a channel.
///
/// WHY the verb travels with the notice: the five model verbs share one
/// answer type, and a caller that had two requests outstanding could not tell
/// which one this answer belonged to. The verb is four bytes, and the notice
/// stays inside the forty bytes an inline mailbox reply keeps.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelAnswerNotice {
    /// Where the answer is waiting and how long it is.
    pub notice: AiStreamNotice,
    /// The verb this answer answers.
    pub verb: u32,
}

impl ModelAnswerNotice {
    /// The notice's length on the wire.
    pub const WIRE_LEN: usize = AiStreamNotice::WIRE_LEN + 4;

    /// Writes the notice into `out` and reports how many bytes it took.
    pub fn to_bytes(&self, out: &mut [u8]) -> usize {
        if out.len() < Self::WIRE_LEN {
            return 0;
        }
        if self.notice.to_bytes(out) == 0 {
            return 0;
        }
        out[16..20].copy_from_slice(&self.verb.to_le_bytes());
        Self::WIRE_LEN
    }

    /// Reads a notice, or reports that the bytes are not one.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::WIRE_LEN {
            return None;
        }
        Some(Self {
            notice: AiStreamNotice::from_bytes(bytes)?,
            verb: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
        })
    }
}

/// A request from the platform to an app: perform one model verb.
///
/// WHY the payload is variable and not a fixed struct: the mailbox carries
/// sixty-four bytes and a catalogue identifier is at most forty, so a fixed
/// struct would spend the rest of the window on zeroes the platform never
/// needed. The wire is the verb's code, the identifier's length, and then the
/// identifier itself.
///
/// WHY the verb travels as a code and not as a message type: the five verbs
/// are message types of their own, and naming one of them here would make a
/// command and an answer indistinguishable to a reader that saw the type first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModelCommand {
    /// The code of the verb to perform.
    pub verb: u8,
    /// The identifier's length.
    pub id_len: u8,
    /// The identifier's bytes.
    pub id: [u8; MODEL_REQUEST_ID_BYTES],
}

impl ModelCommand {
    /// A command that names no model, for a listing.
    pub const fn for_list(verb: u8) -> Self {
        ModelCommand {
            verb,
            id_len: 0,
            id: [0; MODEL_REQUEST_ID_BYTES],
        }
    }

    /// A command that names one model.
    ///
    /// Returns `None` when the identifier does not fit the window: a command
    /// carrying a cut identifier would name a model the catalogue does not
    /// have.
    pub fn for_id(verb: u8, id: &str) -> Option<Self> {
        let bytes = id.as_bytes();
        if bytes.is_empty() || bytes.len() > MODEL_REQUEST_ID_BYTES {
            return None;
        }
        let mut command = Self::for_list(verb);
        command.id[..bytes.len()].copy_from_slice(bytes);
        command.id_len = bytes.len() as u8;
        Some(command)
    }

    /// The identifier as text.
    pub fn id_str(&self) -> &str {
        self.id.get(..self.id_len as usize).and_then(|id| core::str::from_utf8(id).ok()).unwrap_or("")
    }

    /// Writes the command into `out` and reports how many bytes it took.
    ///
    /// Returns zero when the buffer cannot hold the command: a half-written
    /// command would name a model the reader could only guess at.
    pub fn to_bytes(&self, out: &mut [u8]) -> usize {
        let id_len = self.id_len as usize;
        if id_len > self.id.len() || out.len() < 2 + id_len || core::str::from_utf8(&self.id[..id_len]).is_err() {
            return 0;
        }
        out[0] = self.verb;
        out[1] = self.id_len;
        out[2..2 + id_len].copy_from_slice(&self.id[..id_len]);
        2 + id_len
    }

    /// Reads a command, or reports that the bytes are not one.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 2 {
            return None;
        }
        let id_len = bytes[1] as usize;
        if id_len > MODEL_REQUEST_ID_BYTES || bytes.len() != 2 + id_len
            || core::str::from_utf8(&bytes[2..]).is_err() {
            return None;
        }
        let mut command = ModelCommand {
            verb: bytes[0],
            id_len: bytes[1],
            id: [0; MODEL_REQUEST_ID_BYTES],
        };
        command.id[..id_len].copy_from_slice(&bytes[2..2 + id_len]);
        Some(command)
    }
}

/// Zero-copy wire descriptor for sending semantic search & RAG queries to Ring-3 `aid`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AiSearchRequest {
    /// Target Matryoshka dimension (128, 256, 512, 768).
    pub target_dim: u32,
    /// Maximum top-K matches to return (e.g. 3, 5).
    pub top_k: u32,
    /// Minimum similarity confidence threshold in percent (0-100%).
    pub min_confidence: u32,
    /// Input query byte length following this header.
    pub query_len: u32,
}

/// Zero-copy wire descriptor for a single RAG search hit returned from `aid`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AiSearchHit {
    /// Stable 64-bit deterministic chunk ID.
    pub chunk_id: u64,
    /// Start character/byte offset in source document.
    pub start_offset: u32,
    /// End character/byte offset in source document.
    pub end_offset: u32,
    /// Q15 cosine similarity score (-32768 to 32767).
    pub score_q15: i16,
    /// Normalized confidence percentage (0 to 100).
    pub confidence_percent: u8,
    /// Platform Truth Contract: 1 if physical neural weights were used, 0 if lexical fallback.
    pub is_neural: u8,
    /// Byte length of the source document path string following this hit.
    pub path_len: u16,
    /// Byte length of the text snippet following this hit.
    pub snippet_len: u16,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stream_notice_round_trips_through_its_wire_form() {
        // WHY this is worth a test: the notice is the only thing that says whether
        // an answer arrived whole, and a reader that misreads it reports a length
        // the service never sent.
        let notice = AiStreamNotice {
            status: STATUS_SUCCESS,
            pipe_id: ANSWER_PIPE_FIRST,
            streamed_len: 71,
            total_len: 71,
        };
        let mut wire = [0u8; AiStreamNotice::WIRE_LEN];
        assert_eq!(notice.to_bytes(&mut wire), AiStreamNotice::WIRE_LEN);
        assert_eq!(AiStreamNotice::from_bytes(&wire), Some(notice));
    }

    #[test]
    fn a_buffer_too_small_for_a_notice_is_refused_rather_than_guessed() {
        let notice = AiStreamNotice {
            status: STATUS_UNAVAILABLE,
            pipe_id: ANSWER_PIPE_FIRST + 1,
            streamed_len: 4,
            total_len: 900,
        };
        let mut short = [0u8; AiStreamNotice::WIRE_LEN - 1];
        assert_eq!(notice.to_bytes(&mut short), 0);
        // WHY the reader gets nothing rather than a partial: a notice cut at eight
        // bytes would hand it a channel to read with no lengths attached, and it
        // would then claim an answer arrived when it cannot know that one did.
        assert_eq!(AiStreamNotice::from_bytes(&short), None);
        assert_eq!(AiStreamNotice::from_bytes(&[0u8; 8]), None);
    }

    #[test]
    fn model_wire_rejects_corrupt_lengths_utf8_and_unrelated_pipes() {
        let mut request = ModelRequest::for_list();
        request.id_len = u16::MAX;
        assert_eq!(request.id_str(), "");
        assert_eq!(request.to_bytes(&mut [0u8; 64]), 0);
        let mut command = ModelCommand::for_list(1);
        command.id_len = u8::MAX;
        assert_eq!(command.id_str(), "");
        assert_eq!(command.to_bytes(&mut [0u8; 64]), 0);
        assert!(ModelCommand::from_bytes(&[2, 1, 0xff]).is_none());
        assert!(ModelCommand::from_bytes(&[2, 1, b'a', b'b']).is_none());
        assert!(ModelRequest::for_id("").is_none());
        let mut notice = AiStreamNotice {
            status: STATUS_SUCCESS, pipe_id: ANSWER_PIPE_FIRST, streamed_len: 8, total_len: 7,
        };
        let mut wire = [0u8; AiStreamNotice::WIRE_LEN];
        notice.to_bytes(&mut wire);
        assert!(AiStreamNotice::from_bytes(&wire).is_none());
        notice.total_len = 8;
        notice.pipe_id = ANSWER_PIPE_FIRST - 1;
        notice.to_bytes(&mut wire);
        assert!(AiStreamNotice::from_bytes(&wire).is_none());
        notice.pipe_id = NO_ANSWER_PIPE;
        notice.to_bytes(&mut wire);
        assert!(AiStreamNotice::from_bytes(&wire).is_none());
    }

    #[test]
    fn a_model_request_names_a_model_or_names_nothing() {
        let list = ModelRequest::for_list();
        assert_eq!(list.id_len, 0);
        assert_eq!(list.id_str(), "");

        let request = ModelRequest::for_id("embeddinggemma-300m-q8").expect("the id fits");
        assert_eq!(request.id_str(), "embeddinggemma-300m-q8");

        let mut wire = [0u8; 64];
        let len = request.to_bytes(&mut wire);
        assert_eq!(len, request.id_len as usize);
        assert_eq!(&wire[..len], b"embeddinggemma-300m-q8");
    }

    #[test]
    fn a_model_request_that_cannot_carry_its_identifier_is_refused() {
        // WHY this matters: a cut identifier names a model the catalogue does
        // not have, and the service would answer about a model nobody
        // published.
        let long = "x".repeat(MODEL_REQUEST_ID_BYTES + 1);
        assert!(ModelRequest::for_id(&long).is_none());

        let mut short = [0u8; 4];
        let request = ModelRequest::for_id("embeddinggemma").expect("the id fits");
        assert_eq!(request.to_bytes(&mut short), 0);
    }

    #[test]
    fn the_model_management_tags_are_the_ones_the_kernel_reserves() {
        // WHY this is worth naming: the kernel reserves these kinds for the
        // inference service by their bytes, so a tag that drifted here would
        // leave the service's own requests unroutable.
        assert_eq!(&MSG_TYPE_MODEL_LIST.to_be_bytes(), b"MDLS");
        assert_eq!(&MSG_TYPE_MODEL_INSTALL.to_be_bytes(), b"MDIN");
        assert_eq!(&MSG_TYPE_MODEL_UNINSTALL.to_be_bytes(), b"MDUN");
        assert_eq!(&MSG_TYPE_MODEL_LOAD.to_be_bytes(), b"MDLD");
        assert_eq!(&MSG_TYPE_MODEL_UNLOAD.to_be_bytes(), b"MDUL");
        assert_eq!(&MSG_TYPE_MODEL_NOTICE.to_be_bytes(), b"MDCK");
    }

    #[test]
    fn a_model_answer_notice_carries_the_verb_it_answers() {
        // WHY the verb travels with the notice: the five model verbs share one
        // answer type, and a caller with two requests outstanding has to be
        // able to tell which one this answer belongs to.
        let answer = ModelAnswerNotice {
            notice: AiStreamNotice {
                status: STATUS_SUCCESS,
                pipe_id: ANSWER_PIPE_FIRST,
                streamed_len: 512,
                total_len: 512,
            },
            verb: MSG_TYPE_MODEL_INSTALL,
        };
        let mut wire = [0u8; ModelAnswerNotice::WIRE_LEN];
        assert_eq!(answer.to_bytes(&mut wire), ModelAnswerNotice::WIRE_LEN);
        assert_eq!(ModelAnswerNotice::from_bytes(&wire), Some(answer));
        assert_eq!(
            ModelAnswerNotice::from_bytes(&wire[..ModelAnswerNotice::WIRE_LEN - 1]),
            None
        );
    }

    #[test]
    fn a_model_command_carries_the_verb_and_the_model_it_names() {
        // WHY the command names the verb as a code: a reader that saw the
        // message type first could not tell a command from an answer.
        let command = ModelCommand::for_id(2, "embeddinggemma-300m-q8").expect("the id fits");
        let mut wire = [0u8; 64];
        let len = command.to_bytes(&mut wire);
        assert_eq!(len, 2 + "embeddinggemma-300m-q8".len());
        assert_eq!(wire[0], 2);
        assert_eq!(wire[1] as usize, "embeddinggemma-300m-q8".len());

        let read = ModelCommand::from_bytes(&wire[..len]).expect("the command reads");
        assert_eq!(read.verb, 2);
        assert_eq!(read.id_str(), "embeddinggemma-300m-q8");
    }

    #[test]
    fn a_model_command_that_names_no_model_is_a_listing() {
        let command = ModelCommand::for_list(1);
        let mut wire = [0u8; 8];
        let len = command.to_bytes(&mut wire);
        assert_eq!(len, 2);
        let read = ModelCommand::from_bytes(&wire[..len]).expect("the command reads");
        assert_eq!(read.verb, 1);
        assert_eq!(read.id_str(), "");
    }

    #[test]
    fn a_model_command_that_cannot_carry_its_identifier_is_refused() {
        let long = "x".repeat(MODEL_REQUEST_ID_BYTES + 1);
        assert!(ModelCommand::for_id(2, &long).is_none());

        let mut short = [0u8; 4];
        let command = ModelCommand::for_id(2, "embeddinggemma").expect("the id fits");
        assert_eq!(command.to_bytes(&mut short), 0);

        assert_eq!(ModelCommand::from_bytes(&[2]), None);
        assert_eq!(ModelCommand::from_bytes(&[2, 40, b'a']), None);
    }

    #[test]
    fn the_model_command_tag_is_the_one_the_kernel_sends() {
        assert_eq!(&MSG_TYPE_MODEL_COMMAND.to_be_bytes(), b"MDCT");
    }

    #[test]
    fn test_matryoshka_dimensions() {
        assert_eq!(MatryoshkaDim::from_u32(128), Some(MatryoshkaDim::Dim128));
        assert_eq!(MatryoshkaDim::from_u32(256), Some(MatryoshkaDim::Dim256));
        assert_eq!(MatryoshkaDim::from_u32(512), Some(MatryoshkaDim::Dim512));
        assert_eq!(MatryoshkaDim::from_u32(768), Some(MatryoshkaDim::Dim768));
        assert_eq!(MatryoshkaDim::from_u32(1024), None);
    }

    #[test]
    fn cosine_large_norm_product_does_not_wrap() {
        let a = std::vec![127i8; 300_000];
        let b = std::vec![-127i8; 300_000];
        assert_eq!(cosine_similarity_q7(&a, &a), 32767);
        assert_eq!(cosine_similarity_q7(&a, &b), -32767);
        assert_eq!(cosine_similarity_q7(&a, &b[..128]), -32767);
    }

    #[test]
    fn test_cosine_similarity() {
        let v1 = [64i8; 128];
        let v2 = [64i8; 128];
        // Identical vectors -> similarity ~ 1.0 (32767)
        let sim = cosine_similarity_q7(&v1, &v2);
        assert_eq!(sim, 32767);

        let mut v3 = [0i8; 128];
        for i in 0..128 {
            v3[i] = -v1[i];
        }
        // Opposite vectors -> similarity ~ -1.0 (-32767)
        let sim_opp = cosine_similarity_q7(&v1, &v3);
        assert_eq!(sim_opp, -32767);

        let mut v_orth = [0i8; 128];
        for i in 0..64 {
            v_orth[i] = 64;
        }
        for i in 64..128 {
            v_orth[i] = -64;
        }
        // Dot product of [64; 128] and [64.. -64..] is 64*64*64 - 64*64*64 = 0
        let sim_orth = cosine_similarity_q7(&v1, &v_orth);
        assert_eq!(sim_orth, 0);
    }
}
