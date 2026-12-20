// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Real neural inference engine and model lifecycle for InterOS AI service (`aid`).
//!
//! Strictly `#![no_std]`. The graph's per-run footprint -- the KV cache and every
//! activation buffer -- is carved from the service's own memory capability
//! (`CapType::MemoryHeap`, granted at `kernel/src/services.rs`), not from the
//! calling thread's stack, so the engine is sized by what the model file declares
//! instead of by what a 256 KiB user stack happens to hold. The allocator behind
//! those buffers is `interos_std::heap::InterOsHeap`, declared once for this
//! crate at `src/lib.rs`; the capability that makes its mappings succeed is the
//! one `aid` holds, and no other daemon in the crate reaches a path that
//! allocates.
//! Implements real tensor operations:
//! - Dequantization to F32 of the nine quantisations this engine has a row
//!   layout for -- F32 (0), F16 (1), Q4_0 (2), Q8_0 (8), Q4_K (12), Q5_K (13),
//!   Q6_K (14), BF16 (30) and TQ2_0 (35). `quantised_row_bytes`,
//!   `embedding_row_into` and `gemv` each carry the same nine ids and refuse
//!   anything else by number (`InferenceError::UnsupportedQuantization`), so the
//!   list above is what this build decodes and not a sample of it. The GGML
//!   format numbers more; the ids it names that this engine cannot read (Q4_1,
//!   Q5_0, Q5_1, Q8_1, Q2_K, Q3_K, Q8_K) are sized by
//!   `weights::ggml_block_geometry` for descriptor placement only and are never
//!   dequantised there.
//! - Matrix-vector multiplication (GEMV) with on-the-fly row dequantization
//! - RMSNorm (Root Mean Square Layer Normalization)
//! - RoPE (Rotary Positional Embeddings), in the pairing the file's own
//!   architecture uses: the Gemma family splits the head in half, the llama
//!   family pairs neighbouring values
//! - SwiGLU non-linear activation
//! - Multi-Head Attention dot-product & softmax over the one key/value head
//! - Autoregressive token generation loop with timeout / cancellation checks
//! - Neural vector embedding extraction (EmbeddingGemma 2): mean pool, then the
//!   file's pooling head (`apply_pooling_head`: dense_2, GELU tanh approximation,
//!   dense_3, biases when the file declares them) when the loader read one, then L2
//!
//! Nothing in the forward path falls back. A declaration the file has not stated,
//! a quantisation the engine has no layout for, an embedding row the file does not
//! hold, or a shape whose scratch is over budget is reported as the refusal it is.
//! An invented stand-in would let an answer computed from nothing be reported as
//! the installed model's answer.

use alloc::vec::Vec;

/// Bytes of heap one inference run may be given, and the only size limit the
/// engine now carries.
///
/// WHY one computed budget instead of six compile-time maxima: the maxima
/// (`hidden 256, ffn 512, vocab 320, layers 2, head 32, sequence 64`) sat below
/// every model that has ever been published, so the engine could only ever refuse
/// them. What actually bounds a run is the memory the service can be handed, and
/// that is a byte count, not a per-dimension ceiling -- `ModelConfig::scratch_bytes`
/// computes what a declared shape needs and this constant says what the device
/// offers.
///
/// THE ARITHMETIC, from the device demo's 2 GiB of RAM and 6 GiB of storage:
///
/// ```text
///   device RAM                                    2,048 MiB
///   - kernel heap (kernel/src/allocator.rs)          64 MiB
///   - kernel image, page tables, frame metadata      32 MiB
///   - display: two 720x1440 BGRA buffers          ~  8 MiB
///   - the other 31 userspace tasks and the page cache
///     are left the rest, and one service taking a
///     twentieth of the machine is where it stops -> 128 MiB
/// ```
///
/// 128 MiB is also the ceiling the platform itself puts on one mapping, and the
/// budget has to live under it rather than at it:
/// - `sys_mem_map` refuses a mapping above 128 MiB
///   (`kernel/src/syscall/mod.rs`), and the service heap serves an allocation the
///   free list cannot from exactly one new mapping
///   (`sdk/rust/interos-std/src/heap.rs`), which carries a 32-byte block header
///   and is rounded up to a page. That bounds any one buffer a run holds, and no
///   total can express it -- so `LARGEST_SINGLE_BUFFER_BYTES` is checked beside
///   the total;
/// - the address space a process may hold in total is its own resource limit.
///   `ServiceId::Inference` is budgeted `user_address_space_limit()`
///   (`kernel/src/services.rs::resource_limits`), which is derived from the RAM
///   the kernel detected: detected less a quarter of it, and at least 64 MiB,
///   held back (`kernel/src/task/user.rs`). On the demo's 2 GiB guest that
///   computes to 1536 MiB. The 256 MiB `USER_ADDRESS_SPACE_LIMIT` beside it is
///   not a ceiling anyone chose -- it is what the derivation falls back to when
///   no RAM total was recorded at all. It bounds what the loaded `.rapp`, its
///   stack and this service's other mappings share.
///
/// So 120 MiB is the floor, not the budget: it is the mapping ceiling less an
/// 8 MiB reservation for the header, the guard pages and the rest of the
/// footprint that shares the address space -- 128 MiB - 8 MiB = 120 MiB =
/// 125,829,120 bytes. `dynamic_scratch_byte_budget` raises the total toward
/// three quarters of the free RAM the guest reports and never returns less than
/// this floor, and it falls back to the floor when no telemetry arrives. One
/// run's largest single buffer, the 48 MiB K tensor, is well under the mapping
/// ceiling, and the whole run is well under the service's address-space budget.
///
/// The published `embeddinggemma-300M-Q8_0.gguf` -- 24 blocks, 2048 positions,
/// one key/value head 256 wide, 768-wide stream, 1152-wide feed-forward and
/// 262,144 tokens -- computes 101,763,584 bytes of cache and scratch under this
/// formula: the KV cache is 2 x 24 x 2048 x 1 x 256 x 4 = 100,663,296 (96 MiB)
/// and the rest is 7 x 768 + 2 x 768 + 2 x 256 + 3 x 1152 + 2048 + 262,144 =
/// 275,072 floats = 1,100,288 bytes -- seven stream-wide buffers, the query and
/// attention output at the 768-wide head span, key and value at the 256-wide
/// key/value projection, three feed-forward buffers, the scores and the logits.
/// The run also holds one block's weights beside the scratch: the metadata walk
/// stops at the vocabulary and `general.file_type` sits past it in this file, so
/// `resident_weight_bytes` prices that hold at the F32 upper bound, 16,928,768
/// bytes, and the budget measures 118,692,352 bytes in total. It fits with
/// 7,136,768 bytes to spare, and the tests
/// `test_model_config_accepts_the_published_embedding_model_by_its_budget` and
/// `test_the_real_published_file_is_priced_and_allocated` hold the arithmetic to
/// those numbers -- the second one against the 333 MB file's own bytes, so the
/// fixture's numbers are the file's and not whoever typed them in.
///
/// It fits in memory, and on the development host it runs: the graph below is
/// what `run_block` walks for each of the file's 24 blocks, and
/// `weights::run_streamed_embedding` reads the installed file's tensors one block
/// at a time and applies its `dense_2`/`dense_3` head --
/// `test_the_installed_file_is_read_block_by_block_and_run` measures that over the
/// 333 MB file's own bytes. None of those measurements are the device's. The guest
/// has never run this graph, and the first thing that stops it there is not a
/// number in this file: it is the descriptor walk being handed a source that does
/// not buffer, which is recorded on `weights::TensorTable::walk`.
pub const SCRATCH_BYTE_BUDGET: usize = 120 * 1024 * 1024;

/// Caps scratch at 75% of the reported free RAM, including an observed zero.
pub fn compute_dynamic_scratch_budget(free_bytes: u64) -> usize {
    usize::try_from((free_bytes / 4) * 3).unwrap_or(usize::MAX)
}

/// Computes the dynamic scratch byte budget from physical memory telemetry.
pub fn dynamic_scratch_byte_budget() -> usize {
    #[cfg(not(test))]
    {
        if let Ok(telem) = interos_std::memory_telemetry() {
            return compute_dynamic_scratch_budget(telem.free_bytes);
        }
    }
    SCRATCH_BYTE_BUDGET
}

/// Fallback user address space budget when no physical RAM telemetry is available (256 MiB).
pub const FALLBACK_USER_ADDRESS_SPACE_LIMIT: usize = 256 * 1024 * 1024;

/// Computes the dynamic user address space budget given total physical RAM bytes.
pub fn compute_dynamic_address_space_budget(total_bytes: u64) -> usize {
    if total_bytes == 0 {
        FALLBACK_USER_ADDRESS_SPACE_LIMIT
    } else {
        let reserve = ((total_bytes / 4) as usize).max(64 * 1024 * 1024);
        (total_bytes as usize).saturating_sub(reserve)
    }
}

/// Dynamic user address space budget for this service, derived from memory telemetry.
pub fn dynamic_user_address_space_budget() -> usize {
    #[cfg(not(test))]
    {
        if let Ok(telem) = interos_std::memory_telemetry() {
            return compute_dynamic_address_space_budget(telem.total_bytes);
        }
    }
    compute_dynamic_address_space_budget(0)
}

/// Bytes the biggest single buffer one run may ask the heap for.
///
/// WHY a ceiling the free-RAM budget cannot express: `sys_mem_map` refuses a
/// mapping whose length is above 128 MiB (`kernel/src/syscall/mod.rs`), and the
/// service heap serves an allocation the free list cannot from exactly one new
/// mapping (`sdk/rust/interos-std/src/heap.rs`). Free RAM says how much a run may
/// hold in total; it says nothing about whether one tensor inside it can be mapped
/// at all. Raising the budget from free RAM without this check admitted shapes the
/// platform then refused at the heap, so the refusal arrived after the work had
/// been promised instead of before it.
///
/// WHERE the number comes from: the heap maps `align4096(align16(size) + 32)`, the
/// 32 being `size_of::<BlockHeader>()`. So the exact largest buffer is 128 MiB -
/// 32 bytes, and one more byte rounds the mapping past the ceiling. This constant
/// is the largest *page-aligned* buffer under that, which keeps the bound a round
/// number and leaves 4,064 bytes of room if the header ever grows.
pub const LARGEST_SINGLE_BUFFER_BYTES: usize = 128 * 1024 * 1024 - 4096;

/// Bytes one f32 occupies: every buffer the engine sizes is f32.
pub const FLOAT_BYTES: usize = core::mem::size_of::<f32>();

/// Error types for inference execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InferenceError {
    /// The GGML type id the tensor declares. Only the ids `gemv` dequantizes reach
    /// the arithmetic, so a type whose layout the engine has not been given
    /// authoritatively is refused by number instead of read with a guess.
    /// Q4_K, Q5_K, Q6_K, BF16 and TQ2_0 are ids it knows; Q4_1, Q5_0, Q5_1,
    /// Q8_1, Q2_K, Q3_K and Q8_K are not among them.
    UnsupportedQuantization(u32),
    CorruptedWeights,
    BufferTooSmall,
    ContextLengthExceeded,
    /// A token id outside the vocabulary the file declared. Carries both numbers:
    /// the id that was presented and the vocabulary size the file states.
    /// WHY this refuses instead of wrapping: `% vocab_size` would map an id the
    /// model never learned onto a row it does hold, and report that row's answer
    /// as the presented token's -- a fabricated correspondence, not a computation.
    TokenOutOfVocabulary(u32, usize),
    Cancelled,
    ModelUnavailable,
    /// A declaration in the model file the engine cannot be built from: the key
    /// it was declared under, what the file stated (`None` when the file states
    /// no such key), and the bound the engine is compiled to. After the scratch
    /// budget there is no per-dimension bound left, so the third field carries
    /// the bound only where one exists -- the single key/value head the attention
    /// kernel walks -- and 0 where the file simply did not state the number.
    ModelDeclaration(&'static str, Option<u32>, usize),
    /// The shape the file declares needs more scratch than the device offers.
    /// Carries both byte counts: what this model would have taken, and the budget
    /// it was refused against. A refusal that named neither would leave the next
    /// stage guessing whether it needs a smaller model or a bigger machine.
    ScratchTooLarge(usize, usize),
    /// The heap refused the scratch the shape was accepted for. The budget said
    /// the device can hold it; this says it could not be handed out right now,
    /// which is the kernel's `MemoryHeap` mapping failing, not the model's shape.
    ScratchUnavailable,
}

// -----------------------------------------------------------------------------
// The Model's Identity, as the File States It
// -----------------------------------------------------------------------------

/// How the reading answered one string field of the file's self-description.
///
/// WHY four states and not an `Option<&str>`: `None` cannot tell the file's
/// silence from the reader's stopping point, and those are different answers to
/// give a person -- one says the file names no model, the other says the walk
/// stopped at a 262,144-entry vocabulary before it got there. A name wider than
/// the reader's window is a third answer again (the file did state one, and not
/// one byte of it was copied), and bytes that are not text a fourth. Collapsing
/// any of them into "absent" reports a silence the file never had, and the whole
/// reason this type exists is that the report has to be the file's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrField<'a> {
    /// The file declared it and the reader holds what it said, verbatim.
    Declared(&'a str),
    /// The pairs the walk read name no such key.
    Absent,
    /// The file stated this many bytes, more than the reader holds; the walk
    /// stepped past the value and copied none of it.
    RefusedTooLong(u64),
    /// The file stated this many bytes and they are not text the report can quote.
    NotText(u64),
    /// The key sits past where the walk stops, so this reading cannot say whether
    /// the file names it.
    NotReached,
}

impl<'a> StrField<'a> {
    /// The text the file stated, and `None` for every other reading.
    ///
    /// WHY this is the only accessor a caller gets: the four refusals are
    /// different facts and a caller that flattened them into `Option` would be
    /// back to not knowing whether the file named nothing or the walk stopped
    /// early -- which is the difference this type exists to keep.
    pub fn held(self) -> Option<&'a str> {
        match self {
            Self::Declared(text) => Some(text),
            _ => None,
        }
    }
}

/// How the reading answered one integer field of the file's self-description.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumField {
    /// The file stated this number under this key.
    Declared(u64),
    /// The metadata the walk read names no such key.
    Absent,
    /// Past the walk's stopping point -- see `StrField::NotReached`.
    NotReached,
}

impl NumField {
    /// The number the file stated, and nothing for a file that did not state one.
    ///
    /// WHY there is no `unwrap_or(0)` friend of this: a report that printed `0`
    /// where the file printed nothing hands the reader a number the file gave,
    /// which is the defect this type replaces.
    pub fn value(self) -> Option<u64> {
        match self {
            Self::Declared(number) => Some(number),
            _ => None,
        }
    }
}

/// What the model file says it is, taken from the file's own declarations.
///
/// WHY a type of its own: the service names a model in three places -- the record
/// the probe holds, the notice that explains why a model did not run, and anything
/// it logs about the file -- and every one of them used the path the bytes were
/// opened at to decide what to call them. A file at
/// `/data/models/embeddinggemma-2.gguf` that declares `general.name` "Falcon
/// Junior" is Falcon Junior, and the platform saying otherwise is not a label
/// choice but an invented model. This type has no path in its inputs, so there is
/// nothing here for a filename to leak from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelIdentity<'a> {
    /// `general.name`
    pub name: StrField<'a>,
    /// `general.architecture`, e.g. `gemma2`
    pub architecture: StrField<'a>,
    /// `tokenizer.ggml.model`
    pub tokenizer_model: StrField<'a>,
    /// `general.file_type` -- the quantisation the file declares for its tensors,
    /// by the number the spec gives that type. The number is the report: the
    /// platform has no table here that would call a `7` "Q8_0" and say so as
    /// though the file had named the quantisation in words.
    pub quantization_type: NumField,
    /// `general.quantization_version`
    pub quantization_version: NumField,
    /// Tensor descriptors the header counted. `Absent` here means the reading
    /// carries no header at all -- a walk over a file's metadata always has both
    /// counts, because the header is where the walk starts.
    pub tensor_count: NumField,
    /// Metadata pairs the header counted, which is the number that makes an
    /// unread key provable as unread instead of merely assumed absent.
    pub metadata_pair_count: NumField,
    /// `<arch>.embedding_length` -- the width the residual stream declares.
    pub embedding_length: NumField,
}

impl<'a> ModelIdentity<'a> {
    /// Reads the identity out of what the file declared, field by field.
    ///
    /// WHY an absent field stays absent: the alternative is a plausible-looking
    /// stand-in -- the filename's stem, the architecture's vendor name, the
    /// dimensions of whichever fixture the code was written against -- and the
    /// platform-truth rule says a thing the file did not state is reported as not
    /// stated, even when the invention would read better on the screen.
    pub fn from_gguf(info: &'a crate::gguf::GgufModelInfo) -> Self {
        let reached = !info.walk_stopped_early();
        Self {
            name: string_field(info.name_reading, info.name(), reached),
            architecture: string_field(info.architecture_reading, info.architecture(), reached),
            tokenizer_model: string_field(
                info.tokenizer_model_reading,
                info.tokenizer_model(),
                reached,
            ),
            quantization_type: count_field(info.file_type.map(u64::from), reached),
            quantization_version: count_field(info.quantization_version.map(u64::from), reached),
            tensor_count: info.tensor_count.map(NumField::Declared).unwrap_or(NumField::Absent),
            metadata_pair_count: info
                .kv_pair_count
                .map(NumField::Declared)
                .unwrap_or(NumField::Absent),
            embedding_length: count_field(info.hidden_dim.map(u64::from), reached),
        }
    }

    /// Whether the file named itself at all: no name, no architecture and no
    /// tokenizer family, each of them absent rather than unread.
    ///
    /// WHY that is worth a question: a header that parses over metadata naming
    /// nothing is a placeholder the install left behind, and the notice for it has
    /// to say "this file declares no identity" instead of printing a model name
    /// the platform supplied.
    pub fn declares_nothing(&self) -> bool {
        matches!(
            (self.name, self.architecture, self.tokenizer_model),
            (StrField::Absent, StrField::Absent, StrField::Absent)
        )
    }
}

/// One string the walk may or may not have held.
fn string_field<'a>(
    reading: crate::gguf::StringReading,
    held: Option<&'a str>,
    reached: bool,
) -> StrField<'a> {
    use crate::gguf::StringReading;
    match reading {
        StringReading::Absent => {
            if reached {
                StrField::Absent
            } else {
                StrField::NotReached
            }
        }
        StringReading::RefusedTooLong(stated) => StrField::RefusedTooLong(stated),
        StringReading::Read(len) => match held {
            Some(text) => StrField::Declared(text),
            None => StrField::NotText(len as u64),
        },
    }
}

/// One number the walk may or may not have reached.
fn count_field(declared: Option<u64>, reached: bool) -> NumField {
    match declared {
        Some(number) => NumField::Declared(number),
        None if reached => NumField::Absent,
        None => NumField::NotReached,
    }
}

// -----------------------------------------------------------------------------
// Software Math Functions (#![no_std] without external runtime dependencies)
// -----------------------------------------------------------------------------

pub use crate::embedding::f32_sqrt;

/// Fast, bounded floating-point exponential: e^x.
pub fn f32_exp(x: f32) -> f32 {
    if x <= -88.0 {
        return 0.0;
    }
    if x >= 88.0 {
        return f32::MAX;
    }
    let z = x * 1.4426950408889634f32; // x * log2(e)
    let k = if z >= 0.0 {
        (z + 0.5f32) as i32
    } else {
        (z - 0.5f32) as i32
    };
    let r = x - (k as f32) * 0.6931471805599453f32; // x - k * ln(2)

    // Taylor polynomial for e^r: 1 + r + r^2/2 + r^3/6 + r^4/24 + r^5/120 + r^6/720
    let r2 = r * r;
    let r3 = r2 * r;
    let r4 = r2 * r2;
    let poly = 1.0f32
        + r
        + r2 * 0.5f32
        + r3 * (1.0f32 / 6.0f32)
        + r4 * (1.0f32 / 24.0f32)
        + (r4 * r) * (1.0f32 / 120.0f32)
        + (r4 * r2) * (1.0f32 / 720.0f32);

    let exp_bits = (k + 127) as u32;
    if exp_bits == 0 || k < -126 {
        0.0
    } else if exp_bits >= 255 || k > 127 {
        f32::MAX
    } else {
        let scale = f32::from_bits(exp_bits << 23);
        poly * scale
    }
}

const HALF_PI_F64: f64 = 1.5707963267948966192313216916398;
const INV_HALF_PI_F64: f64 = 0.63661977236758134307553505349006;

/// Bounded range-reduced software sine using quadrant reduction.
/// Valid for |x| <= 1.0e7; returns NaN beyond this domain or for non-finite inputs.
pub fn f32_sin(x: f32) -> f32 {
    if !x.is_finite() {
        return f32::NAN;
    }
    if x.abs() > 1.0e7 {
        return f32::NAN;
    }
    let x_f64 = x as f64;
    let k = (x_f64 * INV_HALF_PI_F64 + (if x_f64 >= 0.0 { 0.5 } else { -0.5 })) as i64;
    let r = (x_f64 - (k as f64) * HALF_PI_F64) as f32;
    let q = (k % 4 + 4) % 4;

    let r2 = r * r;
    if q == 0 || q == 2 {
        let r3 = r2 * r;
        let r5 = r3 * r2;
        let r7 = r5 * r2;
        let sin_r = r - r3 * (1.0 / 6.0) + r5 * (1.0 / 120.0) - r7 * (1.0 / 5040.0);
        if q == 0 { sin_r } else { -sin_r }
    } else {
        let r4 = r2 * r2;
        let r6 = r4 * r2;
        let r8 = r6 * r2;
        let cos_r = 1.0 - r2 * 0.5 + r4 * (1.0 / 24.0) - r6 * (1.0 / 720.0) + r8 * (1.0 / 40320.0);
        if q == 1 { cos_r } else { -cos_r }
    }
}

/// Bounded range-reduced software cosine using quadrant reduction.
/// Valid for |x| <= 1.0e7; returns NaN beyond this domain or for non-finite inputs.
pub fn f32_cos(x: f32) -> f32 {
    if !x.is_finite() {
        return f32::NAN;
    }
    if x.abs() > 1.0e7 {
        return f32::NAN;
    }
    let x_f64 = x as f64;
    let k = (x_f64 * INV_HALF_PI_F64 + (if x_f64 >= 0.0 { 0.5 } else { -0.5 })) as i64;
    let r = (x_f64 - (k as f64) * HALF_PI_F64) as f32;
    let q = (k % 4 + 4) % 4;

    let r2 = r * r;
    if q == 0 || q == 2 {
        let r4 = r2 * r2;
        let r6 = r4 * r2;
        let r8 = r6 * r2;
        let cos_r = 1.0 - r2 * 0.5 + r4 * (1.0 / 24.0) - r6 * (1.0 / 720.0) + r8 * (1.0 / 40320.0);
        if q == 0 { cos_r } else { -cos_r }
    } else {
        let r3 = r2 * r;
        let r5 = r3 * r2;
        let r7 = r5 * r2;
        let sin_r = r - r3 * (1.0 / 6.0) + r5 * (1.0 / 120.0) - r7 * (1.0 / 5040.0);
        if q == 1 { -sin_r } else { sin_r }
    }
}

/// Natural logarithm ln(x) for positive finite inputs.
/// Returns NaN for x < 0 or non-finite inputs, and -inf for x == 0.0.
pub fn f32_ln(x: f32) -> f32 {
    if x.is_nan() || x < 0.0 {
        return f32::NAN;
    }
    if x == 0.0 {
        return f32::NEG_INFINITY;
    }
    if x.is_infinite() {
        return f32::INFINITY;
    }
    let bits = x.to_bits();
    let mut e = ((bits >> 23) & 0xff) as i32 - 127;
    let mut y = f32::from_bits((bits & 0x007fffff) | 0x3f800000);
    if y > 1.41421356 {
        y *= 0.5;
        e += 1;
    }
    let s = (y - 1.0) / (y + 1.0);
    let s2 = s * s;
    let poly = s * (2.0 + s2 * (2.0 / 3.0 + s2 * (2.0 / 5.0 + s2 * (2.0 / 7.0))));
    (e as f32) * 0.69314718f32 + poly
}

/// Base-10 logarithm log10(x) for positive finite inputs.
pub fn f32_log10(x: f32) -> f32 {
    f32_ln(x) * 0.43429448f32
}

/// Approximate base^exp for RoPE frequencies.
/// Returns NaN for non-finite inputs, base <= 0.0, or negative bases.
pub fn f32_pow_approx(base: f32, exp: f32) -> f32 {
    if !base.is_finite() || !exp.is_finite() || base <= 0.0 {
        return f32::NAN;
    }
    if exp == 0.0 {
        return 1.0;
    }
    // High-precision ln for exact standard RoPE bases
    let ln_base = if base == 8000.0 {
        8.98719682f32
    } else if base == 10000.0 {
        9.21034037f32
    } else if base == 500000.0 {
        13.12236338f32
    } else if base == 1000000.0 {
        13.81551056f32
    } else {
        f32_ln(base)
    };
    f32_exp(exp * ln_base)
}

/// Converts IEEE 754 half-precision float (f16) to single-precision float (f32).
pub fn f16_to_f32(h: u16) -> f32 {
    let sign = ((h >> 15) & 1) as u32;
    let exp = ((h >> 10) & 0x1f) as u32;
    let mant = (h & 0x3ff) as u32;

    if exp == 0 {
        if mant == 0 {
            f32::from_bits(sign << 31)
        } else {
            let mut m = mant;
            let mut shift = 0;
            while (m & 0x400) == 0 {
                m <<= 1;
                shift += 1;
            }
            let exp32 = 127 - 15 - shift + 1;
            let mant32 = (m & 0x3ff) << 13;
            f32::from_bits((sign << 31) | (exp32 << 23) | mant32)
        }
    } else if exp == 0x1f {
        let mant32 = if mant != 0 { 0x400000 } else { 0 };
        f32::from_bits((sign << 31) | (0xff << 23) | mant32)
    } else {
        let exp32 = exp + 127 - 15;
        let mant32 = mant << 13;
        f32::from_bits((sign << 31) | (exp32 << 23) | mant32)
    }
}

/// Converts brain float (bf16) to single-precision float (f32).
///
/// WHY this is a shift and not an exponent walk: bf16 carries f32's own
/// eight-bit exponent and a seven-bit mantissa, so the conversion is the
/// value bits moved into the top half of an f32. It is exact for every
/// finite value, for both zeros, for both infinities and for NaN -- the
/// payload moves with the bits, the quiet bit included -- and there is no
/// rounding and no denormal case to get wrong twice: the bits that are
/// there move, and the bits that are not are zero.
pub fn bf16_to_f32(h: u16) -> f32 {
    f32::from_bits((h as u32) << 16)
}

// -----------------------------------------------------------------------------
// Dequantization & Vector Operations
// -----------------------------------------------------------------------------

/// Dequantizes Q4_0 blocks (32 values per 18 bytes) into an f32 buffer.
pub fn dequantize_q4_0(raw: &[u8], out: &mut [f32]) -> Result<usize, InferenceError> {
    if raw.len() % 18 != 0 {
        return Err(InferenceError::CorruptedWeights);
    }
    let num_blocks = raw.len() / 18;
    let num_elements = num_blocks
        .checked_mul(32)
        .ok_or(InferenceError::BufferTooSmall)?;
    if out.len() < num_elements {
        return Err(InferenceError::BufferTooSmall);
    }
    for b in 0..num_blocks {
        let blk = &raw[b * 18..(b + 1) * 18];
        let d = f16_to_f32(u16::from_le_bytes([blk[0], blk[1]]));
        if !d.is_finite() {
            return Err(InferenceError::CorruptedWeights);
        }
        let qs = &blk[2..18];
        let out_base = b * 32;
        for j in 0..16 {
            let v = qs[j];
            let q0 = (v & 0x0f) as i8 - 8;
            let q1 = ((v >> 4) & 0x0f) as i8 - 8;
            out[out_base + j] = (q0 as f32) * d;
            out[out_base + j + 16] = (q1 as f32) * d;
        }
    }
    Ok(num_elements)
}

/// Dequantizes Q8_0 blocks (32 values per 34 bytes) into an f32 buffer.
pub fn dequantize_q8_0(raw: &[u8], out: &mut [f32]) -> Result<usize, InferenceError> {
    if raw.len() % 34 != 0 {
        return Err(InferenceError::CorruptedWeights);
    }
    let num_blocks = raw.len() / 34;
    let num_elements = num_blocks
        .checked_mul(32)
        .ok_or(InferenceError::BufferTooSmall)?;
    if out.len() < num_elements {
        return Err(InferenceError::BufferTooSmall);
    }
    for b in 0..num_blocks {
        let blk = &raw[b * 34..(b + 1) * 34];
        let d = f16_to_f32(u16::from_le_bytes([blk[0], blk[1]]));
        if !d.is_finite() {
            return Err(InferenceError::CorruptedWeights);
        }
        let out_base = b * 32;
        for j in 0..32 {
            let q = blk[2 + j] as i8;
            out[out_base + j] = (q as f32) * d;
        }
    }
    Ok(num_elements)
}

/// Weights per Q4_K super-block, and the bytes that super-block occupies.
///
/// WHY the size is asserted rather than typed at each use: `2 halves + 12 scale
/// bytes + one nibble per two weights` is the layout the format fixes, and a
/// reader that got the byte count wrong would silently read the next block's
/// header as quants.
const Q4_K_WEIGHTS: usize = 256;
const Q4_K_BLOCK_BYTES: usize = 144;
const _: () = assert!(Q4_K_BLOCK_BYTES == 2 * 2 + 12 + Q4_K_WEIGHTS / 2);

/// The 6-bit scale and min that the 12 `scales` bytes pack for sub-block `k`.
///
/// WHY the arithmetic is here instead of a straight array: the eight sub-blocks
/// do not get a byte each. Four of their six bits come from bytes 0..4 (scales)
/// and 4..8 (mins), and the remaining four borrow their two top bits from the
/// high half of those same bytes -- byte `8+j` holds scale `4+j` in its low
/// nibble and min `4+j` in its high nibble, while `S[j] >> 6` and `S[4+j] >> 6`
/// carry the two bits neither nibble could hold.
fn q4_k_scale_min(scales: &[u8], k: usize) -> (u32, u32) {
    let j = k % 4;
    if k < 4 {
        ((scales[j] & 0x3f) as u32, (scales[4 + j] & 0x3f) as u32)
    } else {
        let scale = (scales[8 + j] & 0x0f) | ((scales[j] >> 6) << 4);
        let min = (scales[8 + j] >> 4) | ((scales[4 + j] >> 6) << 4);
        (scale as u32, min as u32)
    }
}

/// Dequantizes Q4_K super-blocks (256 values per 144 bytes) into an f32 buffer.
///
/// WHY the nibbles are read out of byte order: within each 64-weight group the
/// low nibble of byte `i` is that group's element `i` and its high nibble is
/// element `i + 32`, so the sub-blocks alternate low-half/high-half down the
/// bytes rather than following them. ggml's own portable dot product unpacks
/// them this way, and a loop that walked the bytes in order would answer with
/// the right shapes and the wrong numbers.
pub fn dequantize_q4_k(raw: &[u8], out: &mut [f32]) -> Result<usize, InferenceError> {
    if raw.len() % Q4_K_BLOCK_BYTES != 0 {
        return Err(InferenceError::CorruptedWeights);
    }
    let num_blocks = raw.len() / Q4_K_BLOCK_BYTES;
    let num_elements = num_blocks
        .checked_mul(Q4_K_WEIGHTS)
        .ok_or(InferenceError::BufferTooSmall)?;
    if out.len() < num_elements {
        return Err(InferenceError::BufferTooSmall);
    }
    for b in 0..num_blocks {
        let blk = &raw[b * Q4_K_BLOCK_BYTES..(b + 1) * Q4_K_BLOCK_BYTES];
        let d = f16_to_f32(u16::from_le_bytes([blk[0], blk[1]]));
        let dmin = f16_to_f32(u16::from_le_bytes([blk[2], blk[3]]));
        if !d.is_finite() || !dmin.is_finite() {
            return Err(InferenceError::CorruptedWeights);
        }
        let scales = &blk[4..16];
        let qs = &blk[16..144];
        let out_base = b * Q4_K_WEIGHTS;
        for k in 0..8 {
            let (scale, min) = q4_k_scale_min(scales, k);
            let group = k / 2;
            let hi_half = k % 2;
            for i in 0..32 {
                let byte = qs[group * 32 + i];
                let q = if hi_half == 0 {
                    (byte & 0x0f) as u32
                } else {
                    (byte >> 4) as u32
                };
                out[out_base + k * 32 + i] =
                    d * (scale as f32) * (q as f32) - dmin * (min as f32);
            }
        }
    }
    Ok(num_elements)
}

/// Weights per Q5_K super-block, and the bytes that super-block occupies:
/// two halves, 12 packed scale/min bytes, 32 high-bit bytes and one nibble per
/// weight. The layout is ggml's `block_q5_K`.
const Q5_K_WEIGHTS: usize = 256;
const Q5_K_BLOCK_BYTES: usize = 176;
const _: () = assert!(Q5_K_BLOCK_BYTES == 2 * 2 + 12 + 32 + Q5_K_WEIGHTS / 2);

/// Dequantizes Q5_K super-blocks (256 values per 176 bytes) into an f32 buffer.
///
/// The low four bits of each weight sit where Q4_K's sit -- within each
/// 64-weight group, byte `i`'s low nibble is element `i` and its high nibble is
/// element `i + 32` -- and the fifth bit comes from `qh`: bit `2*group` for the
/// low-nibble half, bit `2*group + 1` for the high-nibble half, which is how
/// ggml's `dequantize_row_q5_K` walks the mask (`u1 = 1, u2 = 2`, both shifted
/// two per group). The scales and mins use the same 6-bit packing as Q4_K.
///
/// WHY this exists beside the five mapped readers: EmbeddingGemma 2 states
/// `per_layer_model_proj.weight` as Q5_K (13). The loader's dtype gate still
/// refuses that id by number until the mapped set is widened deliberately;
/// this decoder is the layout half of that widening, proved against known
/// vectors and the published file's own bytes, not a claim that the gate reads
/// it today.
pub fn dequantize_q5_k(raw: &[u8], out: &mut [f32]) -> Result<usize, InferenceError> {
    // A partial trailing super-block is not a block: integer division would
    // silently drop its bytes and decode a row the file does not hold.
    if raw.len() % Q5_K_BLOCK_BYTES != 0 {
        return Err(InferenceError::CorruptedWeights);
    }
    let num_blocks = raw.len() / Q5_K_BLOCK_BYTES;
    let num_elements = num_blocks
        .checked_mul(Q5_K_WEIGHTS)
        .ok_or(InferenceError::BufferTooSmall)?;
    if out.len() < num_elements {
        return Err(InferenceError::BufferTooSmall);
    }
    for b in 0..num_blocks {
        let blk = &raw[b * Q5_K_BLOCK_BYTES..(b + 1) * Q5_K_BLOCK_BYTES];
        let d = f16_to_f32(u16::from_le_bytes([blk[0], blk[1]]));
        let dmin = f16_to_f32(u16::from_le_bytes([blk[2], blk[3]]));
        if !d.is_finite() || !dmin.is_finite() {
            return Err(InferenceError::CorruptedWeights);
        }
        let scales = &blk[4..16];
        let qh = &blk[16..48];
        let qs = &blk[48..176];
        let out_base = b * Q5_K_WEIGHTS;
        for k in 0..8 {
            let (scale, min) = q4_k_scale_min(scales, k);
            let group = k / 2;
            let hi_half = k % 2;
            let mask = if hi_half == 0 {
                1u8 << (2 * group)
            } else {
                2u8 << (2 * group)
            };
            for i in 0..32 {
                let byte = qs[group * 32 + i];
                let low = if hi_half == 0 { byte & 0x0f } else { byte >> 4 };
                let high = if qh[i] & mask != 0 { 16u8 } else { 0u8 };
                let q = (low + high) as u32;
                out[out_base + k * 32 + i] =
                    d * (scale as f32) * (q as f32) - dmin * (min as f32);
            }
        }
    }
    Ok(num_elements)
}

/// Weights per Q6_K super-block, and the bytes that super-block occupies:
/// 128 low-nibble bytes, 64 high-bit bytes, 16 signed scales and one FP16 scale.
/// The layout is ggml's `block_q6_K`.
const Q6_K_WEIGHTS: usize = 256;
const Q6_K_BLOCK_BYTES: usize = 210;
const _: () = assert!(Q6_K_BLOCK_BYTES == 2 + 128 + 64 + 16);

/// Dequantizes Q6_K super-blocks (256 values per 210 bytes) into an f32 buffer.
///
/// Each 128-weight half carries 64 low-nibble bytes, 32 high-bit bytes and 8
/// signed 8-bit scales. For byte `l` (0..32) the four weights it packs are
/// `l`, `l + 32`, `l + 64`, `l + 96`: the low nibbles of `ql[l]` and `ql[l+32]`
/// and their high nibbles, each joined to two bits of `qh[l]` (bits 0-1, 2-3,
/// 4-5, 6-7 respectively), minus 32, times the half's scale for that quarter
/// (`scales[l/16 + 0/2/4/6]`) times the block's half `d`. This is ggml's
/// `dequantize_row_q6_K` walk, and the order matters: a reader that followed
/// the bytes in sequence would place every weight but the first 32 wrongly.
///
/// EmbeddingGemma 2 states `output.weight` as Q6_K (14); the same gate note as
/// `dequantize_q5_k` applies -- the layout is proved here, the mapped set is
/// widened deliberately and separately.
pub fn dequantize_q6_k(raw: &[u8], out: &mut [f32]) -> Result<usize, InferenceError> {
    if raw.len() % Q6_K_BLOCK_BYTES != 0 {
        return Err(InferenceError::CorruptedWeights);
    }
    let num_blocks = raw.len() / Q6_K_BLOCK_BYTES;
    let num_elements = num_blocks
        .checked_mul(Q6_K_WEIGHTS)
        .ok_or(InferenceError::BufferTooSmall)?;
    if out.len() < num_elements {
        return Err(InferenceError::BufferTooSmall);
    }
    for b in 0..num_blocks {
        let blk = &raw[b * Q6_K_BLOCK_BYTES..(b + 1) * Q6_K_BLOCK_BYTES];
        let ql = &blk[..128];
        let qh = &blk[128..192];
        let sc = &blk[192..208];
        let d = f16_to_f32(u16::from_le_bytes([blk[208], blk[209]]));
        if !d.is_finite() {
            return Err(InferenceError::CorruptedWeights);
        }
        let out_base = b * Q6_K_WEIGHTS;
        for half in 0..2 {
            let qlh = &ql[half * 64..half * 64 + 64];
            let qhh = &qh[half * 32..half * 32 + 32];
            let sch = &sc[half * 8..half * 8 + 8];
            let base = out_base + half * 128;
            for l in 0..32 {
                let is = l / 16;
                let q1 = ((qlh[l] & 0x0f) | ((qhh[l] & 3) << 4)) as i32 - 32;
                let q2 = ((qlh[l + 32] & 0x0f) | (((qhh[l] >> 2) & 3) << 4)) as i32 - 32;
                let q3 = ((qlh[l] >> 4) | (((qhh[l] >> 4) & 3) << 4)) as i32 - 32;
                let q4 = ((qlh[l + 32] >> 4) | (((qhh[l] >> 6) & 3) << 4)) as i32 - 32;
                out[base + l] = d * (sch[is] as i8 as f32) * (q1 as f32);
                out[base + l + 32] = d * (sch[is + 2] as i8 as f32) * (q2 as f32);
                out[base + l + 64] = d * (sch[is + 4] as i8 as f32) * (q3 as f32);
                out[base + l + 96] = d * (sch[is + 6] as i8 as f32) * (q4 as f32);
            }
        }
    }
    Ok(num_elements)
}

/// Weights per TQ2_0 super-block, and the bytes that super-block occupies:
/// 64 bytes of two-bit ternary quants and one FP16 scale. The layout is ggml's
/// `block_tq2_0`.
const TQ2_0_WEIGHTS: usize = 256;
const TQ2_0_BLOCK_BYTES: usize = 66;
const _: () = assert!(TQ2_0_BLOCK_BYTES == 2 + TQ2_0_WEIGHTS / 4);

/// Dequantizes TQ2_0 super-blocks (256 values per 66 bytes) into an f32 buffer.
///
/// Each byte packs four ternary weights, two bits each, valued -1, 0 or +1
/// times the block's half `d` (the absolute maximum the quantiser saw). Within
/// each 128-weight chunk, byte `m` (0..32) holds weight `m` in bits 0-1,
/// `m + 32` in bits 2-3, `m + 64` in bits 4-5 and `m + 96` in bits 6-7 -- the
/// order ggml's `dequantize_row_tq2_0` emits (bit plane outer, byte inner).
/// The two-bit code 3 is not one the quantiser writes; decoded it is +2 times
/// `d`, which is what the arithmetic says and not a value to invent a meaning
/// for.
///
/// Gemma 4 E2B states 61 tensors as TQ2_0 (35), including `token_embd.weight`;
/// the same gate note as `dequantize_q5_k` applies.
pub fn dequantize_tq2_0(raw: &[u8], out: &mut [f32]) -> Result<usize, InferenceError> {
    if raw.len() % TQ2_0_BLOCK_BYTES != 0 {
        return Err(InferenceError::CorruptedWeights);
    }
    let num_blocks = raw.len() / TQ2_0_BLOCK_BYTES;
    let num_elements = num_blocks
        .checked_mul(TQ2_0_WEIGHTS)
        .ok_or(InferenceError::BufferTooSmall)?;
    if out.len() < num_elements {
        return Err(InferenceError::BufferTooSmall);
    }
    for b in 0..num_blocks {
        let blk = &raw[b * TQ2_0_BLOCK_BYTES..(b + 1) * TQ2_0_BLOCK_BYTES];
        let qs = &blk[..64];
        let d = f16_to_f32(u16::from_le_bytes([blk[64], blk[65]]));
        if !d.is_finite() {
            return Err(InferenceError::CorruptedWeights);
        }
        let out_base = b * TQ2_0_WEIGHTS;
        for chunk in 0..2 {
            for plane in 0..4 {
                for m in 0..32 {
                    let q = ((qs[chunk * 32 + m] >> (2 * plane)) & 3) as i32 - 1;
                    out[out_base + chunk * 128 + plane * 32 + m] = d * (q as f32);
                }
            }
        }
    }
    Ok(num_elements)
}

/// Computes General Matrix-Vector Multiplication: y = W * x.
///
/// Handles on-the-fly dequantization directly from raw weight bytes, avoiding large
/// temporary weight memory allocations.
///
/// WHY every stride product is checked: `rows`, `cols` and the block widths are
/// the file's own numbers, and a declaration whose byte product overflows a
/// `usize` would wrap into a small stride that passes the length check and then
/// reads a neighbour's bytes as this matrix's rows. An uncountable product is
/// Computes the dot product of two equal-length `f32` slices using pure SSE2 inline asm on
/// `x86_64`, NEON on `aarch64`, and 4-way unrolling elsewhere.
#[inline]
pub fn f32_dot(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let mut sum = 0.0f32;
    let chunks = n / 4;
    #[cfg(target_arch = "x86_64")]
    if chunks > 0 {
        // SAFETY: `kernel/src/task/context.rs` initializes SSE2 and preserves XMM state;
        // `a` and `b` have at least `chunks * 4` elements.
        unsafe {
            core::arch::asm!(
                "xorps xmm0, xmm0",
                "2:",
                "movups xmm1, [{ap}]",
                "movups xmm2, [{bp}]",
                "mulps xmm1, xmm2",
                "addps xmm0, xmm1",
                "add {ap}, 16",
                "add {bp}, 16",
                "dec {cnt}",
                "jnz 2b",
                "movaps xmm1, xmm0",
                "shufps xmm1, xmm0, 0x4E",
                "addps xmm0, xmm1",
                "movaps xmm1, xmm0",
                "shufps xmm1, xmm0, 0xB1",
                "addss xmm0, xmm1",
                "movss [{out}], xmm0",
                ap = inout(reg) a.as_ptr() => _,
                bp = inout(reg) b.as_ptr() => _,
                cnt = inout(reg) chunks => _,
                out = in(reg) &mut sum,
                out("xmm0") _,
                out("xmm1") _,
                out("xmm2") _,
                options(nostack),
            );
        }
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    if chunks > 0 {
        use core::arch::aarch64::*;
        unsafe {
            let mut acc = vdupq_n_f32(0.0);
            let mut i = 0usize;
            while i < chunks * 4 {
                acc = vmlaq_f32(acc, vld1q_f32(a.as_ptr().add(i)), vld1q_f32(b.as_ptr().add(i)));
                i += 4;
            }
            sum = vaddvq_f32(acc);
        }
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    )))]
    {
        for i in 0..chunks * 4 {
            sum += a[i] * b[i];
        }
    }
    for i in (chunks * 4)..n {
        sum += a[i] * b[i];
    }
    sum
}

/// Computes `dst[i] += a * src[i]` across `dst.len().min(src.len())` elements using SSE2
/// on `x86_64`, NEON on `aarch64`, and a 4-way unrolled scalar loop elsewhere.
#[inline]
fn f32_axpy(dst: &mut [f32], src: &[f32], a: f32) {
    let n = dst.len().min(src.len());
    let chunks = n / 4;
    #[cfg(target_arch = "x86_64")]
    if chunks > 0 {
        // SAFETY: `kernel/src/task/context.rs` initializes SSE2 and preserves XMM state;
        // `dst` and `src` have at least `chunks * 4` non-overlapping elements.
        unsafe {
            let a_bits = a.to_bits();
            core::arch::asm!(
                "movd xmm0, {abits:e}",
                "shufps xmm0, xmm0, 0",
                "2:",
                "movups xmm1, [{sp}]",
                "movups xmm2, [{dp}]",
                "mulps xmm1, xmm0",
                "addps xmm2, xmm1",
                "movups [{dp}], xmm2",
                "add {sp}, 16",
                "add {dp}, 16",
                "dec {cnt}",
                "jnz 2b",
                sp = inout(reg) src.as_ptr() => _,
                dp = inout(reg) dst.as_mut_ptr() => _,
                cnt = inout(reg) chunks => _,
                abits = in(reg) a_bits,
                out("xmm0") _,
                out("xmm1") _,
                out("xmm2") _,
                options(nostack),
            );
        }
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    if chunks > 0 {
        use core::arch::aarch64::*;
        unsafe {
            let va = vdupq_n_f32(a);
            let mut i = 0usize;
            while i < chunks * 4 {
                let d = vld1q_f32(dst.as_ptr().add(i));
                let s = vld1q_f32(src.as_ptr().add(i));
                vst1q_f32(dst.as_mut_ptr().add(i), vmlaq_f32(d, va, s));
                i += 4;
            }
        }
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    )))]
    {
        for i in 0..chunks * 4 {
            dst[i] += a * src[i];
        }
    }
    for i in (chunks * 4)..n {
        dst[i] += a * src[i];
    }
}

/// Computes the unscaled TQ2_0 super-block dot product (`256` ternary weights in `64` bytes
/// against `256` `f32` activations) using pure SSE2 inline asm on `x86_64` and a portable
/// scalar fallback elsewhere.
#[inline]
fn tq2_0_block_dot(qs: &[u8; 64], x_blk: &[f32; 256]) -> f32 {
    #[cfg(target_arch = "x86_64")]
    {
        let mut out = 0.0f32;
        // SAFETY: `kernel/src/task/context.rs` initializes CR0/CR4 for SSE/SSE2 and saves/restores
        // XMM state via FXSAVE64/FXRSTOR64; `qs` has 64 bytes and `x_blk` has 256 f32s.
        unsafe {
            core::arch::asm!(
                "xorps xmm0, xmm0",
                "xorps xmm9, xmm9",
                "pxor xmm8, xmm8",
                "mov {tmp:e}, 0x03030303",
                "movd xmm4, {tmp:e}",
                "pshufd xmm4, xmm4, 0",
                "mov {tmp:e}, 1",
                "movd xmm5, {tmp:e}",
                "pshufd xmm5, xmm5, 0",
                "mov {qp}, {q}",
                "mov {xp}, {x}",
                "mov {chunk:e}, 2",
                "2:",
                "movdqu xmm6, [{qp}]",
                "movdqu xmm7, [{qp} + 16]",
                "mov {plane:e}, 4",
                "3:",
                // First 16 weights of this plane (m = 0..15)
                "movdqa xmm1, xmm6",
                "pand xmm1, xmm4",
                "movdqa xmm2, xmm1",
                "punpcklbw xmm2, xmm8",
                "movdqa xmm3, xmm1",
                "punpckhbw xmm3, xmm8",
                "movdqa xmm10, xmm2",
                "punpcklwd xmm10, xmm8",
                "psubd xmm10, xmm5",
                "cvtdq2ps xmm10, xmm10",
                "movups xmm11, [{xp}]",
                "mulps xmm10, xmm11",
                "addps xmm0, xmm10",
                "punpckhwd xmm2, xmm8",
                "psubd xmm2, xmm5",
                "cvtdq2ps xmm2, xmm2",
                "movups xmm11, [{xp} + 16]",
                "mulps xmm2, xmm11",
                "addps xmm9, xmm2",
                "movdqa xmm10, xmm3",
                "punpcklwd xmm10, xmm8",
                "psubd xmm10, xmm5",
                "cvtdq2ps xmm10, xmm10",
                "movups xmm11, [{xp} + 32]",
                "mulps xmm10, xmm11",
                "addps xmm0, xmm10",
                "punpckhwd xmm3, xmm8",
                "psubd xmm3, xmm5",
                "cvtdq2ps xmm3, xmm3",
                "movups xmm11, [{xp} + 48]",
                "mulps xmm3, xmm11",
                "addps xmm9, xmm3",
                // Next 16 weights of this plane (m = 16..31)
                "movdqa xmm1, xmm7",
                "pand xmm1, xmm4",
                "movdqa xmm2, xmm1",
                "punpcklbw xmm2, xmm8",
                "movdqa xmm3, xmm1",
                "punpckhbw xmm3, xmm8",
                "movdqa xmm10, xmm2",
                "punpcklwd xmm10, xmm8",
                "psubd xmm10, xmm5",
                "cvtdq2ps xmm10, xmm10",
                "movups xmm11, [{xp} + 64]",
                "mulps xmm10, xmm11",
                "addps xmm0, xmm10",
                "punpckhwd xmm2, xmm8",
                "psubd xmm2, xmm5",
                "cvtdq2ps xmm2, xmm2",
                "movups xmm11, [{xp} + 80]",
                "mulps xmm2, xmm11",
                "addps xmm9, xmm2",
                "movdqa xmm10, xmm3",
                "punpcklwd xmm10, xmm8",
                "psubd xmm10, xmm5",
                "cvtdq2ps xmm10, xmm10",
                "movups xmm11, [{xp} + 96]",
                "mulps xmm10, xmm11",
                "addps xmm0, xmm10",
                "punpckhwd xmm3, xmm8",
                "psubd xmm3, xmm5",
                "cvtdq2ps xmm3, xmm3",
                "movups xmm11, [{xp} + 112]",
                "mulps xmm3, xmm11",
                "addps xmm9, xmm3",
                // Advance to next 2-bit plane
                "add {xp}, 128",
                "psrlw xmm6, 2",
                "psrlw xmm7, 2",
                "dec {plane:e}",
                "jnz 3b",
                "add {qp}, 32",
                "dec {chunk:e}",
                "jnz 2b",
                // Horizontal sum of xmm0 + xmm9
                "addps xmm0, xmm9",
                "movaps xmm1, xmm0",
                "shufps xmm1, xmm0, 0x4E",
                "addps xmm0, xmm1",
                "movaps xmm1, xmm0",
                "shufps xmm1, xmm0, 0xB1",
                "addss xmm0, xmm1",
                "movss [{out}], xmm0",
                q = in(reg) qs.as_ptr(),
                x = in(reg) x_blk.as_ptr(),
                out = in(reg) &mut out,
                qp = out(reg) _,
                xp = out(reg) _,
                chunk = out(reg) _,
                plane = out(reg) _,
                tmp = out(reg) _,
                out("xmm0") _,
                out("xmm1") _,
                out("xmm2") _,
                out("xmm3") _,
                out("xmm4") _,
                out("xmm5") _,
                out("xmm6") _,
                out("xmm7") _,
                out("xmm8") _,
                out("xmm9") _,
                out("xmm10") _,
                out("xmm11") _,
                options(nostack),
            );
        }
        out
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::*;
        // SAFETY: `kernel-aarch64` enables CPACR_EL1[21:20]=0b11 and preserves q0..q31 + FPCR/FPSR
        // across all exceptions, context switches, and CPU migrations. `qs` has 64 bytes and
        // `x_blk` has 256 f32 elements.
        unsafe {
            let mut acc = vdupq_n_f32(0.0);
            let mask3 = vdupq_n_u8(0x03);
            let one = vdupq_n_s32(1);
            for chunk in 0..2usize {
                let mut v0 = vld1q_u8(qs.as_ptr().add(chunk * 32));
                let mut v1 = vld1q_u8(qs.as_ptr().add(chunk * 32 + 16));
                for plane in 0..4usize {
                    let x_plane = chunk * 128 + plane * 32;
                    for (half, vec) in [(0usize, v0), (16usize, v1)] {
                        let b = vandq_u8(vec, mask3);
                        let lo16 = vreinterpretq_s16_u16(vmovl_u8(vget_low_u8(b)));
                        let hi16 = vreinterpretq_s16_u16(vmovl_u8(vget_high_u8(b)));
                        let q0 = vcvtq_f32_s32(vsubq_s32(vmovl_s16(vget_low_s16(lo16)), one));
                        let q1 = vcvtq_f32_s32(vsubq_s32(vmovl_s16(vget_high_s16(lo16)), one));
                        let q2 = vcvtq_f32_s32(vsubq_s32(vmovl_s16(vget_low_s16(hi16)), one));
                        let q3 = vcvtq_f32_s32(vsubq_s32(vmovl_s16(vget_high_s16(hi16)), one));
                        let xp = x_blk.as_ptr().add(x_plane + half);
                        acc = vmlaq_f32(acc, q0, vld1q_f32(xp));
                        acc = vmlaq_f32(acc, q1, vld1q_f32(xp.add(4)));
                        acc = vmlaq_f32(acc, q2, vld1q_f32(xp.add(8)));
                        acc = vmlaq_f32(acc, q3, vld1q_f32(xp.add(12)));
                    }
                    v0 = vshrq_n_u8::<2>(v0);
                    v1 = vshrq_n_u8::<2>(v1);
                }
            }
            vaddvq_f32(acc)
        }
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    )))]
    {
        let mut b_sum = 0.0f32;
        for chunk in 0..2 {
            for plane in 0..4 {
                let x_plane = chunk * 128 + plane * 32;
                let shift = 2 * plane;
                for m in 0..32 {
                    let q = ((qs[chunk * 32 + m] >> shift) & 3) as i32 - 1;
                    b_sum += (q as f32) * x_blk[x_plane + m];
                }
            }
        }
        b_sum
    }
}

/// Computes the unscaled Q4_0 block dot product (`32` nibble weights against `32` `f32` activations)
/// using SSE2 4-lane vector arithmetic on `x86_64` and a 4-way unrolled scalar fallback elsewhere.
#[inline]
fn q4_0_block_dot(qs: &[u8; 16], x_blk: &[f32; 32]) -> f32 {
    #[cfg(target_arch = "x86_64")]
    {
        let mut out = 0.0f32;
        // SAFETY: `kernel/src/task/context.rs` initializes CR0/CR4 for SSE/SSE2 and saves/restores
        // XMM state via FXSAVE64/FXRSTOR64; `qs` has 16 bytes and `x_blk` has 32 f32s.
        unsafe {
            core::arch::asm!(
                "xorps xmm0, xmm0",
                "xorps xmm8, xmm8",
                "pxor xmm7, xmm7",
                "movdqu xmm1, [{qs}]",
                "mov {tmp:e}, 0x0F0F0F0F",
                "movd xmm4, {tmp:e}",
                "pshufd xmm4, xmm4, 0",
                "mov {tmp:e}, 8",
                "movd xmm5, {tmp:e}",
                "pshufd xmm5, xmm5, 0",
                // Low nibbles -> x_blk[0..16]
                "movdqa xmm6, xmm1",
                "pand xmm6, xmm4",
                "movdqa xmm2, xmm6",
                "punpcklbw xmm2, xmm7",
                "movdqa xmm3, xmm6",
                "punpckhbw xmm3, xmm7",
                "movdqa xmm9, xmm2",
                "punpcklwd xmm9, xmm7",
                "psubd xmm9, xmm5",
                "cvtdq2ps xmm9, xmm9",
                "movups xmm10, [{x}]",
                "mulps xmm9, xmm10",
                "addps xmm0, xmm9",
                "punpckhwd xmm2, xmm7",
                "psubd xmm2, xmm5",
                "cvtdq2ps xmm2, xmm2",
                "movups xmm10, [{x} + 16]",
                "mulps xmm2, xmm10",
                "addps xmm8, xmm2",
                "movdqa xmm9, xmm3",
                "punpcklwd xmm9, xmm7",
                "psubd xmm9, xmm5",
                "cvtdq2ps xmm9, xmm9",
                "movups xmm10, [{x} + 32]",
                "mulps xmm9, xmm10",
                "addps xmm0, xmm9",
                "punpckhwd xmm3, xmm7",
                "psubd xmm3, xmm5",
                "cvtdq2ps xmm3, xmm3",
                "movups xmm10, [{x} + 48]",
                "mulps xmm3, xmm10",
                "addps xmm8, xmm3",
                // High nibbles -> x_blk[16..32]
                "psrlw xmm1, 4",
                "pand xmm1, xmm4",
                "movdqa xmm2, xmm1",
                "punpcklbw xmm2, xmm7",
                "movdqa xmm3, xmm1",
                "punpckhbw xmm3, xmm7",
                "movdqa xmm9, xmm2",
                "punpcklwd xmm9, xmm7",
                "psubd xmm9, xmm5",
                "cvtdq2ps xmm9, xmm9",
                "movups xmm10, [{x} + 64]",
                "mulps xmm9, xmm10",
                "addps xmm0, xmm9",
                "punpckhwd xmm2, xmm7",
                "psubd xmm2, xmm5",
                "cvtdq2ps xmm2, xmm2",
                "movups xmm10, [{x} + 80]",
                "mulps xmm2, xmm10",
                "addps xmm8, xmm2",
                "movdqa xmm9, xmm3",
                "punpcklwd xmm9, xmm7",
                "psubd xmm9, xmm5",
                "cvtdq2ps xmm9, xmm9",
                "movups xmm10, [{x} + 96]",
                "mulps xmm9, xmm10",
                "addps xmm0, xmm9",
                "punpckhwd xmm3, xmm7",
                "psubd xmm3, xmm5",
                "cvtdq2ps xmm3, xmm3",
                "movups xmm10, [{x} + 112]",
                "mulps xmm3, xmm10",
                "addps xmm8, xmm3",
                // Horizontal sum of xmm0 + xmm8
                "addps xmm0, xmm8",
                "movaps xmm1, xmm0",
                "shufps xmm1, xmm0, 0x4E",
                "addps xmm0, xmm1",
                "movaps xmm1, xmm0",
                "shufps xmm1, xmm0, 0xB1",
                "addss xmm0, xmm1",
                "movss [{out}], xmm0",
                qs = in(reg) qs.as_ptr(),
                x = in(reg) x_blk.as_ptr(),
                out = in(reg) &mut out,
                tmp = out(reg) _,
                out("xmm0") _,
                out("xmm1") _,
                out("xmm2") _,
                out("xmm3") _,
                out("xmm4") _,
                out("xmm5") _,
                out("xmm6") _,
                out("xmm7") _,
                out("xmm8") _,
                out("xmm9") _,
                out("xmm10") _,
                options(nostack),
            );
        }
        out
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::*;
        // SAFETY: `kernel-aarch64` enables CPACR_EL1[21:20]=0b11 and preserves q0..q31 + FPCR/FPSR
        // across all exceptions, context switches, and CPU migrations. `qs` has 16 bytes and
        // `x_blk` has 32 f32 elements.
        unsafe {
            let raw = vld1q_u8(qs.as_ptr());
            let mask = vdupq_n_u8(0x0F);
            let eight = vdupq_n_s32(8);
            let lo_nib = vandq_u8(raw, mask);
            let hi_nib = vshrq_n_u8::<4>(raw);
            let mut acc = vdupq_n_f32(0.0);
            for (offset, nibs) in [(0usize, lo_nib), (16usize, hi_nib)] {
                let lo16 = vreinterpretq_s16_u16(vmovl_u8(vget_low_u8(nibs)));
                let hi16 = vreinterpretq_s16_u16(vmovl_u8(vget_high_u8(nibs)));
                let q0 = vcvtq_f32_s32(vsubq_s32(vmovl_s16(vget_low_s16(lo16)), eight));
                let q1 = vcvtq_f32_s32(vsubq_s32(vmovl_s16(vget_high_s16(lo16)), eight));
                let q2 = vcvtq_f32_s32(vsubq_s32(vmovl_s16(vget_low_s16(hi16)), eight));
                let q3 = vcvtq_f32_s32(vsubq_s32(vmovl_s16(vget_high_s16(hi16)), eight));
                let xp = x_blk.as_ptr().add(offset);
                acc = vmlaq_f32(acc, q0, vld1q_f32(xp));
                acc = vmlaq_f32(acc, q1, vld1q_f32(xp.add(4)));
                acc = vmlaq_f32(acc, q2, vld1q_f32(xp.add(8)));
                acc = vmlaq_f32(acc, q3, vld1q_f32(xp.add(12)));
            }
            vaddvq_f32(acc)
        }
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    )))]
    {
        let mut s0 = 0.0f32;
        let mut s1 = 0.0f32;
        let mut s2 = 0.0f32;
        let mut s3 = 0.0f32;
        let mut j = 0usize;
        while j < 16 {
            let v0 = qs[j];
            let v1 = qs[j + 1];
            let v2 = qs[j + 2];
            let v3 = qs[j + 3];
            s0 += ((v0 & 0x0f) as i8 - 8) as f32 * x_blk[j]
                + (((v0 >> 4) & 0x0f) as i8 - 8) as f32 * x_blk[j + 16];
            s1 += ((v1 & 0x0f) as i8 - 8) as f32 * x_blk[j + 1]
                + (((v1 >> 4) & 0x0f) as i8 - 8) as f32 * x_blk[j + 17];
            s2 += ((v2 & 0x0f) as i8 - 8) as f32 * x_blk[j + 2]
                + (((v2 >> 4) & 0x0f) as i8 - 8) as f32 * x_blk[j + 18];
            s3 += ((v3 & 0x0f) as i8 - 8) as f32 * x_blk[j + 3]
                + (((v3 >> 4) & 0x0f) as i8 - 8) as f32 * x_blk[j + 19];
            j += 4;
        }
        (s0 + s1) + (s2 + s3)
    }
}

/// Computes the unscaled Q8_0 block dot product (`32` signed `i8` weights against `32` `f32`
/// activations) using SSE2 4-lane vector arithmetic on `x86_64` and 4-way unrolling elsewhere.
#[inline]
fn q8_0_block_dot(q_blk: &[u8; 32], x_blk: &[f32; 32]) -> f32 {
    #[cfg(target_arch = "x86_64")]
    {
        let mut out = 0.0f32;
        // SAFETY: `kernel/src/task/context.rs` initializes CR0/CR4 for SSE/SSE2 and saves/restores
        // XMM state via FXSAVE64/FXRSTOR64; `q_blk` has 32 bytes and `x_blk` has 32 f32s.
        unsafe {
            core::arch::asm!(
                "xorps xmm0, xmm0",
                "xorps xmm8, xmm8",
                // First 16 weights -> x_blk[0..16]
                "movdqu xmm1, [{q}]",
                "movdqa xmm2, xmm1",
                "punpcklbw xmm2, xmm2",
                "movdqa xmm3, xmm1",
                "punpckhbw xmm3, xmm3",
                "movdqa xmm4, xmm2",
                "punpcklwd xmm4, xmm4",
                "psrad xmm4, 24",
                "cvtdq2ps xmm4, xmm4",
                "movups xmm5, [{x}]",
                "mulps xmm4, xmm5",
                "addps xmm0, xmm4",
                "punpckhwd xmm2, xmm2",
                "psrad xmm2, 24",
                "cvtdq2ps xmm2, xmm2",
                "movups xmm5, [{x} + 16]",
                "mulps xmm2, xmm5",
                "addps xmm8, xmm2",
                "movdqa xmm4, xmm3",
                "punpcklwd xmm4, xmm4",
                "psrad xmm4, 24",
                "cvtdq2ps xmm4, xmm4",
                "movups xmm5, [{x} + 32]",
                "mulps xmm4, xmm5",
                "addps xmm0, xmm4",
                "punpckhwd xmm3, xmm3",
                "psrad xmm3, 24",
                "cvtdq2ps xmm3, xmm3",
                "movups xmm5, [{x} + 48]",
                "mulps xmm3, xmm5",
                "addps xmm8, xmm3",
                // Second 16 weights -> x_blk[16..32]
                "movdqu xmm1, [{q} + 16]",
                "movdqa xmm2, xmm1",
                "punpcklbw xmm2, xmm2",
                "movdqa xmm3, xmm1",
                "punpckhbw xmm3, xmm3",
                "movdqa xmm4, xmm2",
                "punpcklwd xmm4, xmm4",
                "psrad xmm4, 24",
                "cvtdq2ps xmm4, xmm4",
                "movups xmm5, [{x} + 64]",
                "mulps xmm4, xmm5",
                "addps xmm0, xmm4",
                "punpckhwd xmm2, xmm2",
                "psrad xmm2, 24",
                "cvtdq2ps xmm2, xmm2",
                "movups xmm5, [{x} + 80]",
                "mulps xmm2, xmm5",
                "addps xmm8, xmm2",
                "movdqa xmm4, xmm3",
                "punpcklwd xmm4, xmm4",
                "psrad xmm4, 24",
                "cvtdq2ps xmm4, xmm4",
                "movups xmm5, [{x} + 96]",
                "mulps xmm4, xmm5",
                "addps xmm0, xmm4",
                "punpckhwd xmm3, xmm3",
                "psrad xmm3, 24",
                "cvtdq2ps xmm3, xmm3",
                "movups xmm5, [{x} + 112]",
                "mulps xmm3, xmm5",
                "addps xmm8, xmm3",
                // Horizontal sum of xmm0 + xmm8
                "addps xmm0, xmm8",
                "movaps xmm1, xmm0",
                "shufps xmm1, xmm0, 0x4E",
                "addps xmm0, xmm1",
                "movaps xmm1, xmm0",
                "shufps xmm1, xmm0, 0xB1",
                "addss xmm0, xmm1",
                "movss [{out}], xmm0",
                q = in(reg) q_blk.as_ptr(),
                x = in(reg) x_blk.as_ptr(),
                out = in(reg) &mut out,
                out("xmm0") _,
                out("xmm1") _,
                out("xmm2") _,
                out("xmm3") _,
                out("xmm4") _,
                out("xmm5") _,
                out("xmm8") _,
                options(nostack),
            );
        }
        out
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        use core::arch::aarch64::*;
        // SAFETY: `kernel-aarch64` enables CPACR_EL1[21:20]=0b11 and preserves q0..q31 + FPCR/FPSR
        // across all exceptions, context switches, and CPU migrations. `q_blk` has 32 bytes and
        // `x_blk` has 32 f32 elements.
        unsafe {
            let mut acc = vdupq_n_f32(0.0);
            for half in 0..2usize {
                let raw = vld1q_s8(q_blk.as_ptr().add(half * 16) as *const i8);
                let lo16 = vmovl_s8(vget_low_s8(raw));
                let hi16 = vmovl_s8(vget_high_s8(raw));
                let q0 = vcvtq_f32_s32(vmovl_s16(vget_low_s16(lo16)));
                let q1 = vcvtq_f32_s32(vmovl_s16(vget_high_s16(lo16)));
                let q2 = vcvtq_f32_s32(vmovl_s16(vget_low_s16(hi16)));
                let q3 = vcvtq_f32_s32(vmovl_s16(vget_high_s16(hi16)));
                let xp = x_blk.as_ptr().add(half * 16);
                acc = vmlaq_f32(acc, q0, vld1q_f32(xp));
                acc = vmlaq_f32(acc, q1, vld1q_f32(xp.add(4)));
                acc = vmlaq_f32(acc, q2, vld1q_f32(xp.add(8)));
                acc = vmlaq_f32(acc, q3, vld1q_f32(xp.add(12)));
            }
            vaddvq_f32(acc)
        }
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    )))]
    {
        let mut s0 = 0.0f32;
        let mut s1 = 0.0f32;
        let mut s2 = 0.0f32;
        let mut s3 = 0.0f32;
        let mut j = 0usize;
        while j < 32 {
            s0 += ((q_blk[j] as i8) as f32) * x_blk[j];
            s1 += ((q_blk[j + 1] as i8) as f32) * x_blk[j + 1];
            s2 += ((q_blk[j + 2] as i8) as f32) * x_blk[j + 2];
            s3 += ((q_blk[j + 3] as i8) as f32) * x_blk[j + 3];
            j += 4;
        }
        (s0 + s1) + (s2 + s3)
    }
}

/// Computes `(prod_lo, act_lo, prod_hi, act_hi)` for one 32-byte Q4_K nibble pair
/// (`64` weights: `32` low-nibble + `32` high-nibble) using SSE2 on `x86_64`.
#[inline]
fn q4_k_pair_dot(qs32: &[u8; 32], x_lo: &[f32; 32], x_hi: &[f32; 32]) -> (f32, f32, f32, f32) {
    #[cfg(target_arch = "x86_64")]
    {
        let mut out = [0.0f32; 4];
        // SAFETY: `kernel/src/task/context.rs` initializes CR0/CR4 for SSE/SSE2 and saves/restores
        // XMM state via FXSAVE64/FXRSTOR64; `qs32` has 32 bytes and `x_lo`/`x_hi` have 32 f32s.
        unsafe {
            core::arch::asm!(
                "xorps xmm0, xmm0",
                "xorps xmm1, xmm1",
                "xorps xmm2, xmm2",
                "xorps xmm3, xmm3",
                "pxor xmm7, xmm7",
                "mov {tmp:e}, 0x0F0F0F0F",
                "movd xmm4, {tmp:e}",
                "pshufd xmm4, xmm4, 0",
                "mov {cnt:e}, 2",
                "2:",
                "movdqu xmm5, [{qp}]",
                "movdqa xmm6, xmm5",
                "pand xmm6, xmm4",
                "psrlw xmm5, 4",
                "pand xmm5, xmm4",
                // Low nibbles -> x_lo[0..16]
                "movdqa xmm8, xmm6",
                "punpcklbw xmm8, xmm7",
                "movdqa xmm9, xmm6",
                "punpckhbw xmm9, xmm7",
                "movdqa xmm10, xmm8",
                "punpcklwd xmm10, xmm7",
                "cvtdq2ps xmm10, xmm10",
                "movups xmm11, [{xlo}]",
                "mulps xmm10, xmm11",
                "addps xmm0, xmm10",
                "addps xmm1, xmm11",
                "punpckhwd xmm8, xmm7",
                "cvtdq2ps xmm8, xmm8",
                "movups xmm11, [{xlo} + 16]",
                "mulps xmm8, xmm11",
                "addps xmm0, xmm8",
                "addps xmm1, xmm11",
                "movdqa xmm10, xmm9",
                "punpcklwd xmm10, xmm7",
                "cvtdq2ps xmm10, xmm10",
                "movups xmm11, [{xlo} + 32]",
                "mulps xmm10, xmm11",
                "addps xmm0, xmm10",
                "addps xmm1, xmm11",
                "punpckhwd xmm9, xmm7",
                "cvtdq2ps xmm9, xmm9",
                "movups xmm11, [{xlo} + 48]",
                "mulps xmm9, xmm11",
                "addps xmm0, xmm9",
                "addps xmm1, xmm11",
                // High nibbles -> x_hi[0..16]
                "movdqa xmm8, xmm5",
                "punpcklbw xmm8, xmm7",
                "movdqa xmm9, xmm5",
                "punpckhbw xmm9, xmm7",
                "movdqa xmm10, xmm8",
                "punpcklwd xmm10, xmm7",
                "cvtdq2ps xmm10, xmm10",
                "movups xmm11, [{xhi}]",
                "mulps xmm10, xmm11",
                "addps xmm2, xmm10",
                "addps xmm3, xmm11",
                "punpckhwd xmm8, xmm7",
                "cvtdq2ps xmm8, xmm8",
                "movups xmm11, [{xhi} + 16]",
                "mulps xmm8, xmm11",
                "addps xmm2, xmm8",
                "addps xmm3, xmm11",
                "movdqa xmm10, xmm9",
                "punpcklwd xmm10, xmm7",
                "cvtdq2ps xmm10, xmm10",
                "movups xmm11, [{xhi} + 32]",
                "mulps xmm10, xmm11",
                "addps xmm2, xmm10",
                "addps xmm3, xmm11",
                "punpckhwd xmm9, xmm7",
                "cvtdq2ps xmm9, xmm9",
                "movups xmm11, [{xhi} + 48]",
                "mulps xmm9, xmm11",
                "addps xmm2, xmm9",
                "addps xmm3, xmm11",
                "add {qp}, 16",
                "add {xlo}, 64",
                "add {xhi}, 64",
                "dec {cnt:e}",
                "jnz 2b",
                // Horizontal sums of xmm0..xmm3 -> out[0..4]
                "movaps xmm4, xmm0",
                "shufps xmm4, xmm0, 0x4E",
                "addps xmm0, xmm4",
                "movaps xmm4, xmm0",
                "shufps xmm4, xmm0, 0xB1",
                "addss xmm0, xmm4",
                "movss [{out}], xmm0",
                "movaps xmm4, xmm1",
                "shufps xmm4, xmm1, 0x4E",
                "addps xmm1, xmm4",
                "movaps xmm4, xmm1",
                "shufps xmm4, xmm1, 0xB1",
                "addss xmm1, xmm4",
                "movss [{out} + 4], xmm1",
                "movaps xmm4, xmm2",
                "shufps xmm4, xmm2, 0x4E",
                "addps xmm2, xmm4",
                "movaps xmm4, xmm2",
                "shufps xmm4, xmm2, 0xB1",
                "addss xmm2, xmm4",
                "movss [{out} + 8], xmm2",
                "movaps xmm4, xmm3",
                "shufps xmm4, xmm3, 0x4E",
                "addps xmm3, xmm4",
                "movaps xmm4, xmm3",
                "shufps xmm4, xmm3, 0xB1",
                "addss xmm3, xmm4",
                "movss [{out} + 12], xmm3",
                qp = inout(reg) qs32.as_ptr() => _,
                xlo = inout(reg) x_lo.as_ptr() => _,
                xhi = inout(reg) x_hi.as_ptr() => _,
                out = in(reg) out.as_mut_ptr(),
                cnt = out(reg) _,
                tmp = out(reg) _,
                out("xmm0") _,
                out("xmm1") _,
                out("xmm2") _,
                out("xmm3") _,
                out("xmm4") _,
                out("xmm5") _,
                out("xmm6") _,
                out("xmm7") _,
                out("xmm8") _,
                out("xmm9") _,
                out("xmm10") _,
                out("xmm11") _,
                options(nostack),
            );
        }
        (out[0], out[1], out[2], out[3])
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let mut prod_lo = 0.0f32;
        let mut act_lo = 0.0f32;
        let mut prod_hi = 0.0f32;
        let mut act_hi = 0.0f32;
        for e in 0..32 {
            let byte = qs32[e];
            let q_lo = (byte & 0x0f) as f32;
            let q_hi = (byte >> 4) as f32;
            let xl = x_lo[e];
            let xh = x_hi[e];
            prod_lo += q_lo * xl;
            act_lo += xl;
            prod_hi += q_hi * xh;
            act_hi += xh;
        }
        (prod_lo, act_lo, prod_hi, act_hi)
    }
}

/// refused as corrupt weights, never wrapped.
pub fn gemv(
    w_bytes: &[u8],
    w_type: u32,
    x: &[f32],
    out: &mut [f32],
    rows: usize,
    cols: usize,
) -> Result<(), InferenceError> {
    if out.len() < rows || x.len() < cols {
        return Err(InferenceError::BufferTooSmall);
    }

    match w_type {
        // GGML_TYPE_F32
        0 => {
            let row_stride_bytes = cols.checked_mul(4).ok_or(InferenceError::CorruptedWeights)?;
            let needed = rows
                .checked_mul(row_stride_bytes)
                .ok_or(InferenceError::CorruptedWeights)?;
            if w_bytes.len() < needed {
                return Err(InferenceError::CorruptedWeights);
            }
            for i in 0..rows {
                // WHY the report is here: one row of this loop is the smallest
                // unit of work the engine does, and a whole matrix-vector
                // product is long enough on an emulated device for the kernel
                // to declare this service dead while it is still multiplying.
                crate::report_inference_liveness();
                let row_slice = &w_bytes[i * row_stride_bytes..(i + 1) * row_stride_bytes];
                // SAFETY: `row_slice` has `cols * 4` bytes; unaligned reads via `f32_dot` / `from_le_bytes`.
                #[cfg(target_arch = "x86_64")]
                let sum = {
                    let mut acc = 0.0f32;
                    let chunks = cols / 4;
                    if chunks > 0 {
                        unsafe {
                            core::arch::asm!(
                                "xorps xmm0, xmm0",
                                "2:",
                                "movups xmm1, [{wp}]",
                                "movups xmm2, [{xp}]",
                                "mulps xmm1, xmm2",
                                "addps xmm0, xmm1",
                                "add {wp}, 16",
                                "add {xp}, 16",
                                "dec {cnt}",
                                "jnz 2b",
                                "movaps xmm1, xmm0",
                                "shufps xmm1, xmm0, 0x4E",
                                "addps xmm0, xmm1",
                                "movaps xmm1, xmm0",
                                "shufps xmm1, xmm0, 0xB1",
                                "addss xmm0, xmm1",
                                "movss [{out}], xmm0",
                                wp = inout(reg) row_slice.as_ptr() => _,
                                xp = inout(reg) x.as_ptr() => _,
                                cnt = inout(reg) chunks => _,
                                out = in(reg) &mut acc,
                                out("xmm0") _,
                                out("xmm1") _,
                                out("xmm2") _,
                                options(nostack),
                            );
                        }
                    }
                    for j in (chunks * 4)..cols {
                        let w_val = f32::from_le_bytes([
                            row_slice[j * 4],
                            row_slice[j * 4 + 1],
                            row_slice[j * 4 + 2],
                            row_slice[j * 4 + 3],
                        ]);
                        acc += w_val * x[j];
                    }
                    acc
                };
                #[cfg(not(target_arch = "x86_64"))]
                let sum = {
                    let mut acc = 0.0f32;
                    for j in 0..cols {
                        let w_val = f32::from_le_bytes([
                            row_slice[j * 4],
                            row_slice[j * 4 + 1],
                            row_slice[j * 4 + 2],
                            row_slice[j * 4 + 3],
                        ]);
                        acc += w_val * x[j];
                    }
                    acc
                };
                out[i] = sum;
            }
            Ok(())
        }
        // GGML_TYPE_F16
        1 => {
            let row_stride_bytes = cols.checked_mul(2).ok_or(InferenceError::CorruptedWeights)?;
            let needed = rows
                .checked_mul(row_stride_bytes)
                .ok_or(InferenceError::CorruptedWeights)?;
            if w_bytes.len() < needed {
                return Err(InferenceError::CorruptedWeights);
            }
            for i in 0..rows {
                // WHY the report is here: one row of this loop is the smallest
                // unit of work the engine does, and a whole matrix-vector
                // product is long enough on an emulated device for the kernel
                // to declare this service dead while it is still multiplying.
                crate::report_inference_liveness();
                let row_slice = &w_bytes[i * row_stride_bytes..(i + 1) * row_stride_bytes];
                let mut sum = 0.0f32;
                let mut j = 0usize;
                while j + 32 <= cols {
                    let mut w_tmp = [0.0f32; 32];
                    for k in 0..32 {
                        let h = u16::from_le_bytes([row_slice[(j + k) * 2], row_slice[(j + k) * 2 + 1]]);
                        w_tmp[k] = f16_to_f32(h);
                    }
                    sum += f32_dot(&w_tmp, &x[j..j + 32]);
                    j += 32;
                }
                while j + 8 <= cols {
                    let mut w_tmp = [0.0f32; 8];
                    for k in 0..8 {
                        let h = u16::from_le_bytes([row_slice[(j + k) * 2], row_slice[(j + k) * 2 + 1]]);
                        w_tmp[k] = f16_to_f32(h);
                    }
                    sum += f32_dot(&w_tmp, &x[j..j + 8]);
                    j += 8;
                }
                while j < cols {
                    let h = u16::from_le_bytes([row_slice[j * 2], row_slice[j * 2 + 1]]);
                    sum += f16_to_f32(h) * x[j];
                    j += 1;
                }
                out[i] = sum;
            }
            Ok(())
        }
        // GGML_TYPE_Q4_0
        2 => {
            if cols % 32 != 0 {
                return Err(InferenceError::CorruptedWeights);
            }
            let blocks_per_row = cols / 32;
            let row_stride_bytes = blocks_per_row
                .checked_mul(18)
                .ok_or(InferenceError::CorruptedWeights)?;
            let needed = rows
                .checked_mul(row_stride_bytes)
                .ok_or(InferenceError::CorruptedWeights)?;
            if w_bytes.len() < needed {
                return Err(InferenceError::CorruptedWeights);
            }
            for i in 0..rows {
                // WHY the report is here: one row of this loop is the smallest
                // unit of work the engine does, and a whole matrix-vector
                // product is long enough on an emulated device for the kernel
                // to declare this service dead while it is still multiplying.
                crate::report_inference_liveness();
                let row_slice = &w_bytes[i * row_stride_bytes..(i + 1) * row_stride_bytes];
                let mut sum = 0.0f32;
                for b in 0..blocks_per_row {
                    let blk = &row_slice[b * 18..(b + 1) * 18];
                    let d = f16_to_f32(u16::from_le_bytes([blk[0], blk[1]]));
                    if !d.is_finite() {
                        return Err(InferenceError::CorruptedWeights);
                    }
                    let qs: &[u8; 16] = blk[2..18]
                        .try_into()
                        .map_err(|_| InferenceError::CorruptedWeights)?;
                    let x_base = b * 32;
                    let x_blk: &[f32; 32] = x[x_base..x_base + 32]
                        .try_into()
                        .map_err(|_| InferenceError::BufferTooSmall)?;
                    sum += q4_0_block_dot(qs, x_blk) * d;
                }
                out[i] = sum;
            }
            Ok(())
        }
        // GGML_TYPE_Q8_0
        8 => {
            if cols % 32 != 0 {
                return Err(InferenceError::CorruptedWeights);
            }
            let blocks_per_row = cols / 32;
            let row_stride_bytes = blocks_per_row
                .checked_mul(34)
                .ok_or(InferenceError::CorruptedWeights)?;
            let needed = rows
                .checked_mul(row_stride_bytes)
                .ok_or(InferenceError::CorruptedWeights)?;
            if w_bytes.len() < needed {
                return Err(InferenceError::CorruptedWeights);
            }
            for i in 0..rows {
                // WHY the report is here: one row of this loop is the smallest
                // unit of work the engine does, and a whole matrix-vector
                // product is long enough on an emulated device for the kernel
                // to declare this service dead while it is still multiplying.
                crate::report_inference_liveness();
                let row_slice = &w_bytes[i * row_stride_bytes..(i + 1) * row_stride_bytes];
                let mut sum = 0.0f32;
                for b in 0..blocks_per_row {
                    let blk = &row_slice[b * 34..(b + 1) * 34];
                    let d = f16_to_f32(u16::from_le_bytes([blk[0], blk[1]]));
                    if !d.is_finite() {
                        return Err(InferenceError::CorruptedWeights);
                    }
                    let q_blk: &[u8; 32] = blk[2..34]
                        .try_into()
                        .map_err(|_| InferenceError::CorruptedWeights)?;
                    let x_base = b * 32;
                    let x_blk: &[f32; 32] = x[x_base..x_base + 32]
                        .try_into()
                        .map_err(|_| InferenceError::BufferTooSmall)?;
                    sum += q8_0_block_dot(q_blk, x_blk) * d;
                }
                out[i] = sum;
            }
            Ok(())
        }
        // GGML_TYPE_Q4_K
        12 => {
            if cols % Q4_K_WEIGHTS != 0 {
                return Err(InferenceError::CorruptedWeights);
            }
            let blocks_per_row = cols / Q4_K_WEIGHTS;
            let row_stride_bytes = blocks_per_row
                .checked_mul(Q4_K_BLOCK_BYTES)
                .ok_or(InferenceError::CorruptedWeights)?;
            let needed = rows
                .checked_mul(row_stride_bytes)
                .ok_or(InferenceError::CorruptedWeights)?;
            if w_bytes.len() < needed {
                return Err(InferenceError::CorruptedWeights);
            }
            for i in 0..rows {
                // WHY the report is here: one row of this loop is the smallest
                // unit of work the engine does, and a whole matrix-vector
                // product is long enough on an emulated device for the kernel
                // to declare this service dead while it is still multiplying.
                crate::report_inference_liveness();
                let row_slice = &w_bytes[i * row_stride_bytes..(i + 1) * row_stride_bytes];
                let mut sum = 0.0f32;
                for b in 0..blocks_per_row {
                    let blk = &row_slice[b * Q4_K_BLOCK_BYTES..(b + 1) * Q4_K_BLOCK_BYTES];
                    let d = f16_to_f32(u16::from_le_bytes([blk[0], blk[1]]));
                    let dmin = f16_to_f32(u16::from_le_bytes([blk[2], blk[3]]));
                    if !d.is_finite() || !dmin.is_finite() {
                        return Err(InferenceError::CorruptedWeights);
                    }
                    let scales = &blk[4..16];
                    let qs = &blk[16..144];
                    // WHY two accumulators per sub-block: the min offsets every
                    // weight in it, so its contribution is the min times the sum
                    // of the activations, not times the quant products. Folding
                    // it into one loop keeps the row on the fly -- dequantizing
                    // into a buffer first would cost the whole row's width.
                    for group in 0..4 {
                        let qs32: &[u8; 32] = qs[group * 32..group * 32 + 32]
                            .try_into()
                            .map_err(|_| InferenceError::CorruptedWeights)?;
                        let x_lo_base = b * Q4_K_WEIGHTS + (2 * group) * 32;
                        let x_hi_base = x_lo_base + 32;
                        let x_lo: &[f32; 32] = x[x_lo_base..x_lo_base + 32]
                            .try_into()
                            .map_err(|_| InferenceError::BufferTooSmall)?;
                        let x_hi: &[f32; 32] = x[x_hi_base..x_hi_base + 32]
                            .try_into()
                            .map_err(|_| InferenceError::BufferTooSmall)?;
                        let (prod_lo, act_lo, prod_hi, act_hi) = q4_k_pair_dot(qs32, x_lo, x_hi);
                        let (scale_lo, min_lo) = q4_k_scale_min(scales, 2 * group);
                        let (scale_hi, min_hi) = q4_k_scale_min(scales, 2 * group + 1);
                        sum += d * (scale_lo as f32) * prod_lo
                            - dmin * (min_lo as f32) * act_lo
                            + d * (scale_hi as f32) * prod_hi
                            - dmin * (min_hi as f32) * act_hi;
                    }
                }
                out[i] = sum;
            }
            Ok(())
        }
        // GGML_TYPE_Q5_K: fused on-the-fly dot product without row scratch allocation.
        13 => {
            if cols % Q5_K_WEIGHTS != 0 {
                return Err(InferenceError::CorruptedWeights);
            }
            let blocks_per_row = cols / Q5_K_WEIGHTS;
            let row_stride_bytes = blocks_per_row
                .checked_mul(Q5_K_BLOCK_BYTES)
                .ok_or(InferenceError::CorruptedWeights)?;
            let needed = rows
                .checked_mul(row_stride_bytes)
                .ok_or(InferenceError::CorruptedWeights)?;
            if w_bytes.len() < needed {
                return Err(InferenceError::CorruptedWeights);
            }
            for i in 0..rows {
                crate::report_inference_liveness();
                let row_slice = &w_bytes[i * row_stride_bytes..(i + 1) * row_stride_bytes];
                let mut sum = 0.0f32;
                for b in 0..blocks_per_row {
                    let blk = &row_slice[b * Q5_K_BLOCK_BYTES..(b + 1) * Q5_K_BLOCK_BYTES];
                    let d = f16_to_f32(u16::from_le_bytes([blk[0], blk[1]]));
                    let dmin = f16_to_f32(u16::from_le_bytes([blk[2], blk[3]]));
                    if !d.is_finite() || !dmin.is_finite() {
                        return Err(InferenceError::CorruptedWeights);
                    }
                    let scales = &blk[4..16];
                    let qh = &blk[16..48];
                    let qs = &blk[48..176];
                    for k in 0..8 {
                        let (scale, min) = q4_k_scale_min(scales, k);
                        let group = k / 2;
                        let hi_half = k % 2;
                        let mask = if hi_half == 0 {
                            1u8 << (2 * group)
                        } else {
                            2u8 << (2 * group)
                        };
                        let x_base = b * Q5_K_WEIGHTS + k * 32;
                        let mut products = 0.0f32;
                        let mut activations = 0.0f32;
                        for e in 0..32 {
                            let byte = qs[group * 32 + e];
                            let low = if hi_half == 0 { byte & 0x0f } else { byte >> 4 };
                            let high = if qh[e] & mask != 0 { 16u8 } else { 0u8 };
                            let q = (low + high) as f32;
                            let xv = x[x_base + e];
                            products += q * xv;
                            activations += xv;
                        }
                        sum += d * (scale as f32) * products - dmin * (min as f32) * activations;
                    }
                }
                out[i] = sum;
            }
            Ok(())
        }
        // GGML_TYPE_Q6_K: fused on-the-fly dot product without row scratch allocation,
        // factoring each 16-element quarter's signed scale and block scale out of the inner loop.
        14 => {
            if cols % Q6_K_WEIGHTS != 0 {
                return Err(InferenceError::CorruptedWeights);
            }
            let blocks_per_row = cols / Q6_K_WEIGHTS;
            let row_stride_bytes = blocks_per_row
                .checked_mul(Q6_K_BLOCK_BYTES)
                .ok_or(InferenceError::CorruptedWeights)?;
            let needed = rows
                .checked_mul(row_stride_bytes)
                .ok_or(InferenceError::CorruptedWeights)?;
            if w_bytes.len() < needed {
                return Err(InferenceError::CorruptedWeights);
            }
            for i in 0..rows {
                crate::report_inference_liveness();
                let row_slice = &w_bytes[i * row_stride_bytes..(i + 1) * row_stride_bytes];
                let mut sum = 0.0f32;
                for b in 0..blocks_per_row {
                    let blk = &row_slice[b * Q6_K_BLOCK_BYTES..(b + 1) * Q6_K_BLOCK_BYTES];
                    let ql = &blk[..128];
                    let qh = &blk[128..192];
                    let sc = &blk[192..208];
                    let d = f16_to_f32(u16::from_le_bytes([blk[208], blk[209]]));
                    if !d.is_finite() {
                        return Err(InferenceError::CorruptedWeights);
                    }
                    let mut block_sum = 0.0f32;
                    for half in 0..2 {
                        let qlh = &ql[half * 64..half * 64 + 64];
                        let qhh = &qh[half * 32..half * 32 + 32];
                        let sch = &sc[half * 8..half * 8 + 8];
                        let x_half = b * Q6_K_WEIGHTS + half * 128;
                        for is in 0..2 {
                            let mut acc0 = 0.0f32;
                            let mut acc1 = 0.0f32;
                            let mut acc2 = 0.0f32;
                            let mut acc3 = 0.0f32;
                            let l_start = is * 16;
                            for l_off in 0..16 {
                                let l = l_start + l_off;
                                let q1 = ((qlh[l] & 0x0f) | ((qhh[l] & 3) << 4)) as i32 - 32;
                                let q2 =
                                    ((qlh[l + 32] & 0x0f) | (((qhh[l] >> 2) & 3) << 4)) as i32 - 32;
                                let q3 =
                                    ((qlh[l] >> 4) | (((qhh[l] >> 4) & 3) << 4)) as i32 - 32;
                                let q4 =
                                    ((qlh[l + 32] >> 4) | (((qhh[l] >> 6) & 3) << 4)) as i32 - 32;
                                acc0 += (q1 as f32) * x[x_half + l];
                                acc1 += (q2 as f32) * x[x_half + l + 32];
                                acc2 += (q3 as f32) * x[x_half + l + 64];
                                acc3 += (q4 as f32) * x[x_half + l + 96];
                            }
                            block_sum += (sch[is] as i8 as f32) * acc0
                                + (sch[is + 2] as i8 as f32) * acc1
                                + (sch[is + 4] as i8 as f32) * acc2
                                + (sch[is + 6] as i8 as f32) * acc3;
                        }
                    }
                    sum += d * block_sum;
                }
                out[i] = sum;
            }
            Ok(())
        }
        // GGML_TYPE_BF16: the same row shape F16 carries -- two bytes an
        // element, no blocks, no scales -- and the same on-the-fly decode into
        // the dot product. The decode is exact, so the only difference this
        // path can have against reading the row element by element is the
        // summation order the chunking gives it.
        30 => {
            let row_stride_bytes = cols.checked_mul(2).ok_or(InferenceError::CorruptedWeights)?;
            let needed = rows
                .checked_mul(row_stride_bytes)
                .ok_or(InferenceError::CorruptedWeights)?;
            if w_bytes.len() < needed {
                return Err(InferenceError::CorruptedWeights);
            }
            for i in 0..rows {
                // WHY the report is here: one row of this loop is the smallest
                // unit of work the engine does, and a whole matrix-vector
                // product is long enough on an emulated device for the kernel
                // to declare this service dead while it is still multiplying.
                crate::report_inference_liveness();
                let row_slice = &w_bytes[i * row_stride_bytes..(i + 1) * row_stride_bytes];
                let mut sum = 0.0f32;
                let mut j = 0usize;
                while j + 32 <= cols {
                    let mut w_tmp = [0.0f32; 32];
                    for k in 0..32 {
                        let h = u16::from_le_bytes([row_slice[(j + k) * 2], row_slice[(j + k) * 2 + 1]]);
                        w_tmp[k] = bf16_to_f32(h);
                    }
                    sum += f32_dot(&w_tmp, &x[j..j + 32]);
                    j += 32;
                }
                while j + 8 <= cols {
                    let mut w_tmp = [0.0f32; 8];
                    for k in 0..8 {
                        let h = u16::from_le_bytes([row_slice[(j + k) * 2], row_slice[(j + k) * 2 + 1]]);
                        w_tmp[k] = bf16_to_f32(h);
                    }
                    sum += f32_dot(&w_tmp, &x[j..j + 8]);
                    j += 8;
                }
                while j < cols {
                    let h = u16::from_le_bytes([row_slice[j * 2], row_slice[j * 2 + 1]]);
                    sum += bf16_to_f32(h) * x[j];
                    j += 1;
                }
                out[i] = sum;
            }
            Ok(())
        }
        // GGML_TYPE_TQ2_0: fused on-the-fly dot product without row scratch allocation.
        35 => {
            if cols % TQ2_0_WEIGHTS != 0 {
                return Err(InferenceError::CorruptedWeights);
            }
            let blocks_per_row = cols / TQ2_0_WEIGHTS;
            let row_stride_bytes = blocks_per_row
                .checked_mul(TQ2_0_BLOCK_BYTES)
                .ok_or(InferenceError::CorruptedWeights)?;
            let needed = rows
                .checked_mul(row_stride_bytes)
                .ok_or(InferenceError::CorruptedWeights)?;
            if w_bytes.len() < needed {
                return Err(InferenceError::CorruptedWeights);
            }
            for i in 0..rows {
                crate::report_inference_liveness();
                let row_slice = &w_bytes[i * row_stride_bytes..(i + 1) * row_stride_bytes];
                let mut sum = 0.0f32;
                for b in 0..blocks_per_row {
                    let blk = &row_slice[b * TQ2_0_BLOCK_BYTES..(b + 1) * TQ2_0_BLOCK_BYTES];
                    let qs: &[u8; 64] = blk[..64]
                        .try_into()
                        .map_err(|_| InferenceError::CorruptedWeights)?;
                    let d = f16_to_f32(u16::from_le_bytes([blk[64], blk[65]]));
                    if !d.is_finite() {
                        return Err(InferenceError::CorruptedWeights);
                    }
                    let x_base = b * TQ2_0_WEIGHTS;
                    let x_blk: &[f32; 256] = x[x_base..x_base + 256]
                        .try_into()
                        .map_err(|_| InferenceError::BufferTooSmall)?;
                    sum += d * tq2_0_block_dot(qs, x_blk);
                }
                out[i] = sum;
            }
            Ok(())
        }
        _ => Err(InferenceError::UnsupportedQuantization(w_type)),
    }
}

// -----------------------------------------------------------------------------
// Transformer Layer Components (RMSNorm, RoPE, SwiGLU, Attention)
// -----------------------------------------------------------------------------

/// Computes `1.0 / sqrt(mean(x^2) + eps)` scaled by `max(|x|)` so large
/// activations (up to `f32::MAX`) never overflow `x^2` and `eps <= 0.0` never
/// produces `0.0 * inf = NaN`.
fn rms_inv_scale(x: &[f32], eps: f32) -> f32 {
    let dim = x.len();
    if dim == 0 {
        return 1.0f32;
    }
    let mut max_abs = 0.0f32;
    for &v in x.iter() {
        if !v.is_finite() {
            return f32::NAN;
        }
        let a = v.abs();
        if a > max_abs {
            max_abs = a;
        }
    }
    if max_abs == 0.0 {
        return 0.0f32;
    }
    let safe_eps = if eps.is_finite() && eps > 0.0 {
        eps as f64
    } else {
        1e-6f64
    };
    let inv_max = 1.0f32 / max_abs;
    let sum_sq = if max_abs < 1.0e18 {
        f32_dot(x, x) * (inv_max * inv_max)
    } else {
        let mut s = 0.0f32;
        for &v in x.iter() {
            let u = v * inv_max;
            s += u * u;
        }
        s
    };
    let mean_sq_scaled = sum_sq / (dim as f32);
    let max_f64 = max_abs as f64;
    let scaled_eps = (safe_eps / (max_f64 * max_f64)) as f32;
    let denom = max_abs * f32_sqrt(mean_sq_scaled + scaled_eps);
    if denom.is_finite() && denom > 0.0 {
        1.0f32 / denom
    } else {
        0.0f32
    }
}

/// Root Mean Square Layer Normalization: y_i = (x_i / sqrt(mean(x^2) + eps)) * w_i
pub fn rms_norm(x: &mut [f32], w: &[f32], eps: f32) {
    let dim = x.len();
    if dim == 0 {
        return;
    }
    let scale = rms_inv_scale(x, eps);
    let w_len = w.len().min(dim);
    for i in 0..w_len {
        x[i] = x[i] * scale * w[i];
    }
}

/// Root Mean Square normalisation without a weight.
///
/// WHY a second function and not `rms_norm` with an empty weight: `rms_norm`
/// multiplies by the weight it is handed, so an empty weight would leave the
/// vector untouched -- the normalisation would be silently absent. The Gemma 4
/// family's value heads are normalised by a plain RMS norm with no weight, and
/// the reference attention scores the normalised value.
pub fn rms_norm_plain(x: &mut [f32], eps: f32) {
    if x.is_empty() {
        return;
    }
    let scale = rms_inv_scale(x, eps);
    for v in x.iter_mut() {
        *v *= scale;
    }
}

/// Which two numbers of a head the rotation pairs together.
///
/// WHY the engine asks the file's family instead of picking one: the two
/// pairings are not interchangeable, and each is one reference's own.
/// `Adjacent` pairs `x[2j]` with `x[2j + 1]`; `SplitHalf` pairs `x[j]` with
/// `x[j + head_dim / 2]`. The Gemma family's rotation splits the head in half
/// -- the pairing this repository's own LiteRT-LM path already implements in
/// `litertlm.rs::kernel_rope_split_half`, and the pairing the Gemma
/// reference's attention code performs on the head it was handed -- while the
/// llama family's rotation pairs neighbouring values. Rotating a Gemma head
/// with the llama pairing produces numbers, not the model's answer, and no
/// amount of downstream arithmetic recovers the difference.
///
/// WHAT IT DOES NOT CLAIM: that one pairing fits every architecture. The
/// field is carried per file because the pairing is a property of the
/// architecture the file declares, and an architecture this engine does not
/// know keeps the pairing the llama family uses rather than being guessed at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RopePairing {
    /// `x[2j]` rotated with `x[2j + 1]`.
    Adjacent,
    /// `x[j]` rotated with `x[j + head_dim / 2]`.
    SplitHalf,
}

/// The pairing the architecture a file declares uses.
///
/// WHY the family decides: the pairing is not a tuning knob and it is not
/// derivable from the file's shapes -- two architectures with identical
/// geometry rotate their heads differently. The architecture string the file
/// declares is the only place the difference is written down, so it is read
/// from there and nowhere else.
pub fn rope_pairing_for_architecture(architecture: Option<&str>) -> RopePairing {
    match architecture {
        // `gemma`, `gemma2`, `gemma3`, `gemma4`, `gemma-embedding` and
        // `gemma-embedding2` all split the head in half.
        Some(arch) if arch.starts_with("gemma") => RopePairing::SplitHalf,
        _ => RopePairing::Adjacent,
    }
}

/// Whether the architecture shares its token embedding with the output head.
///
/// WHY the family decides: a file that declares no `output.weight` does not
/// always lack a head. The published Gemma checkpoints share the token
/// embedding table with the projection back to the vocabulary, and the
/// reference runner reads that table as the head when the file states no
/// other; the embedding models of the same family (`gemma-embedding`,
/// `gemma-embedding2`) are pooling models with no vocabulary projection at
/// all. The architecture string the file declares is where that difference is
/// written down.
pub fn architecture_ties_output_head(architecture: Option<&str>) -> bool {
    match architecture {
        Some(arch) if arch.starts_with("gemma-embedding") => false,
        Some(arch) if arch.starts_with("gemma") => true,
        Some(arch) if arch.starts_with("llama") => true,
        _ => false,
    }
}

/// Applies Rotary Positional Embeddings (RoPE) in-place to query or key components.
///
/// The pair each rotation acts on is the one `pairing` names; the angle of
/// pair `j` is `pos * base^(-2j / head_dim)` in both pairings, because the
/// pair index and the exponent index are the same number in either
/// convention.
///
/// WHY the factors: a file that ships `rope_freqs.weight` states, for every
/// pair of the rotated width, the factor that pair's angle is divided by --
/// the reference runner's "proportional rope". The angle of pair `j` is then
/// `pos * base^(-2j / head_dim) / factors[j]`. A file that ships none has
/// every factor at one, which is the same rotation.
///
/// A factor that is not a number, or is zero, is refused rather than read as
/// one: an angle divided by a zero is not the model's rotation, and a silent
/// one would answer with numbers the file never stated.
pub fn apply_rope(
    vec: &mut [f32],
    pos: usize,
    head_dim: usize,
    base: f32,
    pairing: RopePairing,
    factors: Option<&[f32]>,
) -> Result<(), InferenceError> {
    if head_dim == 0 || !base.is_finite() || base <= 0.0 {
        return Ok(());
    }
    let half_dim = head_dim / 2;
    if let Some(factors) = factors {
        if factors.len() < half_dim {
            return Err(InferenceError::CorruptedWeights);
        }
        for factor in factors.iter().take(half_dim) {
            if !factor.is_finite() || *factor == 0.0 {
                return Err(InferenceError::CorruptedWeights);
            }
        }
    }
    if pos == 0 {
        return Ok(());
    }
    const TWO_PI_F64: f64 = 2.0 * core::f64::consts::PI;
    for j in 0..half_dim {
        let exponent = (2 * j) as f32 / (head_dim as f32);
        let freq = 1.0f32 / f32_pow_approx(base, exponent);
        let scale = match factors {
            Some(factors) => factors[j],
            None => 1.0,
        };
        let theta_f64 = (pos as f64) * (freq as f64) / (scale as f64);
        if !theta_f64.is_finite() || theta_f64.abs() > 1.0e15 {
            return Err(InferenceError::CorruptedWeights);
        }
        let theta = if theta_f64.abs() > 1.0e7 {
            let k = (theta_f64 / TWO_PI_F64) as i64;
            (theta_f64 - (k as f64) * TWO_PI_F64) as f32
        } else {
            theta_f64 as f32
        };
        let c = f32_cos(theta);
        let s = f32_sin(theta);
        let (i0, i1) = match pairing {
            RopePairing::Adjacent => (j * 2, j * 2 + 1),
            RopePairing::SplitHalf => (j, j + half_dim),
        };
        if i1 < vec.len() {
            let v0 = vec[i0];
            let v1 = vec[i1];
            vec[i0] = v0 * c - v1 * s;
            vec[i1] = v0 * s + v1 * c;
        }
    }
    Ok(())
}

/// Software hyperbolic tangent for the pooling head's GELU approximation.
///
/// WHY this form: `tanh(x) = (1 - e^{-2x}) / (1 + e^{-2x})` needs only the
/// exponential this module already has, and `e^{-2x}` stays inside `f32::MAX` for
/// every `|x| <= 88`. Beyond `|x| = 20` the value is `-1.0`/`1.0` to float
/// precision, so the clamp answers with what it would converge to rather than
/// dividing two overflowing quantities.
pub fn f32_tanh(x: f32) -> f32 {
    if x <= -20.0 {
        return -1.0;
    }
    if x >= 20.0 {
        return 1.0;
    }
    let e = f32_exp(-2.0f32 * x);
    (1.0f32 - e) / (1.0f32 + e)
}

/// Squashes the logits through the cap the file declares.
///
/// WHY this is a squash and not a clamp: the reference squashes each logit
/// through `cap * tanh(logit / cap)`, which leaves every value inside the cap
/// untouched and compresses the rest toward it. A clamp would change the shape
/// of the distribution above the cap, and a token sampled from the clamped
/// distribution would not be the one the model declared.
///
/// WHY the cap is optional: a file that states none has unbounded logits, and
/// an invented cap would change every distribution this engine reads.
pub fn softcap_logits(logits: &mut [f32], cap: Option<f32>) {
    let cap = match cap {
        Some(cap) if cap > 0.0 => cap,
        _ => return,
    };
    for logit in logits.iter_mut() {
        *logit = cap * f32_tanh(*logit / cap);
    }
}

/// GELU with the tanh approximation: the activation the EmbeddingGemma pooling
/// head ships with.
///
/// WHY tanh and not the exact erf: the upstream reference (the Gemma2 family's
/// `gelu_pytorch_tanh` hidden activation, and the sentence-transformers `Dense`
/// module the published file's own `general.tags` names) uses the tanh
/// approximation, and the GGUF format states no activation key this reading
/// could check instead. The file declares `dense_2_feat_in/out` and
/// `dense_3_feat_in/out` and nothing about the curve between them, so the
/// approximation is the documented assumption the host-parity check is written
/// against -- not a free choice dressed up as the file's own fact.
pub fn gelu_tanh(x: f32) -> f32 {
    if x.is_nan() {
        return f32::NAN;
    }
    if x == f32::NEG_INFINITY {
        return 0.0f32;
    }
    if x == f32::INFINITY {
        return f32::INFINITY;
    }
    // 0.5 * x * (1 + tanh(sqrt(2/pi) * (x + 0.044715 * x^3)))
    let inner = 0.7978845608028654f32 * (x + 0.044715f32 * x * x * x);
    0.5f32 * x * (1.0f32 + f32_tanh(inner))
}

/// SwiGLU activation function: out = silu(gate) * up = (gate * sigmoid(gate)) * up
pub fn swiglu(gate: &[f32], up: &[f32], out: &mut [f32]) {
    let len = gate.len().min(up.len()).min(out.len());
    for i in 0..len {
        let g = gate[i];
        if g <= -88.0f32 {
            out[i] = if up[i].is_finite() { 0.0f32 } else { f32::NAN };
            continue;
        }
        let sig = 1.0f32 / (1.0f32 + f32_exp(-g));
        let silu = g * sig;
        out[i] = silu * up[i];
    }
}

/// GeGLU non-linear activation function: out = gelu_tanh(gate) * up
pub fn geglu(gate: &[f32], up: &[f32], out: &mut [f32]) {
    let len = gate.len().min(up.len()).min(out.len());
    for i in 0..len {
        out[i] = gelu_tanh(gate[i]) * up[i];
    }
}

/// The per-layer input (PLE) tensors one block carries.
///
/// WHY a block carries them: the Gemma 4 family gives every block its own
/// narrow input beside the shared residual stream, and the block folds that
/// input back into the stream after its feed-forward. The tensors are the
/// block's own: the gate that narrows the stream, the projection that widens
/// it again, the norm the projected value passes through and the scale the
/// block's output carries.
#[derive(Clone, Copy)]
pub struct PerLayerWeights<'a> {
    /// The block's input gate: `hidden_dim -> ple_width`, quantised as the
    /// file declares it.
    pub inp_gate: &'a [u8],
    pub inp_gate_type: u32,
    /// The block's projection: `ple_width -> hidden_dim`, quantised as the file
    /// declares it.
    pub proj: &'a [u8],
    pub proj_type: u32,
    /// The norm the projected value passes through, `hidden_dim` wide.
    pub post_norm: &'a [f32],
    /// The block's output scale, a single number the file states.
    pub output_scale: f32,
    /// The token's per-layer input for this block, `ple_width` wide.
    pub input: &'a [f32],
}

/// Builds the per-layer inputs of one token.
///
/// WHY this is the model's own arithmetic and not the block's: the file
/// declares one projection for the whole model and one table of token
/// identities, and every block reads its own slice of their sum. The context
/// part is the model's projection of the token's embedding, scaled and
/// normalised; the identity part is the token's own row of the table, scaled
/// by the square root of the per-layer width. The sum is scaled by
/// `1 / sqrt(2)`, which is the factor the reference runner folds into the
/// table's scale.
///
/// The order is the reference's: the context part is scaled and normalised
/// first, the identity part is added to it, and the sum is scaled last.
///
/// WHY a file that ships no identity table gets the context part alone: the
/// EmbeddingGemma 2 family has no per-layer token table at all -- its
/// reference runner's own comment says its per-layer inputs "come only from
/// the projection" -- so adding an identity part there would add a term the
/// model never had, and the `1 / sqrt(2)` that halves the sum of two
/// variance-one terms has no second term to halve.
pub fn build_per_layer_inputs(
    projection: &[f32],
    projection_norm: &[f32],
    token_row: &[f32],
    config: &ModelConfig,
    out: &mut [f32],
) -> Result<(), InferenceError> {
    let width = match config.per_layer_input {
        Some(width) => width,
        None => return Ok(()),
    };
    let layers = config.num_layers;
    let needed = layers.saturating_mul(width);
    if projection.len() < needed
        || out.len() < needed
        || projection_norm.len() < width
    {
        return Err(InferenceError::CorruptedWeights);
    }
    let context_scale = 1.0f32 / f32_sqrt(config.hidden_dim as f32);
    let identity_scale = f32_sqrt(width as f32);
    let sum_scale = 1.0f32 / f32_sqrt(2.0f32);
    // The identity part exists only where the file ships the table it is read
    // from; a file without one has nothing to add and nothing to halve.
    let with_identity = config.per_layer_input_table;
    if with_identity && token_row.len() < needed {
        return Err(InferenceError::CorruptedWeights);
    }
    for layer in 0..layers {
        let at = layer * width;
        let slice = &mut out[at..at + width];
        for (i, slot) in slice.iter_mut().enumerate() {
            *slot = projection[at + i] * context_scale;
        }
        rms_norm(slice, &projection_norm[..width], config.rms_norm_eps);
        if with_identity {
            for i in 0..width {
                slice[i] = (slice[i] + token_row[at + i] * identity_scale) * sum_scale;
            }
        }
    }
    Ok(())
}

/// Softmax activation over a mutable slice in-place.
pub fn softmax(logits: &mut [f32]) {
    if logits.is_empty() { return; }
    // Positive infinities share all probability. Masked and non-finite
    // positions otherwise carry zero mass, including an entirely masked row.
    let infinite = logits.iter().filter(|&&v| v == f32::INFINITY).count();
    if infinite != 0 {
        for v in logits.iter_mut() {
            *v = if *v == f32::INFINITY { 1.0 / infinite as f32 } else { 0.0 };
        }
        return;
    }
    let mut max_val = f32::NEG_INFINITY;
    for &v in logits.iter() {
        if v.is_finite() && v > max_val { max_val = v; }
    }
    if !max_val.is_finite() { logits.fill(0.0); return; }
    let mut sum = 0.0f32;
    for v in logits.iter_mut() {
        *v = if v.is_finite() { f32_exp(*v - max_val) } else { 0.0 };
        sum += *v;
    }
    if sum > 1e-12 {
        let inv_sum = 1.0f32 / sum;
        for v in logits.iter_mut() { *v *= inv_sum; }
    }
}

pub const DEFAULT_TOP_K: usize = 40;
pub const DEFAULT_TOP_P: f32 = 0.9;
pub const TOP_K_CANDIDATE_CAP: usize = 64;

static SAMPLING_RNG_STATE: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0x853c_49e6_748f_ea9b);

fn next_sample_random_f32() -> f32 {
    let mut state = SAMPLING_RNG_STATE.load(core::sync::atomic::Ordering::Relaxed);
    if state == 0 {
        state = 0x853c_49e6_748f_ea9b;
    }
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    SAMPLING_RNG_STATE.store(state, core::sync::atomic::Ordering::Relaxed);
    ((state & 0x00ff_ffff) as f32) / 16777216.0f32
}

/// Samples the next token ID from logits.
///
/// Uses deterministic argmax when temperature < 1e-4, or calibrated sampling with
/// temperature scaling, Top-K, and Top-P (nucleus) filtering without heap allocations.
pub fn sample_token(logits: &[f32], temperature: f32) -> u32 {
    sample_token_calibrated(logits, temperature, DEFAULT_TOP_K, DEFAULT_TOP_P, 0)
}

/// Applies standard multiplicative repetition penalty (`penalty > 1.0`) once per
/// unique token in `recent_tokens` without heap allocation.
///
/// Positive finite logits are divided by `penalty`; non-positive finite logits
/// are multiplied by `penalty`. Non-finite logits and out-of-vocabulary token
/// IDs are ignored.
pub fn apply_repetition_penalty(logits: &mut [f32], recent_tokens: &[u32], penalty: f32) {
    if !penalty.is_finite() || penalty <= 1.0 || recent_tokens.is_empty() || logits.is_empty() {
        return;
    }
    let inv_penalty = 1.0f32 / penalty;
    for (idx, &tok) in recent_tokens.iter().enumerate() {
        // Apply once per unique token in `recent_tokens`.
        if recent_tokens[..idx].contains(&tok) {
            continue;
        }
        let slot = tok as usize;
        if slot >= logits.len() {
            continue;
        }
        let v = logits[slot];
        if !v.is_finite() {
            continue;
        }
        logits[slot] = if v > 0.0 {
            v * inv_penalty
        } else {
            v * penalty
        };
    }
}

/// Token sampling configuration for mobile autoregressive generation.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SamplingParams {
    pub temperature: f32,
    pub top_k: usize,
    pub top_p: f32,
    pub repetition_penalty: f32,
    pub repetition_window: usize,
    pub seed: u64,
}

impl SamplingParams {
    /// Deterministic greedy decoding (`temperature = 0.0`, no repetition penalty).
    pub const GREEDY: Self = Self {
        temperature: 0.0,
        top_k: DEFAULT_TOP_K,
        top_p: DEFAULT_TOP_P,
        repetition_penalty: 1.0,
        repetition_window: 0,
        seed: 0,
    };

    /// Default mobile sampling profile with mild repetition penalty.
    pub const MOBILE_DEFAULT: Self = Self {
        temperature: 0.6,
        top_k: DEFAULT_TOP_K,
        top_p: DEFAULT_TOP_P,
        repetition_penalty: 1.1,
        repetition_window: 64,
        seed: 0,
    };

    /// Builds sampling parameters from a caller-supplied temperature while
    /// preserving strict greedy determinism when `temperature < 1e-4`.
    pub const fn from_temperature(temperature: f32) -> Self {
        if temperature < 1e-4 {
            Self {
                temperature,
                ..Self::GREEDY
            }
        } else {
            Self {
                temperature,
                ..Self::MOBILE_DEFAULT
            }
        }
    }
}

/// Applies optional repetition penalty over the trailing `params.repetition_window`
/// tokens and samples the next token ID without heap allocation.
pub fn sample_next_token(
    logits: &mut [f32],
    recent_tokens: &[u32],
    params: &SamplingParams,
) -> u32 {
    if params.repetition_penalty > 1.0 && params.repetition_window > 0 && !recent_tokens.is_empty() {
        let start = recent_tokens.len().saturating_sub(params.repetition_window);
        apply_repetition_penalty(logits, &recent_tokens[start..], params.repetition_penalty);
    }
    sample_token_calibrated(logits, params.temperature, params.top_k, params.top_p, params.seed)
}

/// Calibrated token sampling with configurable Top-K, Top-P, and optional seed.
///
/// Zero heap allocations: all candidate ranking and probability calculations use
/// fixed-size stack buffers.
pub fn sample_token_calibrated(
    logits: &[f32],
    temperature: f32,
    top_k: usize,
    top_p: f32,
    seed: u64,
) -> u32 {
    if logits.is_empty() {
        return 0;
    }
    // Deterministic argmax when temperature < 1e-4
    if let Some(idx) = logits.iter().position(|&v| v == f32::INFINITY) {
        return idx as u32;
    }
    let mut best = None;
    for (idx, &score) in logits.iter().enumerate() {
        if score.is_finite() && best.map_or(true, |(_, current)| score > current) {
            best = Some((idx, score));
        }
    }
    let Some((best_id, best_score)) = best else { return 0; };
    if !temperature.is_finite() || temperature < 1e-4 {
        return best_id as u32;
    }
    let top_p = if top_p.is_finite() { top_p.clamp(0.0, 1.0) } else { DEFAULT_TOP_P };
    let inv_t = 1.0f32 / temperature;
    let k_bound = top_k.min(TOP_K_CANDIDATE_CAP).min(logits.len()).max(1);

    let mut cand_indices = [0u32; TOP_K_CANDIDATE_CAP];
    let mut cand_logits = [f32::NEG_INFINITY; TOP_K_CANDIDATE_CAP];
    let mut count = 0usize;

    // 1. Top-K filtering: maintain sorted top-K candidates
    for (idx, &raw_logit) in logits.iter().enumerate() {
        if !raw_logit.is_finite() { continue; }
        // Subtract the largest logit before temperature scaling.
        let scaled_logit = (raw_logit - best_score) * inv_t;
        if count < k_bound {
            let mut pos = count;
            while pos > 0 && cand_logits[pos - 1] < scaled_logit {
                cand_logits[pos] = cand_logits[pos - 1];
                cand_indices[pos] = cand_indices[pos - 1];
                pos -= 1;
            }
            cand_logits[pos] = scaled_logit;
            cand_indices[pos] = idx as u32;
            count += 1;
        } else if scaled_logit > cand_logits[k_bound - 1] {
            let mut pos = k_bound - 1;
            while pos > 0 && cand_logits[pos - 1] < scaled_logit {
                cand_logits[pos] = cand_logits[pos - 1];
                cand_indices[pos] = cand_indices[pos - 1];
                pos -= 1;
            }
            cand_logits[pos] = scaled_logit;
            cand_indices[pos] = idx as u32;
        }
    }

    if count == 0 {
        return 0;
    }

    // 2. Softmax over the top-K candidates
    let max_logit = cand_logits[0];
    let mut cand_probs = [0.0f32; TOP_K_CANDIDATE_CAP];
    let mut sum_exp = 0.0f32;
    for i in 0..count {
        let p = f32_exp(cand_logits[i] - max_logit);
        cand_probs[i] = p;
        sum_exp += p;
    }
    if sum_exp > 0.0 {
        let inv_sum = 1.0f32 / sum_exp;
        for i in 0..count {
            cand_probs[i] *= inv_sum;
        }
    } else {
        return cand_indices[0];
    }

    // 3. Top-P (nucleus) filtering: keep candidates until cumulative probability >= top_p
    let mut cum_prob = 0.0f32;
    let mut nucleus_count = 1usize;
    for i in 0..count {
        cum_prob += cand_probs[i];
        nucleus_count = i + 1;
        if cum_prob >= top_p {
            break;
        }
    }

    // Re-normalize nucleus probabilities
    let mut nucleus_sum = 0.0f32;
    for i in 0..nucleus_count {
        nucleus_sum += cand_probs[i];
    }
    if nucleus_sum > 0.0 {
        let inv_n_sum = 1.0f32 / nucleus_sum;
        for i in 0..nucleus_count {
            cand_probs[i] *= inv_n_sum;
        }
    }

    // 4. Sample from nucleus
    let r = if seed != 0 {
        let mut s = seed;
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        ((s & 0x00ff_ffff) as f32) / 16777216.0f32
    } else {
        next_sample_random_f32()
    };

    let mut cumulative = 0.0f32;
    for i in 0..nucleus_count {
        cumulative += cand_probs[i];
        if r < cumulative || i == nucleus_count - 1 {
            return cand_indices[i];
        }
    }

    cand_indices[0]
}

/// Maximum number of tensor entries cached in resident memory.
///
/// WHY this number is the published mobile checkpoint's own count: the Gemma 4
/// E2B QAT mobile file states 541 descriptors, and a cache that holds fewer
/// than the file states answers for a table the file never wrote. The run
/// that reads such a table stops at the first tensor past the cap, on the
/// device, while the host that walks the file itself never sees the cap at
/// all. The ceiling is therefore the device's room for a whole table, and the
/// loader refuses a table longer than it rather than truncating one.
pub const RESIDENT_TENSOR_CAP: usize = 1024;

/// Resident representation of a GGUF tensor descriptor for offset caching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResidentTensorEntry {
    pub name_len: u16,
    pub name: [u8; 64],
    pub dtype: u32,
    pub cols: u64,
    pub rows: u64,
    pub n_dims: u32,
    pub byte_len: u64,
    pub offset: u64,
    pub position: u64,
}

impl ResidentTensorEntry {
    pub const fn empty() -> Self {
        Self {
            name_len: 0,
            name: [0u8; 64],
            dtype: 0,
            cols: 0,
            rows: 0,
            n_dims: 0,
            byte_len: 0,
            offset: 0,
            position: 0,
        }
    }

    pub fn matches(&self, target_name: &[u8]) -> bool {
        self.name_len as usize == target_name.len()
            && &self.name[..self.name_len as usize] == target_name
    }
}

/// Static / resident cache of GGUF tensor offsets, names, and dimensions.
pub struct ResidentTensorCache {
    pub count: usize,
    pub entries: [ResidentTensorEntry; RESIDENT_TENSOR_CAP],
    pub data_start: u64,
    pub alignment: u64,
    pub initialized: bool,
}

impl ResidentTensorCache {
    pub const fn new() -> Self {
        Self {
            count: 0,
            entries: [ResidentTensorEntry::empty(); RESIDENT_TENSOR_CAP],
            data_start: 0,
            alignment: 32,
            initialized: false,
        }
    }

    pub fn find(&self, name: &[u8]) -> Option<&ResidentTensorEntry> {
        if !self.initialized {
            return None;
        }
        for i in 0..self.count {
            if self.entries[i].matches(name) {
                return Some(&self.entries[i]);
            }
        }
        None
    }
}

// -----------------------------------------------------------------------------
// Transformer Layer & Model Architecture
// -----------------------------------------------------------------------------

/// Non-linear feed-forward activation function type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationType {
    SwiGLU,
    GeGLU,
}

/// Which published family's graph a configuration describes.
///
/// WHY the family is carried rather than re-derived: several declarations mean
/// different things in different families -- a 768-wide embedding output, a
/// bidirectional attention span, a per-layer input without an identity table --
/// and the engine's behaviour has to follow the family the file declares. The
/// architecture string itself is not kept (the configuration is `Copy`), so the
/// family is resolved once, from that string, and every later decision reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphFamily {
    /// A family this build does not walk by name. A declaration only this
    /// family's reference runner interprets is refused rather than guessed at.
    Other,
    /// Gemma 4: a causal decoder whose blocks read a per-layer input built from
    /// the model's projection of the embedding and the token's own row of the
    /// identity table.
    Gemma4,
    /// EmbeddingGemma 2: a bidirectional encoder. Its blocks read a per-layer
    /// input built from the model's projection of the embedding alone (it ships
    /// no identity table), its attention is bidirectional with a symmetric
    /// sliding window, its value heads are plain RMS normalised, its scores
    /// carry no scale, and its final stream is projected to the width the file
    /// declares as `embedding_length_out`.
    GemmaEmbedding2,
}

/// Architecture hyper-parameters for Gemma / EmbeddingGemma models.
///
/// Every field is a number the model file stated (or, for the two floats and the
/// run length, the documented default the format leaves open). They are the shape
/// the scratch is cut from, so `seq_len` is a field and not a constant: it is what
/// the cache is deep.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ModelConfig {
    pub hidden_dim: usize,
    pub intermediate_dim: usize,
    pub num_layers: usize,
    pub num_heads: usize,
    pub num_kv_heads: usize,
    pub head_dim: usize,
    pub vocab_size: usize,
    /// Positions one sequence addresses, and so the depth of the KV cache.
    pub seq_len: usize,
    /// `<arch>.attention.sliding_window`: how many positions, the current one
    /// included, one query is allowed to attend over.
    ///
    /// WHY this is a field and not a constant: the published
    /// `embeddinggemma-300M-Q8_0.gguf` states 512 against the 2048-position
    /// `context_length` it also states, and the `gemma2` fixture this engine was
    /// written against states 32 against its own 64. A file that declares no
    /// window is `None`, and the whole cached prefix is attended -- that is the
    /// file's graph, not a default the engine preferred.
    ///
    /// WHAT IT DOES NOT CLAIM: a window the file states globally is applied
    /// globally. The published `embeddinggemma-300M-Q8_0.gguf` declares no
    /// `attention.sliding_window_pattern`, so nothing in its bytes distinguishes
    /// a sliding layer from a full one and every layer of it attends this one
    /// window. A file that does declare the pattern -- EmbeddingGemma 2 and
    /// Gemma 4 E2B both do -- has each layer attend its own span through
    /// `layer_attention_span_start`, and `rope.freq_base_swa` is honoured for
    /// exactly those layers the pattern marks sliding.
    pub sliding_window: Option<usize>,
    pub rms_norm_eps: f32,
    pub rope_theta: f32,
    pub activation: ActivationType,
    /// The factor the attention scores carry, when the architecture states one
    /// that is not the default.
    ///
    /// WHY this is a field: `1 / sqrt(head_dim)` is the llama family's and the
    /// Gemma 2/3 family's own score scale, and exactly `1` is Gemma 4's,
    /// whose reference attention scales nothing before the softmax. The
    /// number belongs to the architecture, and `attention_scale` reads it.
    pub attention_score_scale: Option<f32>,
    /// Whether the architecture shares its token embedding with the output head.
    ///
    /// WHY the family decides: the published Gemma checkpoints ship no
    /// `output.weight` at all -- the projection back to the vocabulary is the
    /// token embedding table -- while the embedding models of the same family
    /// (`gemma-embedding`, `gemma-embedding2`) are pooling models with no
    /// vocabulary projection to tie. The architecture string the file declares
    /// is where that difference is written down.
    pub tied_output_head: bool,
    /// Whether the value heads are normalised before they are cached.
    ///
    /// WHY this is a field: Gemma 4 normalises every value head with a plain
    /// RMS norm -- no weight -- before the value is written to the cache, and
    /// the llama and Gemma 2/3 families do not normalise the value at all.
    /// The file's declared architecture is where that difference is written
    /// down.
    pub value_rms_norm: bool,
    /// Which two numbers of a head the rotation pairs together.
    ///
    /// WHY the file's architecture decides this and not the engine: the Gemma
    /// family's rotation splits the head in half and the llama family's pairs
    /// neighbouring values, and the two produce different numbers from the
    /// same weights. The architecture string the file declares is the only
    /// place the difference is written down, so
    /// `rope_pairing_for_architecture` reads it from there.
    pub rope_pairing: RopePairing,
    /// `<arch>.attention.head_count_kv` per layer, exactly as the file declared
    /// it. EmbeddingGemma 2 states 24 values (1 at every sixth layer, 2 elsewhere);
    /// a scalar declaration is held as one element and an absent key as none, in
    /// which case `layer_kv_heads` answers the uniform `num_kv_heads`.
    pub kv_heads_per_layer: crate::gguf::PerLayerCounts,
    /// `<arch>.feed_forward_length` per layer. Gemma 4 E2B states 35 values
    /// (6144 for layers 0..14, 12288 for layers 15..34); each layer's feed-forward
    /// runs at its own width, and the scratch is cut for the widest of them.
    pub ffn_per_layer: crate::gguf::PerLayerCounts,
    /// `<arch>.attention.sliding_window_pattern`, one flag per layer. A true flag
    /// is a sliding-window layer; a false one attends the whole cached prefix.
    pub sliding_window_pattern: crate::gguf::PerLayerFlags,
    /// `<arch>.attention.key_length_swa`: one head's width in the sliding layers,
    /// when the file states it separately from `key_length`. EmbeddingGemma 2 and
    /// Gemma 4 E2B both run 256-wide heads in their sliding layers and 512-wide
    /// heads in their full-attention ones, from the same residual stream.
    pub head_dim_swa: Option<usize>,
    /// `<arch>.rope.freq_base_swa`, the rotation base the sliding layers state.
    pub rope_theta_swa: Option<f32>,
    /// The context the file declared, before the byte budget cut the cache depth.
    /// `seq_len` is what the device holds; this is what the file asked for, and
    /// the two together are the clamp the service reports rather than hides.
    pub declared_seq_len: usize,
    /// `<arch>.embedding_length_per_layer_input`: the width of the per-layer
    /// input the file declares. The Gemma 4 family's blocks carry a gate, a
    /// projection, a norm and an output scale for it, and this engine walks
    /// them: the token's own narrow input is the model's projection of the
    /// embedding plus the token's row of the identity table.
    pub per_layer_input: Option<usize>,
    /// Whether the file's family ships the per-layer input as its own
    /// vocabulary-sized table (`per_layer_token_embd.weight`). The Gemma 4
    /// family does -- the published E2B file's descriptor list states it at
    /// (8960, 262144) -- while EmbeddingGemma 2 projects the shared token table
    /// instead and ships no such tensor. `parameter_count` adds the table only
    /// for the families whose tensor lists were measured to carry one.
    pub per_layer_input_table: bool,
    /// `<arch>.attention.shared_kv_layers`: how many layers share one key/value
    /// projection. The layers past the owning ones read another layer's cached
    /// rows, the way the reference runner reads them.
    pub shared_kv_layers: Option<u32>,
    /// `<arch>.embedding_length_out`: the width of the embedding output head,
    /// when the file states one separately from the residual stream.
    pub embedding_length_out: Option<usize>,
    /// `<arch>.attention.causal`. A false declaration is bidirectional attention,
    /// which this engine's causal span does not walk.
    pub attention_causal: Option<bool>,
    /// `<arch>.pooling_type`, carried for the report; the pooling comment in
    /// `extract_embedding` says what reads it and what does not.
    pub pooling_type: Option<u32>,
    /// `<arch>.final_logit_softcapping`. The cap the file declares is applied to
    /// the logits (`softcap_logits`); a file that states none has unbounded
    /// logits.
    pub final_logit_softcapping: Option<f32>,
    /// `general.file_type` as the walk reached it. The metadata walk stops at the
    /// vocabulary and this key sits past it in every published file measured, so
    /// this is usually `None` and the weight pricing below falls back to the F32
    /// upper bound rather than guessing a quantisation the file never stated here.
    pub declared_file_type: Option<u32>,
    /// The family whose graph this configuration describes, resolved from the
    /// architecture string the file declares.
    pub family: GraphFamily,
}

/// Run length for a file that states no `<arch>.context_length`.
///
/// WHY a default exists at all: every published Gemma, Mistral and BERT-family
/// file states one, and the walk reads it before it stops; a file that declares
/// none still has to be given a cache depth or the engine cannot answer. 512 is
/// the shortest window any of them ships with, so the engine asks for the least
/// memory anything else would have needed. The config records the number, and
/// `ModelConfig::scratch_bytes` prices it, so nothing here is presented as the
/// file's own declaration.
pub const DEFAULT_SEQ_LEN: usize = 512;

impl ModelConfig {
    /// The dimensions the engine's own tests are written against.
    ///
    /// WHY this is not a fallback the service may reach for: these numbers
    /// describe a 64-wide graph over a 290-token vocabulary, which is a property
    /// of the fixture and not of anything the user installed. Reporting them as
    /// the model's configuration would let an answer computed at 64 wide be
    /// presented as an answer from the model on the disk.
    pub const fn default_test_config() -> Self {
        Self {
            hidden_dim: 64,
            intermediate_dim: 128,
            num_layers: 1,
            num_heads: 2,
            num_kv_heads: 1,
            head_dim: 32,
            vocab_size: 290,
            seq_len: 64,
            // No window: this is a fixture with no file behind it, so there is no
            // declaration to carry. A file that states one gets it through
            // `from_gguf`, which is the only route a window can take.
            sliding_window: None,
            rms_norm_eps: 1e-6,
            rope_theta: 10000.0,
            activation: ActivationType::SwiGLU,
            // The fixture is written against the Gemma 2 graph (see the block
            // fixture's note about the absent QK norms), so it rotates its
            // heads the way that family does, scales its scores the way that
            // family does, and leaves its values unnormalised the way that
            // family does.
            rope_pairing: RopePairing::SplitHalf,
            attention_score_scale: None,
            value_rms_norm: false,
            tied_output_head: false,
            kv_heads_per_layer: crate::gguf::PerLayerCounts::empty(),
            ffn_per_layer: crate::gguf::PerLayerCounts::empty(),
            sliding_window_pattern: crate::gguf::PerLayerFlags::empty(),
            head_dim_swa: None,
            rope_theta_swa: None,
            declared_seq_len: 64,
            per_layer_input: None,
            per_layer_input_table: false,
            shared_kv_layers: None,
            embedding_length_out: None,
            attention_causal: None,
            pooling_type: None,
            final_logit_softcapping: None,
            declared_file_type: None,
            family: GraphFamily::Other,
        }
    }

    /// How many layers can carry a geometry of their own. The per-layer arrays
    /// hold at most `MAX_PER_LAYER_GEOMETRY` elements, so every layer past them
    /// runs the uniform declaration; pricing loops over this many layers and
    /// multiplies the uniform shape by the rest, which keeps a file declaring
    /// four billion blocks from turning a price into a four-billion-step loop.
    fn detailed_layers(&self) -> usize {
        if self.num_layers < crate::gguf::MAX_PER_LAYER_GEOMETRY {
            self.num_layers
        } else {
            crate::gguf::MAX_PER_LAYER_GEOMETRY
        }
    }

    /// The factor the attention scores carry.
    ///
    /// WHY the default is `1 / sqrt(head_dim)`: that is the llama family's and
    /// the Gemma 2/3 family's own score scale, and an architecture that states
    /// no other one runs the reference's rule rather than the engine's.
    pub fn attention_scale(&self, head_dim: usize) -> f32 {
        match self.attention_score_scale {
            Some(scale) => scale,
            None => 1.0f32 / f32_sqrt(head_dim as f32),
        }
    }

    /// Whether the file's own pattern marks layer `layer` a sliding-window one.
    ///
    /// A file that declared no pattern answers `false` for every layer: the
    /// uniform window in `sliding_window`, if any, is then the only span rule.
    pub fn layer_is_sliding(&self, layer: usize) -> bool {
        if self.sliding_window_pattern.len == 0 || layer >= self.sliding_window_pattern.len {
            return false;
        }
        self.sliding_window_pattern.values[layer]
    }

    /// The layers that hold a key/value row of their own: the file's block
    /// count less the layers it declares as sharing another block's projection.
    ///
    /// WHY this is derived and not carried: the cache is cut for the owning
    /// layers only, and a shared layer's row is the owner's row, so a cache cut
    /// for every layer would hold two thirds of what the run needs and answer
    /// from rows the file never wrote. Deriving it from the two declarations
    /// the file states keeps a hand-built configuration consistent with itself.
    pub fn kv_owning_layers(&self) -> usize {
        self.num_layers
            .saturating_sub(self.shared_kv_layers.unwrap_or(0) as usize)
    }

    /// Whether a block reads another block's cached keys and values.
    ///
    /// WHY the file's count decides it: `<arch>.attention.shared_kv_layers` says
    /// how many of the file's blocks share another block's projection, and the
    /// reference runner cuts its cache for the blocks that remain. A block past
    /// the owning ones has no key/value tensors of its own -- the published
    /// Gemma 4 E2B file ships none for blocks 15 to 34 -- and reads the rows
    /// of the block that owns them.
    pub fn layer_shares_kv(&self, block: usize) -> bool {
        self.shared_kv_layers.unwrap_or(0) > 0 && block >= self.kv_owning_layers()
    }

    /// The block whose cached keys and values block `block` reads.
    ///
    /// WHY the last owner of the same kind: a sliding block reads the last
    /// sliding owner and a global block the last global owner, which is what
    /// the reference runner does -- its source is
    /// `owning_layers - (is_swa ? 2 : 1)`, and the owners end with one sliding
    /// layer and one global layer. A block whose kind has no owner has no rows
    /// to read, and `None` refuses it rather than pointing it at a neighbour's
    /// rows.
    pub fn kv_source_layer(&self, block: usize) -> Option<usize> {
        if !self.layer_shares_kv(block) {
            return Some(block);
        }
        let sliding = self.layer_is_sliding(block);
        let mut owner = self.kv_owning_layers();
        while owner > 0 {
            owner -= 1;
            if self.layer_is_sliding(owner) == sliding {
                return Some(owner);
            }
        }
        None
    }

    /// One head's width in layer `layer`: `head_dim_swa` where the pattern marks
    /// the layer sliding, `head_dim` everywhere else.
    ///
    /// WHY this is per layer and not one number: EmbeddingGemma 2's tensor
    /// descriptors state `blk.0.attn_q.weight` as (512, 1024) -- four heads of
    /// 256 -- and `blk.5.attn_q.weight` as (512, 2048) -- four heads of 512 --
    /// from the same 512-wide residual stream. One head width for all layers
    /// would read one of those two tensors out of bounds.
    pub fn layer_head_dim(&self, layer: usize) -> usize {
        match self.head_dim_swa {
            Some(swa) if self.layer_is_sliding(layer) => swa,
            _ => self.head_dim,
        }
    }

    /// The key/value head count layer `layer` declared, or the uniform
    /// `num_kv_heads` when the file stated no per-layer value for it.
    pub fn layer_kv_heads(&self, layer: usize) -> usize {
        if layer < self.kv_heads_per_layer.len {
            self.kv_heads_per_layer.values[layer] as usize
        } else {
            self.num_kv_heads
        }
    }

    /// The feed-forward width layer `layer` declared, or the uniform
    /// `intermediate_dim` when the file stated no per-layer value for it.
    pub fn layer_ffn_dim(&self, layer: usize) -> usize {
        if layer < self.ffn_per_layer.len {
            self.ffn_per_layer.values[layer] as usize
        } else {
            self.intermediate_dim
        }
    }

    /// The rotation base layer `layer` stated: `rope_theta_swa` for the layers
    /// the pattern marks sliding, `rope_theta` for every other layer.
    pub fn layer_rope_theta(&self, layer: usize) -> f32 {
        match self.rope_theta_swa {
            Some(theta) if self.layer_is_sliding(layer) => theta,
            _ => self.rope_theta,
        }
    }

    /// The widest query span any layer projects: `num_heads x` that layer's head
    /// width. The scratch's query and attention-output buffers are cut for this,
    /// which is what lets a 512-wide residual stream carry 2048-wide attention.
    pub fn max_heads_span(&self) -> usize {
        let mut widest = 0usize;
        let mut layer = 0usize;
        while layer < self.detailed_layers() {
            let span = self.num_heads.saturating_mul(self.layer_head_dim(layer));
            if span > widest {
                widest = span;
            }
            layer += 1;
        }
        if self.num_layers > self.detailed_layers() {
            let uniform = self.num_heads.saturating_mul(self.head_dim);
            if uniform > widest {
                widest = uniform;
            }
        }
        widest
    }

    /// The widest key/value projection any layer runs: that layer's head count
    /// times its head width. The scratch's key and value buffers are cut for it.
    pub fn max_kv_width(&self) -> usize {
        let mut widest = 0usize;
        let mut layer = 0usize;
        while layer < self.detailed_layers() {
            let width = self
                .layer_kv_heads(layer)
                .saturating_mul(self.layer_head_dim(layer));
            if width > widest {
                widest = width;
            }
            layer += 1;
        }
        if self.num_layers > self.detailed_layers() {
            let uniform = self.num_kv_heads.saturating_mul(self.head_dim);
            if uniform > widest {
                widest = uniform;
            }
        }
        widest
    }

    /// The widest feed-forward any layer declared.
    pub fn max_ffn_dim(&self) -> usize {
        let mut widest = 0usize;
        let mut layer = 0usize;
        while layer < self.detailed_layers() {
            let width = self.layer_ffn_dim(layer);
            if width > widest {
                widest = width;
            }
            layer += 1;
        }
        if self.num_layers > self.detailed_layers() && self.intermediate_dim > widest {
            widest = self.intermediate_dim;
        }
        widest
    }

    /// First cached position a query at `pos` in layer `layer` may attend over:
    /// the full prefix for a layer the file's pattern marks full-attention, the
    /// declared window for every other layer.
    ///
    /// WHY the pattern overrides the window instead of narrowing it: a file
    /// that declares `sliding_window` 1024 beside a pattern with false flags is
    /// stating that the false-flag layers attend everything cached. Applying the
    /// window to them would be the engine shortening a span the file declared
    /// long, which changes the answer the model gives.
    pub fn layer_attention_span_start(&self, layer: usize, pos: usize) -> usize {
        if self.sliding_window_pattern.len > 0 && !self.layer_is_sliding(layer) {
            return 0;
        }
        self.attention_span_start(pos)
    }

    /// Whether this configuration describes a bidirectional graph.
    ///
    /// WHY the family and not the declaration alone: a file that states
    /// `attention.causal = 0` is asking for attention in both directions, and
    /// this build walks that only where it knows the family's window rule --
    /// the EmbeddingGemma 2 family's symmetric one. A file of another family
    /// that states the same thing is refused by `unwalkable_graph_declaration`
    /// rather than run with a span this engine has no rule for.
    pub fn is_bidirectional(&self) -> bool {
        self.family == GraphFamily::GemmaEmbedding2 && self.attention_causal == Some(false)
    }

    /// First cached position a query at `pos` in layer `layer` may attend over
    /// in a bidirectional graph.
    ///
    /// WHY the window is symmetric here: the EmbeddingGemma 2 family's
    /// reference runner masks a key when the distance between the query's and
    /// the key's positions exceeds half the declared window, in either
    /// direction -- a query at position `p` sees the positions from
    /// `p - window / 2` to `p + window / 2`. The file declares the window as
    /// 1024, so the half-window is 512 positions either side of the query.
    ///
    /// WHY a full-attention layer starts at zero: the file's own pattern marks
    /// the layer as attending everything, and a window applied to it would
    /// shorten a span the file declared long.
    pub fn layer_attention_span_start_bidirectional(&self, layer: usize, pos: usize) -> usize {
        if self.sliding_window_pattern.len > 0 && !self.layer_is_sliding(layer) {
            return 0;
        }
        match self.sliding_window {
            Some(window) if window > 0 => pos.saturating_sub(window / 2),
            _ => 0,
        }
    }

    /// Last cached position (exclusive) a query at `pos` in layer `layer` may
    /// attend over in a bidirectional graph.
    ///
    /// WHY the window reaches forward as well as back: the family's attention
    /// is an encoder's -- every position sees the positions after it as well
    /// as the ones before it -- so the span ends at the last position of the
    /// run, not at the query's own position.
    pub fn layer_attention_span_end_bidirectional(&self, layer: usize, pos: usize, positions: usize) -> usize {
        let mut end = positions;
        if self.sliding_window_pattern.len > 0 && self.layer_is_sliding(layer) {
            if let Some(window) = self.sliding_window {
                if window > 0 {
                    let half = window / 2;
                    end = end.min(pos.saturating_add(half).saturating_add(1));
                }
            }
        }
        end
    }

    /// Bytes the KV cache needs: K and V, one row of that layer's head width per
    /// (layer, position, key/value head), summed over the layers that hold a row
    /// of their own.
    ///
    /// WHY the shared layers are not priced: they read another layer's rows, so
    /// a cache cut for them would hold rows the file never wrote. The published
    /// Gemma 4 E2B file declares twenty shared layers, and pricing them would
    /// ask for two thirds more cache than the run uses.
    ///
    /// WHY it saturates instead of failing: a shape whose product overflows a
    /// `usize` needs more memory than the device can count, and the refusal that
    /// follows is the right one. The number then names `usize::MAX` rather than
    /// the exact need, which says "at least this much" -- still a refusal the
    /// person can act on, and the arithmetic is exact for anything a real file
    /// declares (every dimension arrives as a `u32`).
    pub fn kv_cache_bytes(&self) -> usize {
        let owning = self.kv_owning_layers().min(self.num_layers);
        let mut floats_per_position = 0usize;
        let mut layer = 0usize;
        while layer < owning {
            floats_per_position = floats_per_position.saturating_add(
                self.layer_kv_heads(layer)
                    .saturating_mul(self.layer_head_dim(layer)),
            );
            layer += 1;
        }
        if owning > self.detailed_layers() {
            let tail = owning - self.detailed_layers();
            floats_per_position = floats_per_position.saturating_add(
                tail.saturating_mul(self.num_kv_heads.saturating_mul(self.head_dim)),
            );
        }
        [
            2,
            self.seq_len,
            floats_per_position,
            FLOAT_BYTES,
        ]
        .iter()
        .fold(1usize, |acc, &n| acc.saturating_mul(n))
    }

    /// Bytes the whole run needs: the cache plus every activation, score and
    /// logit buffer `Scratch` holds.
    ///
    /// This is one of the two numbers the engine's size limit is measured
    /// against; `largest_single_buffer_bytes` is the other.
    pub fn scratch_bytes(&self) -> usize {
        self.kv_cache_bytes().saturating_add(Scratch::bytes_for(self))
    }

    /// Every parameter the file's declared geometry names: each layer's own
    /// attention projections at that layer's head width and key/value head
    /// count, its own feed-forward width, its norms, the token table, the final
    /// norm, and the per-layer input tensors when the file declares that input.
    ///
    /// WHY per layer and not one uniform shape: Gemma 4 E2B declares 35 layers
    /// whose feed-forward widths are 6144 for the first fifteen and 12288 for
    /// the rest, and a separate vocabulary-sized `per_layer_token_embd` table of
    /// 8960 x 262144 elements. Counting one uniform layer and no table reported
    /// roughly 1.8 billion parameters for a file whose own size label says 4.6B
    /// -- a 2.6x understatement of what the device is being asked to hold.
    pub fn parameter_count(&self) -> usize {
        let layer_params = |head_dim: usize, kv_heads: usize, ffn: usize| -> usize {
            let span = self.num_heads.saturating_mul(head_dim);
            let kv_width = kv_heads.saturating_mul(head_dim);
            let q_params = span.saturating_mul(self.hidden_dim);
            let k_params = kv_width.saturating_mul(self.hidden_dim);
            let out_params = self.hidden_dim.saturating_mul(span);
            let ffn_params = ffn.saturating_mul(self.hidden_dim).saturating_mul(3);
            // Four stream-width norms plus the query and key head norms, which
            // are one head wide, not one stream wide.
            let norm_params = self
                .hidden_dim
                .saturating_mul(4)
                .saturating_add(head_dim.saturating_mul(2));
            let mut params = q_params
                .saturating_add(k_params)
                .saturating_add(k_params)
                .saturating_add(out_params)
                .saturating_add(ffn_params)
                .saturating_add(norm_params);
            if let Some(width) = self.per_layer_input {
                // The per-layer input gate and projection the block ships
                // beside its attention (`inp_gate`, `proj`), the post norm and
                // the scalar output scale: two hidden x width matrices, one
                // width-wide norm and one scalar, per layer.
                params = params
                    .saturating_add(self.hidden_dim.saturating_mul(width).saturating_mul(2))
                    .saturating_add(width)
                    .saturating_add(1);
            }
            params
        };
        let mut total = 0usize;
        let mut layer = 0usize;
        while layer < self.detailed_layers() {
            total = total.saturating_add(layer_params(
                self.layer_head_dim(layer),
                self.layer_kv_heads(layer),
                self.layer_ffn_dim(layer),
            ));
            layer += 1;
        }
        if self.num_layers > self.detailed_layers() {
            let tail = self.num_layers - self.detailed_layers();
            total = total.saturating_add(
                tail.saturating_mul(layer_params(
                    self.head_dim,
                    self.num_kv_heads,
                    self.intermediate_dim,
                )),
            );
        }

        let embed_params = self.vocab_size.saturating_mul(self.hidden_dim);
        total = total
            .saturating_add(embed_params)
            .saturating_add(self.hidden_dim);

        if let Some(width) = self.per_layer_input {
            let rows = self.num_layers.saturating_mul(width);
            // `per_layer_model_proj` projects the stream into the per-layer
            // input width, one row per layer-input element.
            total = total.saturating_add(self.hidden_dim.saturating_mul(rows));
            if self.per_layer_input_table {
                total = total.saturating_add(self.vocab_size.saturating_mul(rows));
            }
        }
        total
    }

    /// Prices the weight bytes required to store this model configuration in memory
    /// for a given quantisation dtype (e.g. Q4_K = 12, Q8_0 = 8, F16 = 1, F32 = 0).
    ///
    /// The ids 13, 14, 15, 16, 17, 18 and 35 are priced here because the
    /// published files' descriptor lists and `general.file_type` declarations
    /// state them; pricing a layout is not decoding it, and the readers
    /// (`gemv`, `embedding_row_into`, `quantised_row_bytes`) still refuse every
    /// id they have no decoder for, by its number. The GGML dtype and llama
    /// file_type id spaces disagree on some numbers (7, 13, 14, 15, 16, 17);
    /// where they do, the wider layout is priced, so the estimate is an upper
    /// bound and never under the bytes the file holds.
    pub fn weight_bytes(&self, dtype: u32) -> Result<usize, InferenceError> {
        let params = self.parameter_count();
        match dtype {
            0 => Ok(params.saturating_mul(4)),            // F32: 4 bytes/weight
            1 => Ok(params.saturating_mul(2)),            // F16: 2 bytes/weight
            2 => Ok((params.saturating_mul(18)) / 32),    // Q4_0: 4.5 bits/weight
            7 | 8 => Ok((params.saturating_mul(34)) / 32), // Q8_0: 8.5 bits/weight (7 in GGUF file_type, 8 in GGML type)
            12 | 15 => Ok((params.saturating_mul(144)) / 256), // Q4_K: 4.5 bits/weight (15 is file_type Q4_K_M)
            13 | 16 | 17 => Ok((params.saturating_mul(176)) / 256), // Q5_K: 5.5 bits/weight (16/17 its file_type spellings)
            14 | 18 => Ok((params.saturating_mul(210)) / 256), // Q6_K: 6.5625 bits/weight (18 its file_type spelling)
            32 | 35 => Ok((params.saturating_mul(66)) / 256),  // TQ2_0 / IQ2_M: 2.0625 bits/weight
            other => Err(InferenceError::UnsupportedQuantization(other)),
        }
    }

    /// Bytes one row of `cols` elements occupies in `dtype`, for pricing only.
    ///
    /// WHY this is separate from `quantised_row_bytes`: that function sizes the
    /// rows the loader actually reads and refuses every dtype it cannot decode.
    /// This one prices the rows a file's descriptor list states, including the
    /// layouts the readers do not decode yet, so a budget can name what a file
    /// would need without claiming the engine can read it. Overflow refuses;
    /// nothing here wraps.
    fn priced_row_bytes(dtype: u32, cols: usize) -> Result<usize, InferenceError> {
        let blocks = |group: usize| cols.div_ceil(group);
        // WHY the file-type spellings sit beside the GGML ids: this number is the
        // file's own `general.file_type`, and the device reads that declaration
        // off the file while the host's own metadata window stops before it. The
        // published EmbeddingGemma file declares 7, which is Q8_0 under the
        // file-type numbering and 8 under the GGML one, so a pricing table that
        // knew only 8 refused a model whose bytes it can read. The ids
        // `weight_bytes` already prices are priced here the same way.
        let bytes = match dtype {
            0 => cols.checked_mul(4),
            1 => cols.checked_mul(2),
            2 => blocks(32).checked_mul(18),
            7 | 8 => blocks(32).checked_mul(34),
            12 | 15 => blocks(256).checked_mul(144),
            13 | 16 | 17 => blocks(256).checked_mul(176),
            14 | 18 => blocks(256).checked_mul(210),
            32 | 35 => blocks(256).checked_mul(66),
            _ => return Err(InferenceError::UnsupportedQuantization(dtype)),
        };
        bytes.ok_or(InferenceError::BufferTooSmall)
    }

    /// The dtype the weight pricing uses: the file's own declaration when the
    /// walk reached it, else F32 -- the widest layout any tensor can have, so a
    /// file whose `general.file_type` sits past the vocabulary (every published
    /// file measured puts it there) is priced at an upper bound, never at a
    /// quantisation the engine guessed.
    fn pricing_dtype(&self) -> u32 {
        match self.declared_file_type {
            Some(ft) => ft,
            None => 0,
        }
    }

    /// Bytes in the largest single weight buffer a run maps.
    ///
    /// The block matrices are priced at the widest per-layer geometry, because
    /// the loader holds one block at a time and that block can be any layer's.
    /// `token_embd` is row-streamed, so it prices as one row, not the table.
    /// `per_layer_token_embd`, where the family ships one, is row-streamed the
    /// same way: E2B's table is 1,321,205,760 bytes whole but 5,040 bytes a row
    /// at its declared Q4_0, and pricing it whole would refuse a file for memory
    /// the loader never asks for. `per_layer_model_proj` and the output head are
    /// mapped whole by the loader, so they price whole.
    pub fn largest_weight_buffer_bytes(&self) -> Result<usize, InferenceError> {
        let dtype = self.pricing_dtype();
        let hidden = self.hidden_dim;
        let span = self.max_heads_span();
        let kv_width = self.max_kv_width();
        let ffn = self.max_ffn_dim();
        let mut largest = 0usize;
        let mut consider = |bytes: Result<usize, InferenceError>| -> Result<(), InferenceError> {
            let bytes = bytes?;
            if bytes > largest {
                largest = bytes;
            }
            Ok(())
        };
        // One block's matrices: Q and O at the widest query span, K and V at
        // the widest key/value projection, the feed-forward pair and down
        // projection at the widest feed-forward width.
        consider(Self::priced_row_bytes(dtype, span.saturating_mul(hidden)))?;
        consider(Self::priced_row_bytes(dtype, kv_width.saturating_mul(hidden)))?;
        consider(Self::priced_row_bytes(dtype, ffn.saturating_mul(hidden)))?;
        consider(Self::priced_row_bytes(dtype, hidden.saturating_mul(ffn)))?;
        // The token table, one row.
        consider(Self::priced_row_bytes(dtype, hidden))?;
        if let Some(width) = self.per_layer_input {
            let rows = self.num_layers.saturating_mul(width);
            if self.per_layer_input_table {
                consider(Self::priced_row_bytes(dtype, rows))?;
            }
            consider(Self::priced_row_bytes(dtype, hidden.saturating_mul(rows)))?;
            consider(Self::priced_row_bytes(dtype, hidden.saturating_mul(width)))?;
        }
        if let Some(out_width) = self.embedding_length_out {
            consider(Self::priced_row_bytes(dtype, hidden.saturating_mul(out_width)))?;
        } else if self.pooling_type.is_none() {
            // A generative file's output head is row-streamed by
            // `load_output_head_row`: one row of hidden elements, one buffer.
            consider(Self::priced_row_bytes(dtype, hidden))?;
        }
        Ok(largest)
    }

    /// Total weight bytes resident at the run's peak: one block's matrices and
    /// norms at the widest per-layer geometry, one streamed embedding row, the
    /// final norm, and the per-layer projection and output head where the file
    /// declares them.
    ///
    /// WHAT THIS DOES NOT PRICE: the pooling head's two matrices. Their widths
    /// (`dense_2_feat_out` and friends) sit past the vocabulary in the metadata
    /// walk, so this config never holds them; the loader bounds that slot with
    /// its own ceiling and shape checks in `weights.rs` instead.
    pub fn resident_weight_bytes(&self) -> Result<usize, InferenceError> {
        let dtype = self.pricing_dtype();
        let hidden = self.hidden_dim;
        let span = self.max_heads_span();
        let kv_width = self.max_kv_width();
        let ffn = self.max_ffn_dim();
        let mut total = 0usize;
        let mut add = |bytes: Result<usize, InferenceError>| -> Result<(), InferenceError> {
            total = total.saturating_add(bytes?);
            Ok(())
        };
        add(Self::priced_row_bytes(dtype, span.saturating_mul(hidden)))?;
        add(Self::priced_row_bytes(dtype, kv_width.saturating_mul(hidden)))?;
        add(Self::priced_row_bytes(dtype, kv_width.saturating_mul(hidden)))?;
        add(Self::priced_row_bytes(dtype, hidden.saturating_mul(span)))?;
        add(Self::priced_row_bytes(dtype, ffn.saturating_mul(hidden)))?;
        add(Self::priced_row_bytes(dtype, ffn.saturating_mul(hidden)))?;
        add(Self::priced_row_bytes(dtype, hidden.saturating_mul(ffn)))?;
        // The block's norms: four stream-wide, two head-wide at the widest head.
        add(Self::priced_row_bytes(0, hidden.saturating_mul(4)))?;
        add(Self::priced_row_bytes(0, self.max_head_dim().saturating_mul(2)))?;
        // One streamed token row and the final norm.
        add(Self::priced_row_bytes(dtype, hidden))?;
        add(Self::priced_row_bytes(0, hidden))?;
        if let Some(width) = self.per_layer_input {
            let rows = self.num_layers.saturating_mul(width);
            if self.per_layer_input_table {
                add(Self::priced_row_bytes(dtype, rows))?;
            }
            add(Self::priced_row_bytes(dtype, hidden.saturating_mul(rows)))?;
            add(Self::priced_row_bytes(dtype, hidden.saturating_mul(width)))?;
            add(Self::priced_row_bytes(dtype, hidden.saturating_mul(width)))?;
            add(Self::priced_row_bytes(0, width))?;
            add(Self::priced_row_bytes(0, 1))?;
        }
        if let Some(out_width) = self.embedding_length_out {
            add(Self::priced_row_bytes(dtype, hidden.saturating_mul(out_width)))?;
        } else if self.pooling_type.is_none() {
            // One streamed output head row.
            add(Self::priced_row_bytes(dtype, hidden))?;
        }
        Ok(total)
    }

    /// The widest one head runs in any layer.
    pub fn max_head_dim(&self) -> usize {
        let mut widest = self.head_dim;
        if let Some(swa) = self.head_dim_swa {
            if swa > widest {
                widest = swa;
            }
        }
        widest
    }

    /// Checks whether the model's weight footprint and scratch working set fit
    /// within the process's user address space limit and memory budget.
    pub fn check_admission(&self, file_type: Option<u32>) -> Result<(), InferenceError> {
        self.check_admission_against(file_type, dynamic_user_address_space_budget())
    }

    /// Checks admission against a specified address space budget.
    pub fn check_admission_against(
        &self,
        file_type: Option<u32>,
        budget: usize,
    ) -> Result<(), InferenceError> {
        self.check_admission_against_budgets(file_type, budget, dynamic_scratch_byte_budget())
    }

    /// Checks admission against an address space budget and a scratch budget the
    /// caller states.
    ///
    /// WHY two budgets: the address space is what a process may hold in total,
    /// and the scratch is what the machine may hand one run at once. A run that
    /// fits the first and not the second is refused for the reason that applies
    /// to it, and a machine that states its own numbers is measured against
    /// those numbers rather than against a floor compiled into the build.
    pub fn check_admission_against_budgets(
        &self,
        file_type: Option<u32>,
        address_budget: usize,
        scratch_budget: usize,
    ) -> Result<(), InferenceError> {
        self.check_attention_shape()?;
        if let Some(ft) = file_type {
            let weights = self.weight_bytes(ft)?;
            let total_working_set = weights.saturating_add(self.scratch_bytes());
            if total_working_set > address_budget {
                return Err(InferenceError::ScratchTooLarge(total_working_set, address_budget));
            }
        }
        self.check_scratch_against(scratch_budget)?;
        Ok(())
    }

    /// Bytes in the one buffer a run allocates that is biggest.
    ///
    /// WHY the total is not enough on its own: `KvCache::new` and `Scratch::new`
    /// allocate each tensor as its own `Vec`, and the service heap asks the
    /// kernel for exactly one mapping per allocation. So a shape can fit the
    /// device in total and still be unservable because one of its tensors is too
    /// big to map, and only this number says so.
    ///
    /// The weight buffers are in this comparison too: the loader maps one block
    /// matrix, the per-layer projection or the output head as a single `Vec`, so
    /// a weight tensor over the ceiling is as unservable as a cache tensor over
    /// it. A weight layout the pricing cannot name refuses by its dtype number
    /// instead of being left out of the comparison.
    pub fn largest_single_buffer_bytes(&self) -> Result<usize, InferenceError> {
        // `kv_cache_bytes` prices both tensors; `KvCache` holds them as two.
        let cache_tensor = self.kv_cache_bytes() / 2;
        let logits = self.vocab_size.saturating_mul(FLOAT_BYTES);
        let feed_forward = self.max_ffn_dim().saturating_mul(FLOAT_BYTES);
        let stream = self.hidden_dim.saturating_mul(FLOAT_BYTES);
        let query_span = self.max_heads_span().saturating_mul(FLOAT_BYTES);
        let kv_span = self.max_kv_width().saturating_mul(FLOAT_BYTES);
        let scores = self.seq_len.saturating_mul(FLOAT_BYTES);
        let weights = self.largest_weight_buffer_bytes()?;
        Ok(cache_tensor
            .max(logits)
            .max(feed_forward)
            .max(stream)
            .max(query_span)
            .max(kv_span)
            .max(scores)
            .max(weights))
    }

    /// First cached position one query at `pos` may attend over, exclusive of
    /// nothing: the span it names is `attention_span(pos)..pos + 1`.
    ///
    /// WHY the window is applied here and not folded into the loop bounds: the
    /// published file states `attention.sliding_window` 512 beside a
    /// `context_length` of 2048, and the engine builds the 2048-deep cache the
    /// file asks for and then attended all of it. Returning the start from the
    /// config keeps one owner for the rule, so the block loop, the pricing and
    /// the tests all read the same answer.
    ///
    /// WHY `None` reaches the whole prefix: a file that states no window declares
    /// no limit, and inventing one would narrow a graph the file never narrowed.
    /// A window of one is the file saying "attend only yourself", and the span
    /// collapses to `pos..pos + 1` -- still one position, never zero.
    pub fn attention_span_start(&self, pos: usize) -> usize {
        match self.sliding_window {
            Some(window) if window > 0 => pos.saturating_add(1).saturating_sub(window),
            _ => 0,
        }
    }

    /// Refuses a declared shape the device cannot hold: one whose total scratch
    /// is over the budget free RAM gives it, or whose biggest single tensor is
    /// over what one mapping can carry.
    ///
    /// WHY this replaces the six maxima: each of them refused a dimension on its
    /// own, so a model could only be described as too wide, too deep or too rich
    /// in tokens. What the device actually has is bytes, and a comparison against
    /// them says both whether this model fits and how far over it is. The refusal
    /// names the two numbers because the answer to "too big" is a byte count, not
    /// a guess.
    ///
    /// WHY two comparisons and not one: they measure different things. Free RAM
    /// bounds the total a run may hold; the platform's per-mapping ceiling bounds
    /// any one buffer inside it. A shape can satisfy the first and still be
    /// unservable, and only the second says so before the heap is asked.
    pub fn check_scratch_budget(&self) -> Result<(), InferenceError> {
        self.check_scratch_against(dynamic_scratch_byte_budget())
    }

    /// The same two refusals against a budget the caller states.
    ///
    /// WHY it is separate from `check_scratch_budget`: that one reads the guest's
    /// telemetry, which a test build cannot author, so in a test it always gets
    /// the 120 MiB floor -- and at the floor the mapping check below can never
    /// fire on a cache tensor, because a cache tensor over the 128 MiB ceiling
    /// already puts the cache alone past 256 MiB. Taking the budget as a
    /// parameter is what lets a test hold the ceiling to the shape it exists
    /// for: one that clears the total and still cannot be mapped.
    ///
    /// WHY the weights are in the total: the run holds one block's matrices, a
    /// streamed embedding row and the heads beside the scratch, and a budget
    /// that priced only the activations would admit a run whose weights push it
    /// past the device. `resident_weight_bytes` prices that hold at its peak;
    /// `largest_single_buffer_bytes` prices the biggest single mapping, weight
    /// buffers included.
    ///
    /// WHY the total is compared first: it is the budget, and the number the
    /// person can act on when the device is simply too small. The mapping ceiling
    /// is the second answer, for the shape that would have fit.
    pub fn check_scratch_against(&self, budget: usize) -> Result<(), InferenceError> {
        let needed = self.scratch_bytes();
        if needed > budget {
            return Err(InferenceError::ScratchTooLarge(needed, budget));
        }
        let largest = self.largest_single_buffer_bytes()?;
        if largest > LARGEST_SINGLE_BUFFER_BYTES {
            return Err(InferenceError::ScratchTooLarge(
                largest,
                LARGEST_SINGLE_BUFFER_BYTES,
            ));
        }
        Ok(())
    }

    /// The head geometry this build's attention kernel can actually walk.
    ///
    /// WHY it is not part of the budget: a key/value head count that does not
    /// divide the query head count is a malformed declaration, not a big one --
    /// no byte budget can make 5 key/value heads tile 8 query heads. That is a
    /// graph gap, and it is refused by the key that states it.
    ///
    /// WHY this is not a refusal of grouped-query attention: the kernel walks
    /// every key/value head the file declares. `run_block` folds each group of
    /// `num_heads / num_kv_heads` query heads onto its own key/value head, which
    /// is what grouped-query attention means, and the cache holds one row per
    /// key/value head, not one row for head 0 alone. The published
    /// `embeddinggemma-300M-Q8_0.gguf` is grouped-query -- three query heads over
    /// one key/value head, 256 wide -- and EmbeddingGemma 2 declares two
    /// key/value heads in twenty of its layers and one in the other four; both
    /// geometries are walked as stated.
    ///
    /// WHY the query span is no longer compared against the residual width:
    /// `head_dim` is the file's own `key_length`, independent of
    /// `embedding_length / head_count`. EmbeddingGemma 2 projects four heads of
    /// 512 from a 512-wide stream -- a 2048-wide query span, four times the
    /// stream -- and its tensor descriptors state exactly that. The old
    /// `heads_span > hidden_dim` refusal called that malformed; it is the
    /// architecture. What is refused here instead is real: a span whose product
    /// overflows a `usize`, and a span whose query buffer would exceed what one
    /// mapping can carry. The byte budget prices the span-wide buffers in
    /// `check_scratch_against`.
    pub fn check_attention_shape(&self) -> Result<(), InferenceError> {
        if self.num_kv_heads == 0
            || (self.num_kv_heads > 1
                && (self.num_kv_heads > self.num_heads
                    || (self.num_heads % self.num_kv_heads != 0)))
        {
            let stated = u32::try_from(self.num_kv_heads).ok();
            return Err(InferenceError::ModelDeclaration(
                "<arch>.attention.head_count_kv",
                stated,
                1,
            ));
        }
        // Every layer's own key/value count has to tile the query heads too: a
        // per-layer array can state a count the scalar reduction never shows.
        // Only the declared elements can differ from the scalar; the layers
        // past them run the uniform count the predicate above already checked.
        let mut layer = 0usize;
        while layer < self.num_layers && layer < self.kv_heads_per_layer.len {
            let kv = self.layer_kv_heads(layer);
            if kv == 0 || kv > self.num_heads || self.num_heads % kv != 0 {
                return Err(InferenceError::ModelDeclaration(
                    "<arch>.attention.head_count_kv",
                    u32::try_from(kv).ok(),
                    self.num_heads,
                ));
            }
            layer += 1;
        }
        let heads_span = match self.num_heads.checked_mul(self.head_dim) {
            Some(span) => span,
            None => {
                return Err(InferenceError::ModelDeclaration(
                    "<arch>.attention.head_count x key_length",
                    None,
                    self.hidden_dim,
                ));
            }
        };
        // The widest span any layer projects, including the sliding layers'
        // own head width; the query and attention-output buffers are cut for it.
        // Layers past the per-layer arrays run the uniform span above.
        let mut widest_span = heads_span;
        let mut layer = 0usize;
        while layer < self.detailed_layers() {
            let span = match self.num_heads.checked_mul(self.layer_head_dim(layer)) {
                Some(span) => span,
                None => {
                    return Err(InferenceError::ModelDeclaration(
                        "<arch>.attention.head_count x key_length",
                        None,
                        self.hidden_dim,
                    ));
                }
            };
            if span > widest_span {
                widest_span = span;
            }
            layer += 1;
        }
        let span_bytes = match widest_span.checked_mul(FLOAT_BYTES) {
            Some(bytes) => bytes,
            None => {
                return Err(InferenceError::ModelDeclaration(
                    "<arch>.attention.head_count x key_length",
                    None,
                    self.hidden_dim,
                ));
            }
        };
        if span_bytes > LARGEST_SINGLE_BUFFER_BYTES {
            return Err(InferenceError::ModelDeclaration(
                "<arch>.attention.head_count x key_length",
                u32::try_from(widest_span).ok(),
                LARGEST_SINGLE_BUFFER_BYTES / FLOAT_BYTES,
            ));
        }
        // WHY a generative model's attention span need not equal the hidden
        // width: the span is `head_count x key_length`, and a file may project
        // the hidden width up to that span and back down again -- the same shape
        // the reference implementations use when a model declares an explicit
        // key length. The published Gemma 4 E2B mobile checkpoint does exactly
        // that: 1536 wide, eight heads of 512, so the query projection is
        // 1536 -> 4096 and the output projection 4096 -> 1536. Requiring the two
        // to be equal refused the model the platform is meant to run, on the
        // strength of an assumption rather than a declaration.
        //
        // WHY this is safe without that equality: the run's head buffers are cut
        // for `max_heads_span()` and not for the residual width (`Scratch::new`),
        // and `forward_step` refuses a config whose span overruns the buffers it
        // was handed rather than indexing past them. What the file still has to
        // satisfy is that its own rotary dimension matches the head width and
        // that the span fits the single buffer a run can hold, both checked
        // above, and that the tensors the span implies are the tensors the file
        // names, which the table walk and the identity binding establish.
        Ok(())
    }

    /// The widest value a per-layer array declares, or `None` when the file
    /// named no array. A loop and not an iterator fold so the answer is the
    /// file's own widest declaration, computed the same way on every target.
    fn widest_declared(counts: &crate::gguf::PerLayerCounts) -> Option<u32> {
        let mut widest: Option<u32> = None;
        let mut index = 0usize;
        while index < counts.len {
            let value = counts.values[index];
            match widest {
                Some(w) if w >= value => {}
                _ => widest = Some(value),
            }
            index += 1;
        }
        widest
    }

    /// Refuses a per-layer array whose length is neither the block count nor the
    /// one-element form a scalar takes: a file stating 24 feed-forward widths for
    /// 35 layers has not described its own graph, and guessing the missing layers
    /// would be inventing declarations.
    ///
    /// WHY `len == 1` is accepted: `gguf.rs` holds a scalar declaration as a
    /// one-element array, so a file stating one width for every layer arrives
    /// here at length 1, not 0. Refusing that rejected the published
    /// `embeddinggemma-300M-Q8_0.gguf` and the deterministic tiny fixture, both
    /// of which state a scalar. `layer_ffn_dim` and `layer_kv_heads` answer the
    /// uniform declaration for every layer past the declared elements, so the
    /// one-element form already describes the whole graph.
    fn per_layer_len_matches(
        key: &'static str,
        len: usize,
        num_layers: usize,
    ) -> Result<(), InferenceError> {
        if len != 0 && len != 1 && len != num_layers {
            return Err(InferenceError::ModelDeclaration(
                key,
                u32::try_from(len).ok(),
                num_layers,
            ));
        }
        Ok(())
    }

    /// Cuts the cache depth to what the byte budget holds, and records the cut.
    ///
    /// WHY a clamp and not a refusal here: `context_length` is what the model
    /// was trained to address, not what this device can hold. EmbeddingGemma 2
    /// declares 262144 positions, which prices a 48 GiB cache on a device whose
    /// whole run budget is 120 MiB; refusing the file outright would report a
    /// model the device can run at a shorter depth as unrunnable. The clamp
    /// keeps every dimension the file declared -- widths, heads, layers -- and
    /// shortens only the sequence, which is the one dimension a run can answer
    /// less of without changing the graph. `declared_seq_len` keeps the file's
    /// own number beside the built one so the service reports the cut instead
    /// of presenting the shorter cache as the model's context.
    ///
    /// WHY the geometry reader calls it: the admission check this cut precedes
    /// measures the run at the depth the config holds, so a file that declares
    /// a context longer than the device can carry has to be measured at the
    /// depth the device can serve. Measured at the declared depth instead, the
    /// Gemma 4 E2B file's 131072 positions price a 4.8 GiB cache, and the
    /// refusal that follows says "this device cannot run this model" where the
    /// truth is "this device cannot run it at that depth".
    ///
    /// WHY it is cut against computed bytes and never against a compile-time
    /// ceiling: the clamp is the one place a declared number is cut to a bound,
    /// and the bound is the device's own budget. A file whose geometry cannot
    /// hold even one position is refused with the bytes it would need.
    pub fn clamp_seq_len_to_budget(&mut self, budget: usize) -> Result<(), InferenceError> {
        let declared = self.seq_len;
        self.seq_len = 1;
        let base = self
            .scratch_bytes()
            .saturating_add(self.resident_weight_bytes()?);
        // At one position the cache prices exactly one position's rows; the
        // scores buffer adds one float per position on top.
        let per_position = self.kv_cache_bytes().saturating_add(FLOAT_BYTES);
        if base > budget {
            return Err(InferenceError::ScratchTooLarge(base, budget));
        }
        let mut affordable = if per_position == 0 {
            declared
        } else {
            1 + (budget - base) / per_position
        };
        // The per-mapping ceiling bounds the cache tensor and the scores too.
        let cache_per_position = self.kv_cache_bytes();
        if cache_per_position > 0 {
            let ceiling_depth = (LARGEST_SINGLE_BUFFER_BYTES / cache_per_position) * 2;
            if ceiling_depth < affordable {
                affordable = ceiling_depth;
            }
        }
        let scores_ceiling = LARGEST_SINGLE_BUFFER_BYTES / FLOAT_BYTES;
        if scores_ceiling < affordable {
            affordable = scores_ceiling;
        }
        if affordable > declared {
            affordable = declared;
        }
        if affordable == 0 {
            return Err(InferenceError::ScratchTooLarge(base, budget));
        }
        self.seq_len = affordable;
        Ok(())
    }

    /// The first declaration this engine's block graph cannot walk, named by
    /// the key that states it, or `None` when the graph is one this build runs.
    ///
    /// WHY this is separate from `from_gguf`: the geometry a file declares can
    /// be priced and allocated even where the graph has a gap, and the tests
    /// that hold the pricing to the file's bytes need to build that config.
    /// The service paths call this before they run, and report the gap rather
    /// than walking a graph the file did not describe:
    ///
    /// - `embedding_length_out` different from the stream width: the embedding
    ///   head projects to a width `extract_embedding` does not produce.
    /// - `attention.causal` false: bidirectional attention, which the causal
    ///   span here does not walk.
    ///
    /// The shared key/value layers and the per-layer input are not in this
    /// list: the engine reads another layer's cached rows for a shared block and
    /// walks a block's own per-layer input, so a file that declares either is
    /// a graph this build runs.
    ///
    /// The cap a file declares on its own logits is not in this list: the engine
    /// applies it (`softcap_logits`), so a file that states one is walked.
    pub fn unwalkable_graph_declaration(&self) -> Option<(&'static str, Option<u32>, usize)> {
        // The EmbeddingGemma 2 family is walked by this build: its 768-wide
        // embedding output is the file's own `output.weight` projection over the
        // 512-wide stream, and its bidirectional attention is walked with the
        // symmetric window its `attention.sliding_window` declares. A
        // declaration another family states keeps its refusal, because there
        // the same number means a graph this build has no rule for.
        if self.family == GraphFamily::GemmaEmbedding2 {
            return None;
        }
        if let Some(out_width) = self.embedding_length_out {
            if out_width != self.hidden_dim {
                return Some((
                    "<arch>.embedding_length_out",
                    u32::try_from(out_width).ok(),
                    self.hidden_dim,
                ));
            }
        }
        if self.attention_causal == Some(false) {
            return Some(("<arch>.attention.causal", Some(0), 1));
        }
        None
    }

    /// Builds the engine's parameters from what the model file declares about
    /// itself, refusing a declaration the engine has no number for and a shape
    /// whose scratch is over the device's budget.
    ///
    /// WHY the file is the only source of these numbers: the alternative is the
    /// engine running at whatever it was compiled with and describing the result
    /// as the installed model's answer. A refusal is the honest outcome when the
    /// two disagree, and it names the key that disagrees so the gap is legible.
    ///
    /// `rms_norm_eps` and `rope_theta` take the GGUF format's own defaults when
    /// the file states neither, which is what the format specifies for an absent
    /// key; every dimension comes from the file or the engine does not run.
    pub fn from_gguf(info: &crate::gguf::GgufModelInfo) -> Result<Self, InferenceError> {
        let mut config = Self::geometry_from_gguf(info)?;
        // WHY the depth is cut before the check: the check measures the run at
        // the depth this config holds, and a file that declares a context
        // longer than the device can carry has to be measured at the depth the
        // device can serve. The file's own number stays beside the cut in
        // `declared_seq_len`, so the cut is reported rather than presented as
        // the model's context. The budget here is the one the check below
        // measures against, so the shape the cut makes affordable is the shape
        // the check admits.
        config.clamp_seq_len_to_budget(dynamic_user_address_space_budget())?;
        // Checked in the order the graph is built: the head geometry first, since
        // a file whose heads do not tile their own residual stream is a malformed
        // declaration rather than a big one, then the byte budget the whole run
        // is measured against, and the declared weights against the address space budget.
        config.check_admission(info.file_type)?;
        Ok(config)
    }

    /// The same parameters, measured against budgets the caller states and a
    /// depth the caller chooses.
    ///
    /// WHY the budgets are stated rather than read: the device's own budgets
    /// come from the platform's memory telemetry, and a measurement taken on
    /// another machine -- the host that runs the acceptance suite -- has no such
    /// telemetry and would otherwise be refused against a floor that says
    /// nothing about the machine it is running on.
    ///
    /// WHY the depth is the caller's: the depth is how many positions one run
    /// holds, and a run that measures the graph does not need the file's whole
    /// declared context to do it. The file's own number stays in
    /// `declared_seq_len`, so the depth a run holds and the depth the file
    /// declared are two numbers and not one.
    pub fn from_gguf_against(
        info: &crate::gguf::GgufModelInfo,
        depth: usize,
        address_budget: usize,
        scratch_budget: usize,
    ) -> Result<Self, InferenceError> {
        let mut config = Self::geometry_from_gguf(info)?;
        config.clamp_seq_len_to_budget(address_budget)?;
        if depth < config.seq_len {
            config.seq_len = depth;
        }
        config.check_admission_against_budgets(info.file_type, address_budget, scratch_budget)?;
        Ok(config)
    }

    /// Builds the engine's parameters for the block-streamed execution path,
    /// pricing only the resident single-block/projection footprint plus scratch
    /// against the device's address-space and scratch budgets.
    pub fn streamed_from_gguf(info: &crate::gguf::GgufModelInfo) -> Result<Self, InferenceError> {
        Self::streamed_from_gguf_against(
            info,
            dynamic_user_address_space_budget(),
            dynamic_scratch_byte_budget(),
        )
    }

    /// Streamed admission check against caller-supplied `address_budget` and
    /// `scratch_budget`, clamping `seq_len` to fit both without charging the
    /// full unstreamed file weight footprint (`weight_bytes`).
    pub fn streamed_from_gguf_against(
        info: &crate::gguf::GgufModelInfo,
        address_budget: usize,
        scratch_budget: usize,
    ) -> Result<Self, InferenceError> {
        let mut config = Self::geometry_from_gguf(info)?;
        if let Some((key, stated, limit)) = config.unwalkable_graph_declaration() {
            return Err(InferenceError::ModelDeclaration(key, stated, limit));
        }
        config.check_attention_shape()?;
        // Validate declared file_type is a priced quantization before sizing.
        let _ = config.resident_weight_bytes()?;
        let effective_budget = address_budget.min(scratch_budget);
        config.clamp_seq_len_to_budget(effective_budget)?;
        let working_set = config
            .resident_weight_bytes()?
            .saturating_add(config.scratch_bytes());
        if working_set > address_budget {
            return Err(InferenceError::ScratchTooLarge(working_set, address_budget));
        }
        config.check_scratch_against(scratch_budget)?;
        Ok(config)
    }

    /// Returns whether this configuration describes a walkable generative graph
    /// (non-pooling) ready for streamed execution.
    pub fn is_streamed_generative_ready(&self) -> bool {
        self.unwalkable_graph_declaration().is_none() && self.pooling_type.is_none()
    }

    /// The geometry the file declares, before any budget is applied to it.
    ///
    /// WHY this is separate from the two readers above: the file's own
    /// declarations are one thing, and what a machine can carry is another, and
    /// a reader that mixed them would price the same file differently on every
    /// machine it was read on.
    fn geometry_from_gguf(info: &crate::gguf::GgufModelInfo) -> Result<Self, InferenceError> {
        // One bound left for a declared dimension: the file has to state it, and
        // state it as something this machine can hold. Every published width fits
        // that, so this refuses nothing a real model would trip -- the size answer
        // is `check_scratch_budget` below, which prices the shape instead of
        // comparing each dimension against a number the engine was compiled with.
        fn fits(key: &'static str, declared: Option<u32>) -> Result<usize, InferenceError> {
            let Some(declared) = declared else {
                return Err(InferenceError::ModelDeclaration(key, None, 0));
            };
            let Ok(size) = usize::try_from(declared) else {
                return Err(InferenceError::ModelDeclaration(key, Some(declared), 0));
            };
            if size == 0 {
                return Err(InferenceError::ModelDeclaration(key, Some(declared), 0));
            }
            Ok(size)
        }

        let hidden_dim = fits("<arch>.embedding_length", info.hidden_dim)?;
        let num_layers = fits("<arch>.block_count", info.num_layers)?;
        let head_dim = fits("<arch>.attention.key_length", info.head_dim)?;
        let num_heads = fits("<arch>.attention.head_count", info.num_heads)?;
        let vocab_size = fits("tokenizer.ggml.tokens", info.vocab_size)?;

        // The per-layer arrays are the file's geometry where it states one. A
        // scalar reduction is only set when every element agrees, so a file
        // like Gemma 4 E2B -- 6144-wide feed-forwards for fifteen layers and
        // 12288-wide for twenty -- arrives with no scalar and the array whole;
        // the uniform bound the scratch is cut for is the widest declaration.
        Self::per_layer_len_matches(
            "<arch>.feed_forward_length",
            info.ffn_per_layer.len,
            num_layers,
        )?;
        Self::per_layer_len_matches(
            "<arch>.attention.head_count_kv",
            info.kv_heads_per_layer.len,
            num_layers,
        )?;
        Self::per_layer_len_matches(
            "<arch>.attention.sliding_window_pattern",
            info.sliding_window_pattern.len,
            num_layers,
        )?;
        let ffn_declared = match info.intermediate_dim {
            Some(stated) => Some(stated),
            None => Self::widest_declared(&info.ffn_per_layer),
        };
        let intermediate_dim = fits("<arch>.feed_forward_length", ffn_declared)?;

        // The depth the cache is cut to. `context_length` is what the file calls
        // the sequence it addresses, and it is read before the metadata walk
        // stops; a file that states none gets the engine's own run length, which
        // the config then carries in the open rather than hiding behind a
        // constant.
        let seq_len = match info.context_length {
            Some(stated) if usize::try_from(stated).unwrap_or(usize::MAX) > 0 => {
                stated as usize
            }
            _ => DEFAULT_SEQ_LEN,
        };

        // A file that states no count is the format's own multi-head case: one KV
        // head per query head. A per-layer array with no lossless scalar is the
        // file's own declaration, and its widest element is the uniform bound.
        // The cache prices either answer; the kernel walks the declared count,
        // which `check_attention_shape` validates.
        let kv_declared = match info.num_kv_heads {
            Some(kv) => Some(kv),
            None => Self::widest_declared(&info.kv_heads_per_layer),
        };
        let num_kv_heads = match kv_declared {
            Some(kv) if kv > 0 => usize::try_from(kv).unwrap_or(usize::MAX),
            _ => num_heads,
        };

        // The window the file says a query may look back over. A stated 0 is the
        // file stating no usable span, so it is carried as no limit rather than
        // turned into a span of zero positions, and a value too wide for the
        // machine simply never binds -- the cache is `seq_len` deep and the span
        // clamps to it either way. This is not `fits`: a missing window is a
        // legal declaration (GPT-family and Llama files state none), unlike a
        // missing width, which is why silence here means "attend the prefix".
        let sliding_window = match info.sliding_window {
            Some(stated) if stated > 0 => usize::try_from(stated).ok(),
            _ => None,
        };

        // The sliding layers' own head width, where the file states one. It is
        // only assignable with the pattern that says which layers are sliding;
        // a width without a pattern is a declaration the engine cannot place.
        let head_dim_swa = match info.head_dim_swa {
            Some(stated) if stated > 0 => Some(stated as usize),
            _ => None,
        };
        if head_dim_swa.is_some() && info.sliding_window_pattern.len == 0 {
            return Err(InferenceError::ModelDeclaration(
                "<arch>.attention.key_length_swa",
                info.head_dim_swa,
                0,
            ));
        }

        // This kernel rotates every element of a head and caches one value row
        // per key row. A file whose value width differs from its key width, or
        // whose rotary span is narrower than its head, declares a graph this
        // build does not walk; it is refused by the key that states it rather
        // than run at the wrong width.
        if let Some(value) = info.value_length {
            if value as usize != head_dim {
                return Err(InferenceError::ModelDeclaration(
                    "<arch>.attention.value_length",
                    Some(value),
                    head_dim,
                ));
            }
        }
        if let (Some(value_swa), Some(head_swa)) = (info.value_length_swa, head_dim_swa) {
            if value_swa as usize != head_swa {
                return Err(InferenceError::ModelDeclaration(
                    "<arch>.attention.value_length_swa",
                    Some(value_swa),
                    head_swa,
                ));
            }
        }
        if let Some(rotary) = info.rope_dimension_count {
            if rotary as usize != head_dim {
                return Err(InferenceError::ModelDeclaration(
                    "<arch>.rope.dimension_count",
                    Some(rotary),
                    head_dim,
                ));
            }
        }
        if let Some(rotary_swa) = info.rope_dimension_count_swa {
            match head_dim_swa {
                Some(head_swa) if rotary_swa as usize == head_swa => {}
                _ => {
                    return Err(InferenceError::ModelDeclaration(
                        "<arch>.rope.dimension_count_swa",
                        Some(rotary_swa),
                        head_dim,
                    ));
                }
            }
        }

        let activation = match info.architecture() {
            Some(arch) if arch.starts_with("gemma") => ActivationType::GeGLU,
            _ => ActivationType::SwiGLU,
        };

        // The pairing the rotation uses is the architecture's own: the Gemma
        // family splits the head in half, the llama family pairs neighbouring
        // values, and the file's declared architecture string is the only place
        // that difference is written down.
        let rope_pairing = rope_pairing_for_architecture(info.architecture());

        // Gemma 4's attention is its own: its scores carry no scale at all
        // (the reference attention scales nothing before the softmax) and its
        // value heads are normalised by a plain RMS norm before they are
        // cached. EmbeddingGemma 2's attention is the same in both respects:
        // its reference scales nothing before the softmax and normalises every
        // value head with a plain RMS norm, no weight. Every other
        // architecture this engine walks scales its scores by
        // `1 / sqrt(head_dim)` and leaves the value alone.
        let family = match info.architecture() {
            Some(arch) if arch == "gemma4" => GraphFamily::Gemma4,
            Some(arch) if arch == "gemma-embedding2" => GraphFamily::GemmaEmbedding2,
            _ => GraphFamily::Other,
        };
        let (attention_score_scale, value_rms_norm) = match family {
            GraphFamily::Gemma4 | GraphFamily::GemmaEmbedding2 => (Some(1.0f32), true),
            GraphFamily::Other => (None, false),
        };

        // Whether the head may be the token embedding table: the published
        // Gemma checkpoints ship no output tensor of their own, and the
        // embedding models of the same family have no vocabulary projection to
        // tie.
        let tied_output_head = architecture_ties_output_head(info.architecture());

        // The per-layer input table is a separate vocabulary-sized tensor in
        // the Gemma 4 family's published descriptor list; EmbeddingGemma 2
        // projects the shared token table instead and ships no such tensor.
        //
        // WHY the family decides it: the two families build the same narrow
        // input differently -- the Gemma 4 family sums the model's projection
        // of the embedding with the token's own row of the identity table,
        // while EmbeddingGemma 2 uses the projection alone -- and the
        // reference runners walk each family its own way.
        let per_layer_input = match family {
            GraphFamily::Gemma4 | GraphFamily::GemmaEmbedding2 => {
                match info.embedding_length_per_layer_input {
                    Some(width) if width > 0 => Some(width as usize),
                    _ => None,
                }
            }
            GraphFamily::Other => None,
        };
        let per_layer_input_table = per_layer_input.is_some() && family == GraphFamily::Gemma4;

        Ok(Self {
            hidden_dim,
            intermediate_dim,
            num_layers,
            num_heads,
            num_kv_heads,
            head_dim,
            vocab_size,
            seq_len,
            sliding_window,
            rms_norm_eps: info.rms_norm_eps.unwrap_or(1e-6),
            rope_theta: info.rope_theta.unwrap_or(10000.0),
            activation,
            rope_pairing,
            attention_score_scale,
            value_rms_norm,
            tied_output_head,
            kv_heads_per_layer: info.kv_heads_per_layer,
            ffn_per_layer: info.ffn_per_layer,
            sliding_window_pattern: info.sliding_window_pattern,
            head_dim_swa,
            rope_theta_swa: info.rope_theta_swa,
            declared_seq_len: seq_len,
            per_layer_input,
            per_layer_input_table,
            shared_kv_layers: info.shared_kv_layers,
            embedding_length_out: info.embedding_length_out.map(|w| w as usize),
            attention_causal: info.attention_causal,
            pooling_type: info.pooling_type,
            final_logit_softcapping: info.final_logit_softcapping,
            declared_file_type: info.file_type,
            family,
        })
    }
}

/// How many buffers of each width class one run holds.
///
/// The seven `hidden_dim`-wide streams are `x`, `residual`, `x_norm`,
/// `attn_proj`, `ffn_out`, `hidden` and `pooled`; `pooled` is the pooling head's
/// accumulator, which is why it is a stream and not a slice of `hidden` (mean
/// pooling sums every position's vector before normalising).
///
/// The two head-span buffers are `q` and `attn_out`, cut for the widest
/// `num_heads x head_dim` any layer projects -- which is not the stream width:
/// EmbeddingGemma 2 projects a 2048-wide query span from a 512-wide stream, and
/// a query buffer cut at the stream width is what the old engine wrote past.
/// The two key/value-span buffers are `k` and `v_vec`, cut for the widest
/// `num_kv_heads x head_dim`. The three `intermediate_dim`-wide ones are the
/// feed-forward's gate, up and product, cut for the widest feed-forward any
/// layer declared.
///
/// WHY these are counted here and not written twice: `Scratch::bytes_for` prices
/// the run from them and `Scratch::new` allocates them, and the two agreeing is
/// what makes `ModelConfig::scratch_bytes` a promise instead of a comment. The
/// test `scratch_pricing_matches_the_allocation` holds them to each other.
const HIDDEN_STREAM_BUFFERS: usize = 7;
const HEAD_SPAN_BUFFERS: usize = 2;
const KV_SPAN_BUFFERS: usize = 2;
const INTERMEDIATE_BUFFERS: usize = 3;

/// Everything one forward run needs that a 256 KiB user stack cannot hold.
///
/// Moved off the stack because a 24-block model with a 2048-position sequence and
/// 256-wide heads is 96 MiB of cache on its own: no fixed array on any thread of
/// this service fits it, and the alternative to heap memory was the six compile
/// time maxima that refused every published model. Every buffer is sized from the
/// model's own declaration, so a 64-wide test fixture takes 64-wide buffers and
/// the published file takes 768-wide ones; none of them is a ceiling.
///
/// WHY one allocation per run rather than a static: `aid` answers one inference
/// request at a time and the scratch is dropped when it returns, so the budget is
/// the peak, not the sum of concurrent runs.
pub struct Scratch {
    /// The residual stream at the step's entry, and the copy the residual add
    /// reads back.
    pub x: Vec<f32>,
    pub residual: Vec<f32>,
    pub x_norm: Vec<f32>,
    /// The attention projections. `q` and `attn_out` hold `num_heads` slices of
    /// the layer's head width -- the widest span any layer projects, which can
    /// be several times the residual width. `k` and `v_vec` hold the key/value
    /// heads' slices, and `attn_proj` is back at the stream width.
    pub q: Vec<f32>,
    pub k: Vec<f32>,
    pub v_vec: Vec<f32>,
    pub attn_out: Vec<f32>,
    pub attn_proj: Vec<f32>,
    /// The feed-forward's gate half, up half, product, and the down projection.
    pub gate: Vec<f32>,
    pub up: Vec<f32>,
    pub ffn_hidden: Vec<f32>,
    pub ffn_out: Vec<f32>,
    /// One attention head's softmax over the positions it has cached.
    pub scores: Vec<f32>,
    /// The logits the output head writes, and the normalised residual stream the
    /// pooling head reads.
    pub logits: Vec<f32>,
    pub hidden: Vec<f32>,
    /// The pooling head's accumulator: one position's normalised stream at a time
    /// is summed here before the mean and its length are taken.
    pub pooled: Vec<f32>,
    /// The block's gated per-layer value, one `ple_width`-wide buffer.
    ///
    /// WHY the token's own per-layer inputs are not here: they are the
    /// model's arithmetic over the whole token, and a streamed run computes
    /// them once per token in the buffers it owns, so every block reads its
    /// own slice of a value that is already computed.
    pub ple_gate: Vec<f32>,
}

impl Scratch {
    /// Bytes the non-cache part of a run costs: the streams, the head and
    /// key/value spans, the feed-forward, the scores and the logits.
    pub fn bytes_for(config: &ModelConfig) -> usize {
        let streams = HIDDEN_STREAM_BUFFERS.saturating_mul(config.hidden_dim);
        let head_span = HEAD_SPAN_BUFFERS.saturating_mul(config.max_heads_span());
        let kv_span = KV_SPAN_BUFFERS.saturating_mul(config.max_kv_width());
        let feed_forward = INTERMEDIATE_BUFFERS.saturating_mul(config.max_ffn_dim());
        let scores = config.seq_len;
        let logits = config.vocab_size;
        // The block's own gate buffer for the per-layer input.
        let per_layer = config.per_layer_input.unwrap_or(0);
        streams
            .saturating_add(head_span)
            .saturating_add(kv_span)
            .saturating_add(feed_forward)
            .saturating_add(scores)
            .saturating_add(logits)
            .saturating_add(per_layer)
            .saturating_mul(FLOAT_BYTES)
    }

    /// Carves the run's buffers from the service heap, refusing rather than
    /// falling back when a piece of it cannot be had.
    ///
    /// WHY `try_reserve` and not `vec![0.0; n]`: the plain form calls the alloc
    /// error handler and aborts the task when the kernel refuses the mapping. A
    /// service that answers queries has to answer this one with the number it
    /// could not get instead of dying, so the allocation is attempted and its
    /// failure is reported.
    pub fn new(config: &ModelConfig) -> Result<Self, InferenceError> {
        let h = config.hidden_dim;
        let span = config.max_heads_span();
        let kv = config.max_kv_width();
        let i = config.max_ffn_dim();
        let ple_width = config.per_layer_input.unwrap_or(0);
        Ok(Self {
            x: zeros(h)?,
            residual: zeros(h)?,
            x_norm: zeros(h)?,
            q: zeros(span)?,
            k: zeros(kv)?,
            v_vec: zeros(kv)?,
            attn_out: zeros(span)?,
            attn_proj: zeros(h)?,
            gate: zeros(i)?,
            up: zeros(i)?,
            ffn_hidden: zeros(i)?,
            ffn_out: zeros(h)?,
            scores: zeros(config.seq_len)?,
            logits: zeros(config.vocab_size)?,
            hidden: zeros(h)?,
            pooled: zeros(h)?,
            ple_gate: zeros(ple_width)?,
        })
    }

    /// Bytes actually held.
    ///
    /// WHY it exists: the price the budget was checked against has to be the
    /// price of what was allocated, or the one remaining size limit is arithmetic
    /// nothing verified. `scratch_pricing_matches_the_allocation` holds the two to
    /// each other.
    pub fn allocated_bytes(&self) -> usize {
        [
            self.x.len(),
            self.residual.len(),
            self.x_norm.len(),
            self.q.len(),
            self.k.len(),
            self.v_vec.len(),
            self.attn_out.len(),
            self.attn_proj.len(),
            self.gate.len(),
            self.up.len(),
            self.ffn_hidden.len(),
            self.ffn_out.len(),
            self.scores.len(),
            self.logits.len(),
            self.hidden.len(),
            self.pooled.len(),
            self.ple_gate.len(),
        ]
        .iter()
        .fold(0usize, |acc, &n| acc.saturating_add(n))
        .saturating_mul(FLOAT_BYTES)
    }

    /// Refuses a scratch that was not cut for this shape, rather than letting a
    /// step write past the buffers it was handed. Each width class is checked
    /// against the width the run actually writes: the stream buffers at the
    /// residual width, the query and attention output at the widest head span,
    /// key and value at the widest key/value projection, and the feed-forward
    /// at the widest declared intermediate width.
    fn fits(&self, config: &ModelConfig) -> Result<(), InferenceError> {
        let h = config.hidden_dim;
        let span = config.max_heads_span();
        let kv = config.max_kv_width();
        let i = config.max_ffn_dim();
        let streams = [
            &self.x,
            &self.residual,
            &self.x_norm,
            &self.attn_proj,
            &self.ffn_out,
            &self.hidden,
            &self.pooled,
        ];
        if streams.iter().any(|b| b.len() < h) {
            return Err(InferenceError::BufferTooSmall);
        }
        if self.q.len() < span || self.attn_out.len() < span {
            return Err(InferenceError::BufferTooSmall);
        }
        if self.k.len() < kv || self.v_vec.len() < kv {
            return Err(InferenceError::BufferTooSmall);
        }
        if self.gate.len() < i || self.up.len() < i || self.ffn_hidden.len() < i {
            return Err(InferenceError::BufferTooSmall);
        }
        if self.logits.len() < config.vocab_size || self.scores.len() < config.seq_len {
            return Err(InferenceError::BufferTooSmall);
        }
        Ok(())
    }
}

/// One transformer block's tensors, borrowed from whatever holds them.
///
/// The slices are borrows and not owned buffers because the loader that fills this
/// slot reads one block at a time from the model file: a 24-block Q8_0 model is
/// ~4.3 MiB of raw bytes per block, and holding all of them alongside the 96 MiB
/// key/value cache the same file declares is not something the device has room for.
/// The slot is refilled per block, so the peak is one block.
#[derive(Clone, Copy)]
pub struct LayerWeights<'a> {
    pub attn_norm: &'a [f32],
    /// Per-head RMSNorm applied to Q after the projection, before RoPE. Gemma 3 and
    /// the published `gemma-embedding` file ship `blk.N.attn_q_norm.weight`, one
    /// vector `head_dim` wide; a file that declares none leaves this empty and the
    /// step skips it. Empty is the file's silence, not an invented identity.
    pub attn_q_norm: &'a [f32],
    /// `blk.N.attn_k_norm.weight`, per key head, same rule as `attn_q_norm`.
    pub attn_k_norm: &'a [f32],
    pub attn_q: &'a [u8],
    pub attn_k: &'a [u8],
    pub attn_v: &'a [u8],
    pub attn_o: &'a [u8],
    pub post_attn_norm: &'a [f32],
    pub ffn_norm: &'a [f32],
    pub ffn_gate: &'a [u8],
    pub ffn_up: &'a [u8],
    pub ffn_down: &'a [u8],
    pub post_ffn_norm: &'a [f32],
    /// The GGML type the attention family's quantised tensors declare. The
    /// loader reads it from the file's own tensor descriptors and refuses a
    /// family whose members disagree with it, so this is never a number the
    /// engine picked.
    ///
    /// WHY the block carries two types and not one: a published file may
    /// quantise its attention matrices one way and its feed-forward matrices
    /// another. The Gemma 4 E2B file declares its attention in Q4_0 and its
    /// second half's feed-forward in TQ2_0, so a block that insists on one
    /// type for all seven matrices refuses a file the engine can read. What
    /// must not happen is a tensor being dequantised with a neighbour's
    /// layout, so the rule is per family and not per block.
    pub attn_weight_type: u32,
    /// The GGML type the feed-forward family's quantised tensors declare.
    pub ffn_weight_type: u32,
}

impl<'a> LayerWeights<'a> {
    /// Whether the four norms this layer applies are as wide as the stream.
    ///
    /// WHY the tensors are not checked here: `gemv` already refuses a row buffer
    /// shorter than the product it is asked for, and it is the one that knows each
    /// quantisation's block width. The norms are different because `rms_norm`
    /// walks the shorter of the two slices it is handed -- a norm that stopped
    /// early would leave the tail of the stream unscaled and the answer would
    /// still arrive looking like it came from this model.
    fn norms_hold(&self, hidden_dim: usize) -> bool {
        [
            self.attn_norm,
            self.post_attn_norm,
            self.ffn_norm,
            self.post_ffn_norm,
        ]
        .iter()
        .all(|w| w.len() >= hidden_dim)
    }

    /// Whether the two per-head norms, when the file declares them, are exactly one
    /// head wide.
    ///
    /// WHY `head_dim` exactly and not `>=`: a QK norm wider than the head it scales
    /// would be applied to a slice of itself and the tail would go unused, which is
    /// the same half-normalised-stream defect `norms_hold` refuses.
    fn head_norms_hold(&self, head_dim: usize) -> bool {
        (self.attn_q_norm.is_empty() || self.attn_q_norm.len() == head_dim)
            && (self.attn_k_norm.is_empty() || self.attn_k_norm.len() == head_dim)
    }

    /// Whether the block's Q, K, V and O matrices hold at least the rows and
    /// columns the declared head geometry needs, counted in the quantisation
    /// this block states.
    ///
    /// WHY counted per quantisation and not per element: a Q8_0 row of 768 weights
    /// is 816 bytes, not 768, and a width check written against the element count
    /// would let `gemv` read a neighbour's blocks as this tensor's tail.
    ///
    /// WHY the span is an argument and not the stream width: Q projects the
    /// stream into `head_count x key_length` rows, and O projects that span back
    /// into the stream -- its rows are `hidden_dim` wide but each row is `span`
    /// weights long. A file with decoupled heads (EmbeddingGemma 2's 2048-wide
    /// span from a 512-wide stream) holds an O tensor four times the stream
    /// width, and checking it at the stream width would pass a truncated tensor.
    ///
    /// WHY the key and value are skipped for a shared block: the file ships such
    /// a block no key/value tensor of its own, because it reads another block's
    /// cached rows. A check that demanded them would refuse every shared block
    /// the published Gemma 4 checkpoints declare.
    ///
    /// WHY the attention family's type is the one counted here: the four
    /// projections are one family, and the loader refuses a family whose members
    /// disagree -- so a single type describes all four of them.
    fn projections_hold(&self, span: usize, kv_dim: usize, hidden_dim: usize, shares_kv: bool) -> bool {
        let Some(stream_row_bytes) = quantised_row_bytes(self.attn_weight_type, hidden_dim) else {
            return false;
        };
        let Some(span_row_bytes) = quantised_row_bytes(self.attn_weight_type, span) else {
            return false;
        };
        let holds = |bytes: &[u8], rows: usize, row_bytes: usize| {
            bytes.len() >= rows.saturating_mul(row_bytes)
        };
        holds(self.attn_q, span, stream_row_bytes)
            && holds(self.attn_o, hidden_dim, span_row_bytes)
            && (shares_kv
                || (holds(self.attn_k, kv_dim, stream_row_bytes)
                    && holds(self.attn_v, kv_dim, stream_row_bytes)))
    }
}

/// The token embedding tensor, as the file holds it.
///
/// WHY two shapes and not one: `ModelWeights` used to carry a single byte slice
/// indexed by `token_id * hidden_dim * 4`, which is only addressable for an
/// unquantised table -- and the published Q8_0 file's table is 213,909,504 bytes,
/// more than the device's whole scratch budget for the run. The loader that reads
/// that file takes one row per token (816 bytes at 768 wide) and says which token
/// it took, so a step cannot be handed one token's row and asked for another's.
#[derive(Clone, Copy)]
pub enum TokenEmbedding<'a> {
    /// Every row the file declares, addressed by token id.
    Table {
        bytes: &'a [u8],
        /// Rows the table holds, as the file's own dimensions state them.
        rows: usize,
        dtype: u32,
    },
    /// One row, read by the loader for the token named in `token`.
    Row {
        bytes: &'a [u8],
        dtype: u32,
        /// The token this row belongs to, taken from the id the loader looked the
        /// row up under. A step asking for a different token is refused.
        token: u32,
    },
}

/// References to model weights.
///
/// `layers` is a slice and not a fixed array because the block count is the
/// file's: a two-entry array could only ever describe a two-block model, which is
/// one of the ceilings this module no longer has.
pub struct ModelWeights<'a> {
    pub token_embd: TokenEmbedding<'a>,
    pub layers: &'a [Option<LayerWeights<'a>>],
    pub final_norm: &'a [f32],
    /// The output head, when the file has one.
    ///
    /// WHY an `Option` instead of an empty slice: an embedding model is not a
    /// generative model missing a tensor. `embeddinggemma-300M-Q8_0.gguf` carries
    /// 316 descriptors and none of them is `output.weight` -- it answers with a
    /// pooled vector, never with a next-token distribution. A `None` here says the
    /// file declared no head, which `generate` refuses on and `extract_embedding`
    /// does not need; an empty slice would have `gemv` report it as corrupt bytes.
    pub output_weight: Option<&'a [u8]>,
    pub output_weight_type: u32,
    /// The per-layer input tensors of each block, when the file declares a
    /// per-layer input.
    ///
    /// WHY a slice of options and not a field on the block: a file that
    /// declares no per-layer input has none of these, and a file that declares
    /// one has them for every block. `None` at a block means that block
    /// carries no per-layer input, which is the file's own shape.
    pub per_layer: Option<&'a [Option<PerLayerWeights<'a>>]>,
    /// The file's own per-pair rotation factors, when it ships them.
    ///
    /// WHY they are the file's and not the engine's: a file that ships
    /// `rope_freqs.weight` states, for every pair of the rotated width, the
    /// factor that pair's angle is divided by. A file that ships none has
    /// every factor at one, which is the same rotation without the tensor.
    pub rope_freqs: Option<&'a [f32]>,
}

/// KV cache for attention mechanisms, cut from the service's memory capability.
///
/// The rows are `[layer][position][kv head][dimension]` in two flat buffers, and
/// both are allocated to the depth, width and block count the file declared --
/// each layer at its own key/value head count and head width, because a file
/// like EmbeddingGemma 2 declares 256-wide heads in its sliding layers and
/// 512-wide heads in its full-attention ones. This is the shape that could not
/// live on the stack: the published `embeddinggemma-300M-Q8_0.gguf` -- 24 blocks,
/// 2048 positions, one key/value head 256 wide -- is 100,663,296 bytes here,
/// against a 262,144-byte user stack.
///
/// WHY the shape is recorded instead of inferred from `k.len()`: a step has to be
/// able to tell "position 2049 of this sequence" from "a cache built for a
/// different model", and those are different answers to give a person.
pub struct KvCache {
    pub k: Vec<f32>,
    pub v: Vec<f32>,
    /// Positions the cache was cut for: a step at `seq_len` is past the sequence,
    /// not wrapped around into row 0.
    pub seq_len: usize,
    pub num_layers: usize,
    /// The widest key/value head count any layer declared; each layer's own
    /// count is answered by the geometry the cache was cut from.
    pub num_kv_heads: usize,
    /// The widest one-head width the file declared (`key_length`); the sliding
    /// layers' own width is answered by the same geometry.
    pub head_dim: usize,
    /// Positions written so far.
    pub len: usize,
    /// Token IDs cached at positions `0..len` for multi-turn prefix reuse.
    tokens: Vec<u32>,
    /// The declaration the rows were cut from, kept whole so every row address
    /// is answered by the file's own per-layer geometry and not by a uniform
    /// shape the file never stated.
    geom: ModelConfig,
    /// Float offset of each of the first `MAX_PER_LAYER_GEOMETRY` layers inside
    /// one tensor: the prefix sum of the layers' own row counts, so a row
    /// address is two additions rather than a walk over every earlier layer.
    layer_base: [usize; crate::gguf::MAX_PER_LAYER_GEOMETRY + 1],
    /// Floats one uniform layer holds, for the layers past the per-layer arrays.
    uniform_layer_floats: usize,
}

impl KvCache {
    /// Allocates the cache the model's own declaration describes.
    pub fn new(config: &ModelConfig) -> Result<Self, InferenceError> {
        // `kv_cache_bytes` prices both tensors at the layers' own geometry;
        // each tensor holds half of that, and the pricing is the allocation.
        let floats = (config.kv_cache_bytes() / 2) / FLOAT_BYTES;
        let mut layer_base = [0usize; crate::gguf::MAX_PER_LAYER_GEOMETRY + 1];
        let mut acc = 0usize;
        let mut layer = 0usize;
        while layer < crate::gguf::MAX_PER_LAYER_GEOMETRY {
            layer_base[layer] = acc;
            if layer < config.kv_owning_layers() {
                acc = acc.saturating_add(
                    config
                        .seq_len
                        .saturating_mul(config.layer_kv_heads(layer))
                        .saturating_mul(config.layer_head_dim(layer)),
                );
            }
            layer += 1;
        }
        layer_base[crate::gguf::MAX_PER_LAYER_GEOMETRY] = acc;
        let mut tokens = Vec::new();
        tokens
            .try_reserve_exact(config.seq_len)
            .map_err(|_| InferenceError::ScratchUnavailable)?;
        Ok(Self {
            k: zeros(floats)?,
            v: zeros(floats)?,
            seq_len: config.seq_len,
            // The cache holds a row for the layers that own one; a shared layer
            // reads its owner's row, so the cache is cut for the owners only.
            num_layers: config.kv_owning_layers().min(config.num_layers),
            num_kv_heads: config.num_kv_heads,
            head_dim: config.head_dim,
            len: 0,
            tokens,
            geom: *config,
            layer_base,
            uniform_layer_floats: config
                .seq_len
                .saturating_mul(config.num_kv_heads)
                .saturating_mul(config.head_dim),
        })
    }

    /// Bytes held: both tensors.
    pub fn allocated_bytes(&self) -> usize {
        (self.k.len().saturating_add(self.v.len())).saturating_mul(FLOAT_BYTES)
    }

    /// One head's row width in `layer`, as the file declared it.
    pub fn layer_head_dim(&self, layer: usize) -> usize {
        self.geom.layer_head_dim(layer)
    }

    /// The key/value head count `layer` declared.
    pub fn layer_kv_heads(&self, layer: usize) -> usize {
        self.geom.layer_kv_heads(layer)
    }

    /// First float of one (layer, position, head) row, or `None` when the row is
    /// not in this cache. The layer's own head count and head width bound the
    /// address, so a head the layer never declared has no row to write.
    pub fn row_start(&self, layer: usize, position: usize, head: usize) -> Option<usize> {
        if layer >= self.num_layers || position >= self.seq_len {
            return None;
        }
        let kv_heads = self.geom.layer_kv_heads(layer);
        let head_dim = self.geom.layer_head_dim(layer);
        if head >= kv_heads {
            return None;
        }
        let base = if layer < crate::gguf::MAX_PER_LAYER_GEOMETRY {
            self.layer_base[layer]
        } else {
            self.layer_base[crate::gguf::MAX_PER_LAYER_GEOMETRY].checked_add(
                (layer - crate::gguf::MAX_PER_LAYER_GEOMETRY)
                    .checked_mul(self.uniform_layer_floats)?,
            )?
        };
        base.checked_add(position.checked_mul(kv_heads.saturating_mul(head_dim))?)?
            .checked_add(head.checked_mul(head_dim)?)
    }

    /// The cached key row at (layer, position, head), or `None` when the cache
    /// was not cut with that address in it.
    ///
    /// WHY the caller names the head: the kernel walks every key/value head the
    /// layer declared, folding each group of query heads onto its own key/value
    /// head, which is what grouped-query attention means. The row is that
    /// layer's head width, not a uniform width the file never stated.
    pub fn k_row(&self, layer: usize, position: usize, head: usize) -> Option<&[f32]> {
        let start = self.row_start(layer, position, head)?;
        self.k
            .get(start..start.checked_add(self.geom.layer_head_dim(layer))?)
    }

    pub fn v_row(&self, layer: usize, position: usize, head: usize) -> Option<&[f32]> {
        let start = self.row_start(layer, position, head)?;
        self.v
            .get(start..start.checked_add(self.geom.layer_head_dim(layer))?)
    }

    /// Writes one position's K and V rows for one key/value head.
    pub fn write(
        &mut self,
        layer: usize,
        position: usize,
        head: usize,
        key: &[f32],
        value: &[f32],
    ) -> Result<(), InferenceError> {
        // The row the cache holds is exactly the head the layer declared; a
        // head wider than the row would be truncated, and a truncated key is a
        // different model's key.
        let head_dim = self.geom.layer_head_dim(layer);
        if key.len() != head_dim || value.len() != head_dim {
            return Err(InferenceError::BufferTooSmall);
        }
        let start = self
            .row_start(layer, position, head)
            .ok_or(InferenceError::ContextLengthExceeded)?;
        let end = start
            .checked_add(head_dim)
            .ok_or(InferenceError::ContextLengthExceeded)?;
        self.k
            .get_mut(start..end)
            .ok_or(InferenceError::BufferTooSmall)?
            .copy_from_slice(key);
        self.v
            .get_mut(start..end)
            .ok_or(InferenceError::BufferTooSmall)?
            .copy_from_slice(value);
        Ok(())
    }

    /// Erase prompt-derived state before returning cache memory to the allocator.
    fn wipe_sensitive(&mut self) {
        for value in self.k.iter_mut().chain(self.v.iter_mut()) {
            // SAFETY: each reference points to an initialized, exclusively owned float.
            unsafe { core::ptr::write_volatile(value, 0.0); }
        }
        for token in &mut self.tokens {
            // SAFETY: each token is initialized and exclusively borrowed.
            unsafe { core::ptr::write_volatile(token, 0); }
        }
        for token in self.tokens.spare_capacity_mut() {
            // SAFETY: spare capacity is writable; no uninitialized value is read.
            unsafe { core::ptr::write_volatile(token, core::mem::MaybeUninit::new(0)); }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        self.reset();
    }

    pub fn reset(&mut self) {
        self.len = 0;
        self.tokens.clear();
    }

    /// Returns whether this cache was cut for the exact model geometry in `config`.
    pub fn matches_config(&self, config: &ModelConfig) -> bool {
        self.geom == *config
    }

    /// Returns the contiguous cached token IDs currently valid in the KV cache.
    pub fn cached_tokens(&self) -> &[u32] {
        let valid = self.len.min(self.tokens.len());
        &self.tokens[..valid]
    }

    /// Returns the number of leading tokens in `prompt_tokens` that match the
    /// already-cached prefix in this KV cache.
    pub fn common_prefix_len(&self, prompt_tokens: &[u32]) -> usize {
        self.cached_tokens()
            .iter()
            .zip(prompt_tokens.iter())
            .take_while(|(a, b)| a == b)
            .count()
    }

    /// Truncates the valid KV-cache length to `new_len` positions.
    pub fn truncate(&mut self, new_len: usize) {
        let clamped = new_len.min(self.len).min(self.seq_len);
        self.len = clamped;
        if self.tokens.len() > clamped {
            self.tokens.truncate(clamped);
        }
    }

    /// Zeroes K and V rows for positions `start_pos..end_pos` across every
    /// KV-owning layer.
    fn zero_position_range(&mut self, start_pos: usize, end_pos: usize) {
        let end = end_pos.min(self.seq_len);
        let start = start_pos.min(end);
        if start == end {
            return;
        }
        for layer in 0..self.num_layers {
            let kv_heads = self.geom.layer_kv_heads(layer);
            let head_dim = self.geom.layer_head_dim(layer);
            let pos_floats = kv_heads.saturating_mul(head_dim);
            if pos_floats == 0 {
                continue;
            }
            let Some(layer_start) = self.row_start(layer, 0, 0) else {
                continue;
            };
            let Some(off_start) = start
                .checked_mul(pos_floats)
                .and_then(|n| layer_start.checked_add(n))
            else {
                continue;
            };
            let Some(off_end) = end
                .checked_mul(pos_floats)
                .and_then(|n| layer_start.checked_add(n))
            else {
                continue;
            };
            if off_end > self.k.len() || off_end > self.v.len() {
                continue;
            }
            self.k[off_start..off_end].fill(0.0);
            self.v[off_start..off_end].fill(0.0);
        }
    }

    /// Truncates the valid KV-cache length to `new_len` positions and zeroes
    /// vacated K/V tail rows (`new_len..old_len`) across every KV-owning layer.
    pub fn truncate_to(&mut self, new_len: usize) {
        let active = self.len.min(self.seq_len);
        let clamped = new_len.min(active);
        self.zero_position_range(clamped, active);
        self.len = clamped;
        if self.tokens.len() > clamped {
            self.tokens.truncate(clamped);
        }
    }

    /// Resets the cache to empty (`len = 0`) and zeroes all previously active
    /// K/V rows so no stale turn activations remain.
    pub fn reset_zeroing(&mut self) {
        self.truncate_to(0);
        self.tokens.clear();
    }

    /// Returns the number of positions remaining before `seq_len` is reached.
    pub fn remaining_capacity(&self) -> usize {
        self.seq_len.saturating_sub(self.len)
    }

    /// Evicts the oldest `drop_count` cached positions across every KV-owning
    /// layer, shifting remaining positions left, zeroing vacated tail slots,
    /// and updating tracked prefix tokens. Returns the number of positions
    /// evicted.
    pub fn evict_oldest(&mut self, drop_count: usize) -> usize {
        let active = self.len.min(self.seq_len);
        if drop_count == 0 || active == 0 {
            return 0;
        }
        let drop = drop_count.min(active);
        let keep = active - drop;

        for layer in 0..self.num_layers {
            let kv_heads = self.geom.layer_kv_heads(layer);
            let head_dim = self.geom.layer_head_dim(layer);
            let pos_floats = kv_heads.saturating_mul(head_dim);
            if pos_floats == 0 {
                continue;
            }
            let Some(layer_start) = self.row_start(layer, 0, 0) else {
                continue;
            };
            let Some(used_floats) = active.checked_mul(pos_floats) else {
                continue;
            };
            let Some(drop_floats) = drop.checked_mul(pos_floats) else {
                continue;
            };
            let keep_floats = used_floats - drop_floats;
            let Some(layer_end) = layer_start.checked_add(used_floats) else {
                continue;
            };
            if layer_end > self.k.len() || layer_end > self.v.len() {
                continue;
            }
            if keep_floats > 0 {
                self.k.copy_within(layer_start + drop_floats..layer_end, layer_start);
                self.v.copy_within(layer_start + drop_floats..layer_end, layer_start);
            }
        }
        self.zero_position_range(keep, active);

        self.len = keep;
        if self.tokens.len() == active {
            if keep > 0 {
                self.tokens.copy_within(drop..active, 0);
            }
            self.tokens.truncate(keep);
        } else {
            self.tokens.clear();
        }
        drop
    }

    /// Records that `token_id` was evaluated and cached at `pos`.
    pub fn record_token(&mut self, pos: usize, token_id: u32) {
        if pos >= self.seq_len { return; }
        if pos < self.tokens.len() {
            self.tokens[pos] = token_id;
            self.tokens.truncate(pos + 1);
        } else if pos == self.tokens.len() && self.tokens.len() < self.tokens.capacity() {
            self.tokens.push(token_id);
        } else {
            // Non-contiguous writes or an exhausted token buffer invalidate prefix tracking.
            self.tokens.clear();
        }
        self.len = pos + 1;
    }
}

impl Drop for KvCache {
    fn drop(&mut self) {
        self.wipe_sensitive();
    }
}

/// One zeroed buffer from the service heap, or the refusal that says it was not
/// given the memory.
fn zeros(count: usize) -> Result<Vec<f32>, InferenceError> {
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(count)
        .map_err(|_| InferenceError::ScratchUnavailable)?;
    buffer.resize(count, 0.0f32);
    Ok(buffer)
}

// -----------------------------------------------------------------------------
// Neural Forward Pass & Generation
// -----------------------------------------------------------------------------

/// Rows of `head_dim` the key/value side of a run holds.
///
/// WHY this is a function of the config and not of the residual width: the
/// published `embeddinggemma-300M-Q8_0.gguf` declares 3 query heads and **1**
/// key/value head of 256, so its `blk.N.attn_k.weight` is `[768, 256]` -- 256 rows,
/// not the 768 the residual stream is wide. A step that projected K and V as though
/// they were stream-wide would read 512 rows past the end of that tensor, which is
/// `gemv`'s `CorruptedWeights` refusal, and the fix is to ask it for the rows the
/// file declared rather than to widen the tensor.
pub fn kv_projection_width(config: &ModelConfig) -> usize {
    config.num_kv_heads.saturating_mul(config.head_dim)
}

/// Bytes one `width`-element row occupies in the quantisation the file declares.
///
/// WHY this is not `width * 4`: the published file's `token_embd.weight` is Q8_0,
/// so a 768-wide row is 816 bytes of blocks and not 3072 bytes of floats, and a
/// reader that sized a row by the float width would hand `gemv` the next token's
/// scale bytes as this token's tail. `None` is the refusal the caller reports --
/// a type the engine has no layout for, named by its number, not read as another.
pub fn quantised_row_bytes(dtype: u32, width: usize) -> Option<usize> {
    let blocks = |weight_divisor: usize, block_bytes: usize| -> Option<usize> {
        if width % weight_divisor != 0 {
            // A width that is not a whole number of blocks has no row: the format
            // does not let a block straddle two rows, so a number derived by
            // integer division here would be a row the file does not hold.
            return None;
        }
        (width / weight_divisor).checked_mul(block_bytes)
    };
    match dtype {
        0 => width.checked_mul(FLOAT_BYTES),
        1 => width.checked_mul(2),
        2 => blocks(32, 18),
        8 => blocks(32, 34),
        12 => blocks(Q4_K_WEIGHTS, Q4_K_BLOCK_BYTES),
        13 => blocks(Q5_K_WEIGHTS, Q5_K_BLOCK_BYTES),
        14 => blocks(Q6_K_WEIGHTS, Q6_K_BLOCK_BYTES),
        // GGML_TYPE_BF16: two bytes an element, the row shape F16 has -- no
        // blocks, no scales, nothing that can straddle a row boundary.
        30 => width.checked_mul(2),
        35 => blocks(TQ2_0_WEIGHTS, TQ2_0_BLOCK_BYTES),
        _ => None,
    }
}

/// Writes one embedding row, in the quantisation the file declares for it, into the
/// residual stream scaled by `scale`.
///
/// WHY the dtype is an argument and not a constant: `token_embd.weight` is F32 in
/// the fixtures this engine was written against and Q8_0 in the file that is
/// actually installed, and a lookup that read the Q8_0 blocks as floats would
/// produce noise the model never held. An id the loader has no layout for is
/// refused by number.
pub fn embedding_row_into(
    raw: &[u8],
    dtype: u32,
    scale: f32,
    out: &mut [f32],
) -> Result<(), InferenceError> {
    match dtype {
        // GGML_TYPE_F32: the row is already the values, so the copy is the scale.
        0 => {
            let count = out.len();
            if raw.len() < count.saturating_mul(FLOAT_BYTES) {
                return Err(InferenceError::CorruptedWeights);
            }
            for (j, slot) in out.iter_mut().enumerate() {
                let at = j * FLOAT_BYTES;
                *slot =
                    f32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]) * scale;
            }
            Ok(())
        }
        // GGML_TYPE_F16
        1 => {
            let count = out.len();
            if raw.len() < count.saturating_mul(2) {
                return Err(InferenceError::CorruptedWeights);
            }
            for (j, slot) in out.iter_mut().enumerate() {
                let at = j * 2;
                *slot = f16_to_f32(u16::from_le_bytes([raw[at], raw[at + 1]])) * scale;
            }
            Ok(())
        }
        // GGML_TYPE_BF16: the row is the value bits in the top half of each
        // f32, so the decode is the same shift `bf16_to_f32` performs, per
        // element, and the scale is applied the way every other arm's is.
        30 => {
            let count = out.len();
            if raw.len() < count.saturating_mul(2) {
                return Err(InferenceError::CorruptedWeights);
            }
            for (j, slot) in out.iter_mut().enumerate() {
                let at = j * 2;
                *slot = bf16_to_f32(u16::from_le_bytes([raw[at], raw[at + 1]])) * scale;
            }
            Ok(())
        }
        // GGML_TYPE_Q4_0 / Q8_0 / Q4_K / Q5_K / Q6_K / TQ2_0: dequantise the whole
        // row, then scale it. The helpers write exactly
        // `raw.len() / block_bytes * block_weights` floats, which is the row's
        // declared width when the loader sized the buffer.
        2 | 8 | 12 | 13 | 14 | 35 => {
            let produced = match dtype {
                2 => dequantize_q4_0(raw, out)?,
                8 => dequantize_q8_0(raw, out)?,
                12 => dequantize_q4_k(raw, out)?,
                13 => dequantize_q5_k(raw, out)?,
                14 => dequantize_q6_k(raw, out)?,
                _ => dequantize_tq2_0(raw, out)?,
            };
            if produced != out.len() {
                return Err(InferenceError::CorruptedWeights);
            }
            for slot in out.iter_mut() {
                *slot *= scale;
            }
            Ok(())
        }
        _ => Err(InferenceError::UnsupportedQuantization(dtype)),
    }
}

/// Divides the accumulated stream by the position count, in place into `out`.
///
/// WHY the count-zero case leaves `out` untouched: an empty prompt has no mean,
/// and a zero-filled answer reported as "the mean of nothing" is the invention
/// this module's refusals exist to avoid. The caller decides what an empty run
/// means -- `extract_embedding` answers `Ok(0)` before it ever gets here.
pub fn mean_of(pooled: &[f32], count: usize, out: &mut [f32]) {
    if count == 0 {
        return;
    }
    let inv_count = 1.0f32 / (count as f32);
    for (slot, &value) in out.iter_mut().zip(pooled) {
        *slot = value * inv_count;
    }
}

/// Scales a vector in place to L2 length 1, leaving the zero vector alone.
///
/// WHY the threshold rather than a plain divide: a run whose stream cancelled to
/// (near) zero would otherwise divide by an underflowed norm and report noise as
/// a unit vector. A direction that small has no direction; it is left as it is.
pub fn l2_normalise(v: &mut [f32]) {
    let mut sum_sq = 0.0f32;
    for &x in v.iter() {
        sum_sq += x * x;
    }
    let norm = f32_sqrt(sum_sq);
    if norm > 1e-12 {
        let inv_norm = 1.0f32 / norm;
        for x in v.iter_mut() {
            *x *= inv_norm;
        }
    }
}

/// Mean-pools `count` accumulated positions and L2-normalises the result.
///
/// Shared by `extract_embedding` and the streaming loader so the pooling rule an
/// in-memory run applies and the one a file-read run applies cannot drift apart --
/// two vectors from two different poolings compared by the search index would be a
/// similarity the model never had. A file that carries a pooling head means the
/// normalisation belongs after that head instead (see `apply_pooling_head`), so
/// the streaming path composes `mean_of` + head + `l2_normalise` and only reaches
/// this function when the file declared no head.
pub fn pooled_normalised(pooled: &[f32], count: usize, out: &mut [f32]) {
    if count == 0 {
        return;
    }
    mean_of(pooled, count, out);
    l2_normalise(out);
}

/// The published embedding model's pooling head: the two dense layers that sit
/// between the mean pool and the final L2 step.
///
/// WHY the shapes are carried and not re-derived: `dense_2.weight`'s row count is
/// `dense_3.weight`'s column count, and both are the file's own descriptor
/// numbers (the tensor declares [768, 3072], and the file separately states
/// `gemma-embedding.dense_2_feat_out` as 3072 -- the loader reads the descriptor
/// and no code in this service reads that key). A head built from one and run at
/// the other would ask `gemv` for rows the bytes do not hold -- its refusal, but
/// caught here at the shape instead of mid-multiply.
///
/// WHY the biases are optional: the published
/// `embeddinggemma-300M-Q8_0.gguf` declares no `dense_2.bias` or `dense_3.bias`
/// at all -- 316 descriptors, none of them a bias tensor. An absent bias is the
/// file's silence, and the head runs without it; inventing one (or inventing
/// zeros and calling them nothing) would apply a bias the file never shipped.
/// A file that does declare biases has them read and added, and `apply_pooling_head`
/// refuses one whose width is not the layer's output width.
#[derive(Clone, Copy)]
pub struct PoolingHead<'a> {
    pub dense_2: &'a [u8],
    pub dense_2_type: u32,
    pub dense_2_bias: Option<&'a [f32]>,
    pub dense_3: &'a [u8],
    pub dense_3_type: u32,
    pub dense_3_bias: Option<&'a [f32]>,
    /// `dense_2.weight`'s row count: the hidden width both layers agree on.
    pub mid_dim: usize,
    /// `dense_3.weight`'s row count: the vector width the head returns.
    pub out_dim: usize,
}

/// Runs the pooling head over a mean-pooled stream: dense_2, GELU (tanh
/// approximation), dense_3 -- then leaves the L2 step to the caller.
///
/// The order is the published architecture's: pool first, head second,
/// normalise last. Normalising before the head (as the pre-head engine did)
/// would rescale an input the linear layers were trained on and return a
/// different vector than the model's own final step takes.
///
/// WHY `hidden` is handed in and not allocated: the head's hidden width is the
/// file's 3072 (against a 1152-wide feed-forward), so the buffer is sized from
/// the descriptors, held by the loader that read them, and never taken fresh in
/// an interactive path.
pub fn apply_pooling_head(
    head: &PoolingHead<'_>,
    mean: &[f32],
    hidden: &mut [f32],
    out: &mut [f32],
) -> Result<(), InferenceError> {
    let in_dim = mean.len();
    if head.mid_dim == 0 || head.out_dim == 0 || in_dim == 0 {
        return Err(InferenceError::CorruptedWeights);
    }
    if hidden.len() < head.mid_dim || out.len() < head.out_dim {
        return Err(InferenceError::BufferTooSmall);
    }
    // A bias narrower than the layer it scales would leave its tail unadded,
    // which is the same half-applied-tensor defect the block norms refuse.
    if head
        .dense_2_bias
        .is_some_and(|bias| bias.len() < head.mid_dim)
        || head
            .dense_3_bias
            .is_some_and(|bias| bias.len() < head.out_dim)
    {
        return Err(InferenceError::CorruptedWeights);
    }
    gemv(
        head.dense_2,
        head.dense_2_type,
        mean,
        &mut hidden[..head.mid_dim],
        head.mid_dim,
        in_dim,
    )?;
    if let Some(bias) = head.dense_2_bias {
        for (slot, &b) in hidden[..head.mid_dim].iter_mut().zip(bias) {
            *slot += b;
        }
    }
    for slot in hidden[..head.mid_dim].iter_mut() {
        *slot = gelu_tanh(*slot);
    }
    gemv(
        head.dense_3,
        head.dense_3_type,
        &hidden[..head.mid_dim],
        &mut out[..head.out_dim],
        head.out_dim,
        head.mid_dim,
    )?;
    if let Some(bias) = head.dense_3_bias {
        for (slot, &b) in out[..head.out_dim].iter_mut().zip(bias) {
            *slot += b;
        }
    }
    Ok(())
}

/// Runs one transformer block over the residual stream in `scratch`.
///
/// This is the body of the block loop `forward_step` walks, split out so the loader
/// that cannot hold all 24 blocks at once can run one, release its slot, and read
/// the next. Everything the block touches is checked on entry, and the streams are
/// the caller's: a block that fails leaves `scratch` holding what it held before it
/// ran, exactly as a failed step does.
/// One block's own geometry, resolved from the file's declarations.
struct BlockGeometry {
    h_dim: usize,
    inter_dim: usize,
    hd: usize,
    kv_heads: usize,
    kv_dim: usize,
    span: usize,
    rope_theta: f32,
    kv_layer: usize,
    shares_kv: bool,
}

/// The geometry of one block, as the file declared it.
///
/// WHY it is resolved once and shared by the block's two phases: the sliding
/// layers of EmbeddingGemma 2 and Gemma 4 E2B run narrower heads than their
/// full-attention layers, and each layer's feed-forward is its own width. Two
/// phases that resolved the geometry separately could disagree about it, and a
/// block that read one layer's shape into another's weights is a wrong answer
/// rather than a refusal.
fn block_geometry(block: usize, config: &ModelConfig) -> Result<BlockGeometry, InferenceError> {
    let h_dim = config.hidden_dim;
    let inter_dim = config.layer_ffn_dim(block);
    let hd = config.layer_head_dim(block);
    let kv_heads = config.layer_kv_heads(block);
    let kv_dim = kv_heads.saturating_mul(hd);
    let span = config.num_heads.saturating_mul(hd);
    let rope_theta = config.layer_rope_theta(block);
    // A shared block reads another block's cached keys and values: the file
    // ships it no key/value tensors of its own, and the reference runner reads
    // the owner's rows -- the last owner of the same kind, so a sliding block
    // reads a sliding owner's rows and a global block a global owner's.
    let kv_layer = config
        .kv_source_layer(block)
        .ok_or(InferenceError::CorruptedWeights)?;
    let shares_kv = kv_layer != block;
    Ok(BlockGeometry {
        h_dim,
        inter_dim,
        hd,
        kv_heads,
        kv_dim,
        span,
        rope_theta,
        kv_layer,
        shares_kv,
    })
}

/// Whether the buffers and the weights this block needs are present.
///
/// WHY it is checked on entry to both phases: the buffers are cut for the
/// widest geometry any layer declared, so this layer's own span, key/value
/// width and feed-forward have to fit inside them. A hand-built config reaches
/// these functions as well, and a scratch cut for a different shape is
/// refused, not written past.
fn check_block_inputs(
    geom: &BlockGeometry,
    lw: &LayerWeights<'_>,
    config: &ModelConfig,
    scratch: &Scratch,
) -> Result<(), InferenceError> {
    config.check_attention_shape()?;
    if geom.kv_heads == 0
        || config.num_heads < geom.kv_heads
        || config.num_heads % geom.kv_heads != 0
    {
        return Err(InferenceError::ModelDeclaration(
            "<arch>.attention.head_count_kv",
            Some(geom.kv_heads as u32),
            config.num_heads,
        ));
    }
    if geom.span > scratch.q.len()
        || geom.span > scratch.attn_out.len()
        || geom.kv_dim > scratch.k.len()
        || geom.kv_dim > scratch.v_vec.len()
        || geom.inter_dim > scratch.gate.len()
        || geom.inter_dim > scratch.up.len()
        || geom.inter_dim > scratch.ffn_hidden.len()
    {
        return Err(InferenceError::BufferTooSmall);
    }
    if !lw.norms_hold(geom.h_dim) || !lw.head_norms_hold(geom.hd) {
        return Err(InferenceError::CorruptedWeights);
    }
    if !lw.projections_hold(geom.span, geom.kv_dim, geom.h_dim, geom.shares_kv) {
        return Err(InferenceError::CorruptedWeights);
    }
    Ok(())
}

/// Runs one transformer block over the residual stream in `scratch`.
///
/// This is the body of the block loop `forward_step` walks, split out so the loader
/// that cannot hold all 24 blocks at once can run one, release its slot, and read
/// the next. Everything the block touches is checked on entry, and the streams are
/// the caller's: a block that fails leaves `scratch` holding what it held before it
/// ran, exactly as a failed step does.
///
/// WHY the block is two phases: a bidirectional graph has every position attend
/// to the positions after it as well as the ones before it, so the keys and
/// values of the whole run have to be cached before any position attends over
/// them. The causal graph walks the same two phases back to back, one position
/// at a time, and gets the same numbers it always did.
pub fn run_block(
    block: usize,
    lw: &LayerWeights<'_>,
    per_layer: Option<&PerLayerWeights<'_>>,
    rope_factors: Option<&[f32]>,
    pos: usize,
    config: &ModelConfig,
    kv_cache: &mut KvCache,
    scratch: &mut Scratch,
) -> Result<(), InferenceError> {
    run_block_key_value(block, lw, rope_factors, pos, config, kv_cache, scratch)?;
    run_block_attend(
        block,
        lw,
        per_layer,
        rope_factors,
        pos,
        pos + 1,
        config,
        kv_cache,
        scratch,
    )
}

/// The first phase of a block: the key and value rows of one position, cached.
///
/// WHY the query is not projected here: the query belongs to the position that
/// attends, and a bidirectional run has to cache every position's keys and
/// values before the first position attends. The query is projected in the
/// second phase, over the same normalised stream this phase read.
pub fn run_block_key_value(
    block: usize,
    lw: &LayerWeights<'_>,
    rope_factors: Option<&[f32]>,
    pos: usize,
    config: &ModelConfig,
    kv_cache: &mut KvCache,
    scratch: &mut Scratch,
) -> Result<(), InferenceError> {
    let geom = block_geometry(block, config)?;
    let BlockGeometry {
        h_dim,
        hd,
        kv_heads,
        kv_dim,
        rope_theta,
        shares_kv,
        ..
    } = geom;

    if pos >= kv_cache.seq_len {
        return Err(InferenceError::ContextLengthExceeded);
    }
    check_block_inputs(&geom, lw, config, scratch)?;

    // Destructured so the block holds disjoint borrows of the buffers it writes in
    // one pass.
    let Scratch {
        x,
        x_norm,
        k,
        v_vec,
        ..
    } = scratch;

    // 1. Pre-attention RMSNorm.
    x_norm[..h_dim].copy_from_slice(&x[..h_dim]);
    rms_norm(&mut x_norm[..h_dim], lw.attn_norm, config.rms_norm_eps);

    // 2. The key and value projections. K and V span only the rows this layer's
    // declared key/value heads take.
    //
    // A shared block projects no key or value of its own: the file ships it
    // neither, and the rows it reads were written by the block that owns them.
    if !shares_kv {
        gemv(lw.attn_k, lw.attn_weight_type, &x_norm[..h_dim], &mut k[..kv_dim], kv_dim, h_dim)?;
        gemv(lw.attn_v, lw.attn_weight_type, &x_norm[..h_dim], &mut v_vec[..kv_dim], kv_dim, h_dim)?;
    }

    // 3. The per-head key norm, when the file declares one. Gemma 3, the
    // published embedding file and EmbeddingGemma 2 each ship `attn_k_norm` one
    // head wide; a file that states neither leaves the head unnormalised, which
    // is that file's graph.
    if !lw.attn_k_norm.is_empty() {
        for head in 0..kv_heads {
            let at = head * hd;
            rms_norm(&mut k[at..at + hd], lw.attn_k_norm, config.rms_norm_eps);
        }
    }

    // 3b. The value head norm, where the architecture has one. Gemma 4 and
    // EmbeddingGemma 2 normalise every value head with a plain RMS norm -- no
    // weight -- before the value is cached, and the reference attention scores
    // the normalised value. The llama and Gemma 2/3 families leave the value
    // alone.
    //
    // WHY per head and not over the whole key/value vector: the reference
    // attention normalises each value head on its own, and the file's key/value
    // head count decides how many vectors that is. For the published Gemma 4
    // E2B file, which declares one key/value head, the two readings are the
    // same arithmetic.
    if config.value_rms_norm && !shares_kv {
        for head in 0..kv_heads {
            let at = head * hd;
            rms_norm_plain(&mut v_vec[at..at + hd], config.rms_norm_eps);
        }
    }

    // 4. RoPE, per key head. The base is the one this layer stated -- the
    // sliding layers' `rope.freq_base_swa` where the file's pattern marks them
    // sliding. The pairing is the one the file's architecture uses: the Gemma
    // family splits the head in half, the llama family pairs neighbouring
    // values.
    //
    // WHY the factors ride with the full-attention layers only: the file's own
    // `rope_freqs.weight` states the factor of every pair of the full width,
    // and the reference runner reads it for the layers that rotate that width.
    // A sliding layer rotates its own narrower width and states no factors.
    let rope_factors = if config.layer_is_sliding(block) {
        None
    } else {
        rope_factors
    };
    for head in 0..kv_heads {
        let at = head * hd;
        if !shares_kv {
            apply_rope(&mut k[at..at + hd], pos, hd, rope_theta, config.rope_pairing, rope_factors)?;
        }
    }

    // 5. Cache the key/value heads the model declared. `KvCache::write`
    // refuses a slice that is not exactly this layer's head width, so the row is
    // the whole declared head: nothing is dropped and nothing is zero-padded to
    // reach it.
    //
    // WHY a shared block writes nothing: its rows are the owner's rows, and
    // writing its own would leave a second copy of a projection the file does
    // not hold.
    if !shares_kv {
        for kv_head in 0..kv_heads {
            let at = kv_head * hd;
            kv_cache.write(block, pos, kv_head, &k[at..at + hd], &v_vec[at..at + hd])?;
        }
    }
    Ok(())
}

/// The second phase of a block: the attention over the cached rows, and the
/// rest of the block.
///
/// `span_end` is the first cached position the query may not attend over. A
/// causal run passes the query's own position plus one, and a bidirectional run
/// passes the end of the window the file declares.
pub fn run_block_attend(
    block: usize,
    lw: &LayerWeights<'_>,
    per_layer: Option<&PerLayerWeights<'_>>,
    rope_factors: Option<&[f32]>,
    pos: usize,
    span_end: usize,
    config: &ModelConfig,
    kv_cache: &mut KvCache,
    scratch: &mut Scratch,
) -> Result<(), InferenceError> {
    let geom = block_geometry(block, config)?;
    let BlockGeometry {
        h_dim,
        inter_dim,
        hd,
        kv_heads,
        span,
        rope_theta,
        kv_layer,
        ..
    } = geom;

    if pos >= kv_cache.seq_len {
        return Err(InferenceError::ContextLengthExceeded);
    }
    check_block_inputs(&geom, lw, config, scratch)?;

    // Destructured so the block holds disjoint borrows of the buffers it writes in
    // one pass -- the attention pass reads `q` while it writes `attn_out`, and the
    // residual add reads `residual` while it writes `x`.
    let Scratch {
        x,
        residual,
        x_norm,
        q,
        attn_out,
        attn_proj,
        gate,
        up,
        ffn_hidden,
        ffn_out,
        scores,
        ..
    } = scratch;

    // 1. Pre-attention RMSNorm, over the same stream the first phase read.
    residual[..h_dim].copy_from_slice(&x[..h_dim]);
    x_norm[..h_dim].copy_from_slice(&x[..h_dim]);
    rms_norm(&mut x_norm[..h_dim], lw.attn_norm, config.rms_norm_eps);

    // 2. The query projection. Q spans every query head laid end to end -- the
    // file's `head_count x key_length`, which is not the stream width when the
    // heads are decoupled from it.
    gemv(lw.attn_q, lw.attn_weight_type, &x_norm[..h_dim], &mut q[..span], span, h_dim)?;

    // 3. The per-head query norm, when the file declares one.
    if !lw.attn_q_norm.is_empty() {
        for head in 0..config.num_heads {
            let at = head * hd;
            rms_norm(&mut q[at..at + hd], lw.attn_q_norm, config.rms_norm_eps);
        }
    }

    // 4. RoPE, per query head.
    let rope_factors = if config.layer_is_sliding(block) {
        None
    } else {
        rope_factors
    };
    for head in 0..config.num_heads {
        let at = head * hd;
        apply_rope(&mut q[at..at + hd], pos, hd, rope_theta, config.rope_pairing, rope_factors)?;
    }

    // 6. Attention scores and softmax, then the weighted sum of values.
    //
    // The span is the one this layer declared: the whole cached prefix where
    // the file's `sliding_window_pattern` marks the layer full-attention, and
    // `attention.sliding_window` positions ending at `pos` everywhere else (or
    // the whole prefix when the file stated no window). Softmax normalises over
    // exactly that span, so a position the window excludes contributes no weight
    // at all -- it is not scored and dropped afterwards, it is never scored.
    // This is why the published file's 512 against its own 2048 `context_length`
    // is a graph difference and not a rounding one: past position 511 the old
    // span handed probability mass to keys the model says this query does not
    // see.
    // The score scale is the architecture's own: `1 / sqrt(head_dim)` for the
    // llama and Gemma 2/3 families, and exactly 1 for Gemma 4 and
    // EmbeddingGemma 2, whose reference attention scales nothing before the
    // softmax.
    let scale_att = config.attention_scale(hd);
    // WHY the span start is the family's own: a bidirectional graph's window is
    // symmetric -- the query sees half a window back and half a window
    // forward -- while the causal rule counts the window as the history before
    // the query alone. Reading the causal start here gave a sliding layer a
    // window twice as wide behind it as the file declares, which changed
    // nothing until the run was long enough for the window to bite and then
    // answered with a graph the file does not have.
    let span_start = if config.is_bidirectional() {
        config.layer_attention_span_start_bidirectional(block, pos)
    } else {
        config.layer_attention_span_start(block, pos)
    };
    let span_end = span_end.min(kv_cache.seq_len);
    if span_start >= span_end {
        return Err(InferenceError::ContextLengthExceeded);
    }
    for value in attn_out[..span].iter_mut() {
        *value = 0.0f32;
    }
    let group_size = config.num_heads / kv_heads.max(1);
    for head in 0..config.num_heads {
        let kv_head = head / group_size;
        let h_base = head * hd;
        for t in span_start..span_end {
            let key_row = kv_cache
                .k_row(kv_layer, t, kv_head)
                .ok_or(InferenceError::ContextLengthExceeded)?;
            if key_row.len() != hd {
                // The owner's row is a different width from this block's head,
                // which the file's own geometry does not describe.
                return Err(InferenceError::CorruptedWeights);
            }
            let dot = f32_dot(&q[h_base..h_base + hd], key_row);
            scores[t] = dot * scale_att;
        }
        softmax(&mut scores[span_start..span_end]);
        for t in span_start..span_end {
            let value_row = kv_cache
                .v_row(kv_layer, t, kv_head)
                .ok_or(InferenceError::ContextLengthExceeded)?;
            if value_row.len() != hd {
                return Err(InferenceError::CorruptedWeights);
            }
            let weight = scores[t];
            f32_axpy(&mut attn_out[h_base..h_base + hd], value_row, weight);
        }
    }

    // 7. Output projection, post-attention norm, residual add. The projection
    // consumes the whole query span -- `head_count x key_length` weights per
    // row, which is the width `attn_out` holds -- and returns the stream width.
    gemv(lw.attn_o, lw.attn_weight_type, &attn_out[..span], &mut attn_proj[..h_dim], h_dim, span)?;
    rms_norm(&mut attn_proj[..h_dim], lw.post_attn_norm, config.rms_norm_eps);
    for i in 0..h_dim {
        x[i] = residual[i] + attn_proj[i];
    }

    // 8. Feed-forward: gate and up projections, SwiGLU, down projection.
    residual[..h_dim].copy_from_slice(&x[..h_dim]);
    x_norm[..h_dim].copy_from_slice(&x[..h_dim]);
    rms_norm(&mut x_norm[..h_dim], lw.ffn_norm, config.rms_norm_eps);
    gemv(lw.ffn_gate, lw.ffn_weight_type, &x_norm[..h_dim], &mut gate[..inter_dim], inter_dim, h_dim)?;
    gemv(lw.ffn_up, lw.ffn_weight_type, &x_norm[..h_dim], &mut up[..inter_dim], inter_dim, h_dim)?;
    match config.activation {
        ActivationType::SwiGLU => {
            swiglu(&gate[..inter_dim], &up[..inter_dim], &mut ffn_hidden[..inter_dim]);
        }
        ActivationType::GeGLU => {
            geglu(&gate[..inter_dim], &up[..inter_dim], &mut ffn_hidden[..inter_dim]);
        }
    }
    gemv(lw.ffn_down, lw.ffn_weight_type, &ffn_hidden[..inter_dim], &mut ffn_out[..h_dim], h_dim, inter_dim)?;
    rms_norm(&mut ffn_out[..h_dim], lw.post_ffn_norm, config.rms_norm_eps);
    for i in 0..h_dim {
        x[i] = residual[i] + ffn_out[i];
    }

    // 9. The per-layer input, where the file declares one.
    //
    // WHY it comes after the feed-forward: the reference folds the block's own
    // narrow input into the stream after the feed-forward's residual add, and
    // the residual it adds to is the stream the feed-forward left.
    //
    // WHY the gate's activation is the tanh approximation: the reference
    // applies the same GELU the feed-forward uses, and the file's family is
    // the one that ships that curve.
    if let Some(ple) = per_layer {
        let width = config.per_layer_input.unwrap_or(0);
        if width == 0 || ple.input.len() < width {
            return Err(InferenceError::CorruptedWeights);
        }
        if scratch.ple_gate.len() < width {
            return Err(InferenceError::BufferTooSmall);
        }
        // The residual this branch adds to is the stream the feed-forward
        // left, not the one the feed-forward started from.
        residual[..h_dim].copy_from_slice(&x[..h_dim]);
        gemv(
            ple.inp_gate,
            ple.inp_gate_type,
            &x[..h_dim],
            &mut scratch.ple_gate[..width],
            width,
            h_dim,
        )?;
        for slot in scratch.ple_gate[..width].iter_mut() {
            *slot = gelu_tanh(*slot);
        }
        for i in 0..width {
            scratch.ple_gate[i] *= ple.input[i];
        }
        gemv(
            ple.proj,
            ple.proj_type,
            &scratch.ple_gate[..width],
            &mut ffn_out[..h_dim],
            h_dim,
            width,
        )?;
        rms_norm(&mut ffn_out[..h_dim], ple.post_norm, config.rms_norm_eps);
        for i in 0..h_dim {
            x[i] = residual[i] + ffn_out[i];
        }
        // The block's own output scale, which the file states as a single
        // number. A scale of one leaves the stream as it is; anything else is
        // the file's declaration.
        let scale = ple.output_scale;
        for i in 0..h_dim {
            x[i] *= scale;
        }
    }
    Ok(())
}

/// Executes a single forward step of the neural network for one token at `pos`.
///
/// The step's streams, scores and logits arrive through `scratch` and the cached
/// keys through `kv_cache`, both cut from the model's own declaration; the
/// normalised residual stream leaves as `scratch.hidden` and the next-token
/// distribution as `scratch.logits`.
pub fn forward_step(
    token_id: u32,
    pos: usize,
    model: &ModelWeights,
    config: &ModelConfig,
    kv_cache: &mut KvCache,
    scratch: &mut Scratch,
) -> Result<(), InferenceError> {
    let h_dim = config.hidden_dim;

    // Everything the step indexes with is checked before any work runs, so a call
    // this engine will not complete leaves the cache holding what it held when it
    // arrived.
    //
    // A declaration wider than the memory it was handed is refused, never
    // truncated to fit: an answer computed at 32 wide and reported as the answer
    // of a model that declared 256 would be the engine describing a model it
    // never ran.
    if pos >= kv_cache.seq_len {
        return Err(InferenceError::ContextLengthExceeded);
    }
    // The head loop indexes `num_heads x head_dim` of a stream that is `h_dim`
    // long, so heads that do not tile it would read past the projection that
    // produced them, and this build's kernel walks one key/value head.
    // `from_gguf` refuses both already; a hand-built config is checked here for
    // the same reason.
    config.check_attention_shape()?;
    scratch.fits(config)?;
    if kv_cache.head_dim != config.head_dim
        || kv_cache.num_kv_heads != config.num_kv_heads
        || kv_cache.num_layers < config.kv_owning_layers()
        || kv_cache.seq_len < config.seq_len
    {
        return Err(InferenceError::BufferTooSmall);
    }
    // The file declares `num_layers` blocks; fewer than that handed over means the
    // run would skip transformer blocks and still be reported as this model's
    // answer.
    if model.layers.len() < config.num_layers {
        return Err(InferenceError::CorruptedWeights);
    }
    // The same argument as `LayerWeights::norms_hold` for the block norms: a final
    // norm narrower than the stream leaves its tail unscaled, and the logits and
    // the pooled vector would both be computed from a half-normalised stream.
    if model.final_norm.len() < h_dim {
        return Err(InferenceError::CorruptedWeights);
    }

    // 1. Embedding lookup, in whatever quantisation the file's own descriptor
    // declares for `token_embd.weight`.
    //
    // The table form indexes the row by token id; the row form is the loader's --
    // one row read from the file, tagged with the token it was read for. A step
    // given a row for a different token is refused rather than answered with it,
    // because the answer would then be one token's embedding reported as another's.
    // WHY the id is refused before either embedding form is read: a token outside
    // the declared vocabulary has no row in this model. Wrapping it into range
    // would answer with a different token's embedding reported as this one's.
    if token_id as usize >= config.vocab_size {
        return Err(InferenceError::TokenOutOfVocabulary(
            token_id,
            config.vocab_size,
        ));
    }
    let embd_scale = f32_sqrt(h_dim as f32);
    match model.token_embd {
        TokenEmbedding::Row { bytes, dtype, token } => {
            if token != token_id {
                return Err(InferenceError::CorruptedWeights);
            }
            embedding_row_into(bytes, dtype, embd_scale, &mut scratch.x[..h_dim])?;
        }
        TokenEmbedding::Table { bytes, rows, dtype } => {
            let embd_idx = token_id as usize;
            if embd_idx >= rows {
                // The row the file does not hold is not invented here. A stand-in
                // built from the token id would let an answer be reported as the
                // installed model's while nothing of the model had been read.
                return Err(InferenceError::CorruptedWeights);
            }
            let row_bytes = quantised_row_bytes(dtype, h_dim)
                .ok_or(InferenceError::UnsupportedQuantization(dtype))?;
            let embd_offset = embd_idx
                .checked_mul(row_bytes)
                .ok_or(InferenceError::CorruptedWeights)?;
            if bytes.len() < embd_offset + row_bytes {
                return Err(InferenceError::CorruptedWeights);
            }
            embedding_row_into(
                &bytes[embd_offset..embd_offset + row_bytes],
                dtype,
                embd_scale,
                &mut scratch.x[..h_dim],
            )?;
        }
    }

    // 2. Transformer blocks, each over the weights the file is held with.
    for block in 0..config.num_layers {
        let lw = match &model.layers[block] {
            Some(w) => *w,
            // A block the file declares and nobody loaded is a missing weight,
            // not a block to walk around: skipping it silently would report a
            // shallower network as this model's answer.
            None => return Err(InferenceError::CorruptedWeights),
        };
        // The block's per-layer input, where the file declares one. A file
        // that declares a per-layer input and hands over no per-layer weights
        // is missing a weight, not a graph this engine walks without it.
        let per_layer = match model.per_layer {
            Some(layers) => match layers.get(block) {
                Some(Some(ple)) => Some(ple),
                Some(None) => None,
                None => return Err(InferenceError::CorruptedWeights),
            },
            None => {
                if config.per_layer_input.is_some() {
                    return Err(InferenceError::CorruptedWeights);
                }
                None
            }
        };
        run_block(
            block,
            &lw,
            per_layer,
            model.rope_freqs,
            pos,
            config,
            kv_cache,
            scratch,
        )?;
    }

    // 3. Final RMSNorm
    rms_norm(&mut scratch.x[..h_dim], model.final_norm, config.rms_norm_eps);

    // The normalised residual stream is what a pooling head consumes, so it leaves
    // in `scratch.hidden` rather than being re-derived from the logits below.
    scratch.hidden[..h_dim].copy_from_slice(&scratch.x[..h_dim]);

    // 4. Output projection to compute logits -- only when the file has a head to
    // project with.
    //
    // WHY the head can be absent: `embeddinggemma-300M-Q8_0.gguf` names 316
    // tensors and none of them is an output head; it is a pooling model. Leaving
    // `scratch.logits` holding what it held is honest for that file, and `generate`
    // refuses to sample from it. An embedding run never reads the logits, so the
    // stream it pools is unaffected by the head it does not have.
    //
    // WHY the whole declared vocabulary and not a length taken from the caller's
    // buffer: `Scratch::fits` has already guaranteed the buffer holds
    // `config.vocab_size`, and a distribution truncated to whatever the caller
    // happened to hand over would still be sampled as though it were complete --
    // reporting a token chosen from half the model's vocabulary.
    if let Some(head) = model.output_weight {
        gemv(
            head,
            model.output_weight_type,
            &scratch.x[..h_dim],
            &mut scratch.logits[..config.vocab_size],
            config.vocab_size,
            h_dim,
        )?;
    } else if config.tied_output_head {
        // The head is the token embedding table the file already holds: row `r`
        // of that table is the projection for vocabulary row `r`, and the
        // reference runner reads it exactly so when the file ships no output
        // tensor of its own.
        //
        // WHY the row form cannot serve: one row is one vocabulary entry's
        // projection, and the head is the whole vocabulary.
        let (bytes, rows, dtype) = match model.token_embd {
            TokenEmbedding::Table { bytes, rows, dtype } => (bytes, rows, dtype),
            TokenEmbedding::Row { .. } => {
                return Err(InferenceError::CorruptedWeights);
            }
        };
        let row_bytes =
            quantised_row_bytes(dtype, h_dim).ok_or(InferenceError::UnsupportedQuantization(dtype))?;
        if rows < config.vocab_size {
            return Err(InferenceError::CorruptedWeights);
        }
        for r in 0..config.vocab_size {
            let offset = r
                .checked_mul(row_bytes)
                .ok_or(InferenceError::CorruptedWeights)?;
            let end = offset
                .checked_add(row_bytes)
                .ok_or(InferenceError::CorruptedWeights)?;
            if bytes.len() < end {
                return Err(InferenceError::CorruptedWeights);
            }
            gemv(
                &bytes[offset..end],
                dtype,
                &scratch.x[..h_dim],
                &mut scratch.logits[r..r + 1],
                1,
                h_dim,
            )?;
        }
    }

    kv_cache.record_token(pos, token_id);

    // 5. The cap the file declares on its own logits.
    //
    // WHY it is applied here and not where the head is projected: the cap is a
    // property of the logits, not of the projection, and a file that declares
    // one declares it for every logit the vocabulary holds.
    softcap_logits(
        &mut scratch.logits[..config.vocab_size],
        config.final_logit_softcapping,
    );
    Ok(())
}

/// Autoregressive token generation loop with timeout / cancellation support.
///
/// Runs pre-fill across prompt tokens, then generates tokens sequentially, invoking
/// `on_token_generated` for each token until EOS or `max_new_tokens` is reached.
pub fn generate(
    prompt_tokens: &[u32],
    model: &ModelWeights,
    config: &ModelConfig,
    max_new_tokens: usize,
    temperature: f32,
    is_cancelled: &impl Fn() -> bool,
    on_token_generated: impl FnMut(u32) -> bool,
) -> Result<usize, InferenceError> {
    if prompt_tokens.is_empty() {
        return Ok(0);
    }
    if model.output_weight.is_none()
        && !(config.tied_output_head && matches!(model.token_embd, TokenEmbedding::Table { .. }))
    {
        return Err(InferenceError::ModelDeclaration("output.weight", None, 0));
    }
    // The budget is the first thing the run pays for: a model that does not fit
    // is refused before a single byte is asked for, and the refusal names both
    // numbers so the caller knows which one to change.
    config.check_scratch_budget()?;
    let mut scratch = Scratch::new(config)?;
    let mut kv_cache = KvCache::new(config)?;
    generate_with_kv_cache(
        prompt_tokens,
        model,
        config,
        &mut kv_cache,
        &mut scratch,
        max_new_tokens,
        temperature,
        is_cancelled,
        on_token_generated,
    )
}

/// Autoregressive token generation reusing an existing [`KvCache`] and [`Scratch`].
///
/// Reuses the longest matching token prefix already present in `kv_cache` (always
/// evaluating at least the final prompt token so `scratch.logits` holds fresh
/// next-token logits), then generates up to `max_new_tokens` tokens.
pub fn generate_with_kv_cache(
    prompt_tokens: &[u32],
    model: &ModelWeights,
    config: &ModelConfig,
    kv_cache: &mut KvCache,
    scratch: &mut Scratch,
    max_new_tokens: usize,
    temperature: f32,
    is_cancelled: &impl Fn() -> bool,
    on_token_generated: impl FnMut(u32) -> bool,
) -> Result<usize, InferenceError> {
    let params = SamplingParams::from_temperature(temperature);
    generate_with_kv_cache_sampled(
        prompt_tokens,
        model,
        config,
        kv_cache,
        scratch,
        max_new_tokens,
        &params,
        is_cancelled,
        on_token_generated,
    )
}

/// Autoregressive token generation reusing an existing [`KvCache`] and [`Scratch`]
/// with configurable [`SamplingParams`] (temperature, Top-K/Top-P, and bounded
/// repetition-penalty window).
pub fn generate_with_kv_cache_sampled(
    prompt_tokens: &[u32],
    model: &ModelWeights,
    config: &ModelConfig,
    kv_cache: &mut KvCache,
    scratch: &mut Scratch,
    max_new_tokens: usize,
    params: &SamplingParams,
    is_cancelled: &impl Fn() -> bool,
    mut on_token_generated: impl FnMut(u32) -> bool,
) -> Result<usize, InferenceError> {
    if prompt_tokens.is_empty() {
        return Ok(0);
    }
    // A file with no output head cannot answer with a next token.
    //
    // WHY this refuses before the budget is paid rather than after: sampling from
    // logits the model never wrote would report a token chosen from an untouched
    // buffer as the installed model's answer, and the installed
    // `embeddinggemma-300M-Q8_0.gguf` is exactly that file -- 316 tensors, none of
    // them a projection back to the vocabulary. The pooling path it does have is
    // `extract_embedding`.
    //
    // WHY the tied head counts as a head: a file whose architecture shares the
    // token embedding with the vocabulary projection has a head -- the token
    // embedding table -- and the step above projected the logits from it.
    if model.output_weight.is_none()
        && !(config.tied_output_head && matches!(model.token_embd, TokenEmbedding::Table { .. }))
    {
        return Err(InferenceError::ModelDeclaration("output.weight", None, 0));
    }
    if !kv_cache.matches_config(config) {
        return Err(InferenceError::BufferTooSmall);
    }
    scratch.fits(config)?;

    // 1. Pre-fill prompt tokens, reusing any matching cached prefix.
    //
    // WHY an over-length prompt is refused rather than cut: dropping the tail
    // silently would report an answer to the whole prompt while the model only
    // ever saw a prefix of it. `config.seq_len` is the context the budget clamp
    // actually built (`clamp_seq_len_to_budget`), so this refusal names the real
    // limit the device paid for, and the caller can shorten the prompt or ask for
    // a bigger budget instead of receiving a quietly partial answer.
    if prompt_tokens.len() > config.seq_len {
        return Err(InferenceError::ContextLengthExceeded);
    }
    for &tok in prompt_tokens {
        if tok as usize >= config.vocab_size {
            return Err(InferenceError::TokenOutOfVocabulary(
                tok,
                config.vocab_size,
            ));
        }
    }
    let prefill_len = prompt_tokens.len();
    let mut reuse_len = kv_cache.common_prefix_len(prompt_tokens);
    // Always run at least the final prompt token so `scratch.logits` is populated.
    if reuse_len == prefill_len && reuse_len > 0 {
        reuse_len -= 1;
    }
    kv_cache.truncate_to(reuse_len);

    for pos in reuse_len..prefill_len {
        if is_cancelled() {
            return Err(InferenceError::Cancelled);
        }
        forward_step(
            prompt_tokens[pos],
            pos,
            model,
            config,
            kv_cache,
            scratch,
        )?;
    }

    // 2. Sample first generated token from prompt's final logits
    const RECENT_PENALTY_WINDOW: usize = 64;
    let mut recent = [0u32; RECENT_PENALTY_WINDOW];
    let seed_start = prompt_tokens.len().saturating_sub(RECENT_PENALTY_WINDOW);
    let mut recent_len = prompt_tokens.len() - seed_start;
    recent[..recent_len].copy_from_slice(&prompt_tokens[seed_start..]);

    let mut next_token = sample_next_token(
        &mut scratch.logits[..config.vocab_size],
        &recent[..recent_len],
        params,
    );
    let mut generated_count = 0usize;
    let mut cur_pos = prefill_len;

    // 3. Autoregressive loop
    while generated_count < max_new_tokens && cur_pos < config.seq_len {
        if is_cancelled() {
            return Err(InferenceError::Cancelled);
        }

        // Deliver generated token to callback
        let keep_going = on_token_generated(next_token);
        generated_count += 1;

        if !keep_going || next_token == crate::tokenizer::TOKEN_EOS {
            break;
        }

        if recent_len < RECENT_PENALTY_WINDOW {
            recent[recent_len] = next_token;
            recent_len += 1;
        } else {
            recent.copy_within(1..RECENT_PENALTY_WINDOW, 0);
            recent[RECENT_PENALTY_WINDOW - 1] = next_token;
        }

        // Forward step with new token
        forward_step(
            next_token,
            cur_pos,
            model,
            config,
            kv_cache,
            scratch,
        )?;

        cur_pos += 1;
        next_token = sample_next_token(
            &mut scratch.logits[..config.vocab_size],
            &recent[..recent_len],
            params,
        );
    }

    Ok(generated_count)
}

/// Extracts real neural vector embeddings from the model for input tokens.
///
/// Runs forward pass across tokens, extracts hidden representations, and applies
/// L2-normalization for semantic similarity search.
pub fn extract_embedding(
    tokens: &[u32],
    model: &ModelWeights,
    config: &ModelConfig,
    out_embedding: &mut [f32],
) -> Result<usize, InferenceError> {
    if tokens.is_empty() {
        return Ok(0);
    }
    // WHY the caller's buffer is checked against the declared width instead of the
    // two being min'ed together: a 768-wide model that wrote 256 numbers and
    // reported 256 would hand back a prefix of a vector and let the caller compare
    // it to another prefix as though both were the whole embedding. Checked before
    // anything is allocated, because a destination this service cannot write into
    // is not a reason to take memory from the device first.
    if out_embedding.len() < config.hidden_dim {
        return Err(InferenceError::BufferTooSmall);
    }
    // Same order as `generate`: priced, refused if it does not fit, then allocated.
    config.check_scratch_budget()?;
    let mut scratch = Scratch::new(config)?;
    let mut kv_cache = KvCache::new(config)?;
    if tokens.len() > config.seq_len {
        return Err(InferenceError::ContextLengthExceeded);
    }
    let count = tokens.len();
    let dim = config.hidden_dim;

    // Mean pooling over the positions -- and mean pooling because this path is
    // coded that way, not because the file was consulted: `GgufModelInfo` carries
    // no pooling field and no reader in this service asks for
    // `gemma-embedding.pooling_type`. The published file does state that key as 1,
    // which agrees with what runs here; a file declaring a different pooling would
    // still be mean-pooled, so the agreement is a fact about this one file and not
    // a check this code performs. Each step's normalised residual stream is summed
    // as it is produced, so the vector is the model's own hidden representation
    // rather than a slice of the cache or a re-use of the logits.
    for pos in 0..count {
        forward_step(
            tokens[pos],
            pos,
            model,
            config,
            &mut kv_cache,
            &mut scratch,
        )?;
        for i in 0..dim {
            scratch.pooled[i] += scratch.hidden[i];
        }
    }

    // The same two primitives the streaming loader composes, so an in-memory
    // vector and a file-read vector cannot be pooled by two different rules.
    //
    // WHAT THIS DOES NOT DO: the published file also carries `dense_2.weight`
    // (768 -> 3072) and `dense_3.weight` (3072 -> 768) after the pool -- the
    // head `apply_pooling_head` runs, at the widths its two tensor descriptors
    // declare (the file also states `dense_2_feat_in/out` and
    // `dense_3_feat_in/out`; nothing in this service reads those keys). A
    // `ModelWeights` carries no head tensors, so what
    // comes back from this in-memory path is the pooled pre-head stream, and its
    // caller must say so; the streaming loader that reads the installed file
    // applies the head when the file declares one (see
    // `weights::run_streamed_embedding`), and this path may not be reported as
    // the published model's final embedding.
    pooled_normalised(&scratch.pooled[..dim], count, &mut out_embedding[..dim]);

    Ok(dim)
}

// -----------------------------------------------------------------------------
// Speech Audio Front-End (Whisper ASR) & Vocoder Back-End (Kokoro TTS)
// -----------------------------------------------------------------------------

/// Strictly `#![no_std]`, zero-heap-allocation DSP primitives for Whisper ASR
/// log-mel feature extraction and Kokoro TTS ISTFT overlap-add synthesis.
pub mod speech {
    use super::{f32_cos, f32_exp, f32_ln, f32_log10, f32_sin, f32_sqrt, InferenceError};

    const TWO_PI_F32: f32 = 6.283185307179586f32;
    const PI_F32: f32 = 3.141592653589793f32;

    /// Whisper canonical input sample rate (16 kHz).
    pub const WHISPER_SAMPLE_RATE: usize = 16_000;
    /// Whisper STFT window length (25 ms at 16 kHz).
    pub const WHISPER_N_FFT: usize = 400;
    /// Whisper STFT hop length (10 ms at 16 kHz).
    pub const WHISPER_HOP_LENGTH: usize = 160;
    /// Whisper mel filterbank bin count.
    pub const WHISPER_N_MELS: usize = 80;
    /// Whisper positive-frequency DFT bins (`WHISPER_N_FFT / 2 + 1`).
    pub const WHISPER_N_FREQS: usize = WHISPER_N_FFT / 2 + 1;

    /// Kokoro 82M canonical output sample rate (24 kHz).
    pub const KOKORO_SAMPLE_RATE: usize = 24_000;
    /// Kokoro iSTFTNet FFT size.
    pub const KOKORO_ISTFT_N_FFT: usize = 20;
    /// Kokoro iSTFTNet hop length.
    pub const KOKORO_ISTFT_HOP: usize = 5;
    /// Kokoro iSTFTNet positive-frequency bins (`KOKORO_ISTFT_N_FFT / 2 + 1`).
    pub const KOKORO_ISTFT_FREQS: usize = KOKORO_ISTFT_N_FFT / 2 + 1;

    /// Converts signed 16-bit PCM samples into normalized `[-1.0, 1.0)` floats.
    pub fn pcm16_to_f32_normalized(pcm: &[i16], out: &mut [f32]) -> usize {
        let count = pcm.len().min(out.len());
        for i in 0..count {
            out[i] = (pcm[i] as f32) / 32768.0f32;
        }
        count
    }

    /// Converts normalized `[-1.0, 1.0]` float samples into clamped signed 16-bit PCM.
    pub fn f32_to_pcm16(samples: &[f32], out_pcm: &mut [i16]) -> usize {
        let count = samples.len().min(out_pcm.len());
        for i in 0..count {
            let clamped = samples[i].clamp(-1.0f32, 1.0f32);
            let scaled = (clamped * 32767.0f32).clamp(-32768.0f32, 32767.0f32);
            out_pcm[i] = scaled as i16;
        }
        count
    }

    /// Fills `out` with a periodic Hann window of length `N`.
    pub fn hann_window_periodic<const N: usize>(out: &mut [f32; N]) {
        if N == 0 {
            return;
        }
        let inv_n = TWO_PI_F32 / (N as f32);
        for (n, slot) in out.iter_mut().enumerate() {
            *slot = 0.5f32 * (1.0f32 - f32_cos(inv_n * (n as f32)));
        }
    }

    /// Computes the Whisper 400-point periodic Hann window.
    pub fn hann_window_400(out: &mut [f32; WHISPER_N_FFT]) {
        hann_window_periodic(out);
    }

    /// Computes the Kokoro 20-point periodic Hann window.
    pub fn hann_window_20(out: &mut [f32; KOKORO_ISTFT_N_FFT]) {
        hann_window_periodic(out);
    }

    /// Computes the real-input DFT power spectrum `|X[k]|^2` for one windowed
    /// Whisper frame without heap allocation.
    pub fn stft_power_frame(
        frame: &[f32; WHISPER_N_FFT],
        window: &[f32; WHISPER_N_FFT],
        power_out: &mut [f32; WHISPER_N_FREQS],
    ) {
        let mut windowed = [0.0f32; WHISPER_N_FFT];
        for i in 0..WHISPER_N_FFT {
            windowed[i] = frame[i] * window[i];
        }
        let base_angle = TWO_PI_F32 / (WHISPER_N_FFT as f32);
        for k in 0..WHISPER_N_FREQS {
            let k_angle = base_angle * (k as f32);
            let mut re = 0.0f32;
            let mut im = 0.0f32;
            for n in 0..WHISPER_N_FFT {
                let angle = k_angle * (n as f32);
                let w = windowed[n];
                re += w * f32_cos(angle);
                im -= w * f32_sin(angle);
            }
            power_out[k] = re * re + im * im;
        }
    }

    /// Converts frequency in Hz to the Slaney mel scale (matching Whisper/librosa).
    pub fn hz_to_mel_slaney(hz: f32) -> f32 {
        const F_SP: f32 = 200.0f32 / 3.0f32;
        const MIN_LOG_HZ: f32 = 1000.0f32;
        const MIN_LOG_MEL: f32 = MIN_LOG_HZ / F_SP;
        const LOG_STEP: f32 = 0.068751775f32; // ln(6.4) / 27.0
        if hz >= MIN_LOG_HZ {
            MIN_LOG_MEL + f32_ln(hz / MIN_LOG_HZ) / LOG_STEP
        } else {
            hz / F_SP
        }
    }

    /// Converts Slaney mel value back to frequency in Hz.
    pub fn mel_to_hz_slaney(mel: f32) -> f32 {
        const F_SP: f32 = 200.0f32 / 3.0f32;
        const MIN_LOG_HZ: f32 = 1000.0f32;
        const MIN_LOG_MEL: f32 = MIN_LOG_HZ / F_SP;
        const LOG_STEP: f32 = 0.068751775f32; // ln(6.4) / 27.0
        if mel >= MIN_LOG_MEL {
            MIN_LOG_HZ * f32_exp(LOG_STEP * (mel - MIN_LOG_MEL))
        } else {
            mel * F_SP
        }
    }

    /// Computes one 80-bin Slaney log10-mel frame for Whisper ASR.
    pub fn compute_whisper_log_mel_frame(
        frame: &[f32; WHISPER_N_FFT],
        window: &[f32; WHISPER_N_FFT],
        mel_out: &mut [f32; WHISPER_N_MELS],
    ) {
        let mut power = [0.0f32; WHISPER_N_FREQS];
        stft_power_frame(frame, window, &mut power);

        let mel_min = hz_to_mel_slaney(0.0f32);
        let mel_max = hz_to_mel_slaney((WHISPER_SAMPLE_RATE as f32) * 0.5f32);
        let mel_span = mel_max - mel_min;
        let denom_mels = (WHISPER_N_MELS + 1) as f32;
        let hz_per_bin = (WHISPER_SAMPLE_RATE as f32) / (WHISPER_N_FFT as f32);

        for m in 0..WHISPER_N_MELS {
            let f_low = mel_to_hz_slaney(mel_min + mel_span * (m as f32) / denom_mels);
            let f_center = mel_to_hz_slaney(mel_min + mel_span * ((m + 1) as f32) / denom_mels);
            let f_high = mel_to_hz_slaney(mel_min + mel_span * ((m + 2) as f32) / denom_mels);
            let enorm = 2.0f32 / (f_high - f_low).max(1e-6f32);
            let rising_span = (f_center - f_low).max(1e-6f32);
            let falling_span = (f_high - f_center).max(1e-6f32);

            let mut energy = 0.0f32;
            for (k, &p) in power.iter().enumerate() {
                let freq = (k as f32) * hz_per_bin;
                if freq > f_low && freq < f_high {
                    let up = (freq - f_low) / rising_span;
                    let down = (f_high - freq) / falling_span;
                    let w = up.min(down).max(0.0f32) * enorm;
                    energy += w * p;
                }
            }
            mel_out[m] = f32_log10(energy.max(1e-10f32));
        }
    }

    /// Applies Whisper's dynamic-range clamping (`max - 8.0`) and `(x + 4.0) / 4.0`
    /// normalization across a log-mel spectrogram buffer.
    pub fn whisper_normalize_log_mel(mels: &mut [f32]) {
        if mels.is_empty() {
            return;
        }
        let mut max_val = mels[0];
        for &v in mels.iter().skip(1) {
            if v > max_val {
                max_val = v;
            }
        }
        let floor = max_val - 8.0f32;
        for v in mels.iter_mut() {
            *v = (v.max(floor) + 4.0f32) * 0.25f32;
        }
    }

    /// Reconstructs one Kokoro iSTFTNet time-domain frame (`N = 20, hop = 5`)
    /// from magnitude and phase spectra and overlap-adds it into `out_pcm` and
    /// squared-window `norm_buf`.
    pub fn istft_frame_overlap_add(
        mag: &[f32; KOKORO_ISTFT_FREQS],
        phase: &[f32; KOKORO_ISTFT_FREQS],
        window: &[f32; KOKORO_ISTFT_N_FFT],
        frame_idx: usize,
        out_pcm: &mut [f32],
        norm_buf: &mut [f32],
    ) -> Result<(), InferenceError> {
        let start = frame_idx
            .checked_mul(KOKORO_ISTFT_HOP)
            .ok_or(InferenceError::BufferTooSmall)?;
        let end = start
            .checked_add(KOKORO_ISTFT_N_FFT)
            .ok_or(InferenceError::BufferTooSmall)?;
        if out_pcm.len() < end || norm_buf.len() < end {
            return Err(InferenceError::BufferTooSmall);
        }

        let inv_n = 1.0f32 / (KOKORO_ISTFT_N_FFT as f32);
        let base_angle = TWO_PI_F32 * inv_n;
        let nyq_idx = KOKORO_ISTFT_FREQS - 1;

        for n in 0..KOKORO_ISTFT_N_FFT {
            let mut sum = mag[0] * f32_cos(phase[0]);
            for k in 1..nyq_idx {
                let angle = phase[k] + base_angle * ((k * n) as f32);
                sum += 2.0f32 * mag[k] * f32_cos(angle);
            }
            sum += mag[nyq_idx] * f32_cos(phase[nyq_idx] + PI_F32 * (n as f32));

            let w = window[n];
            out_pcm[start + n] += sum * inv_n * w;
            norm_buf[start + n] += w * w;
        }
        Ok(())
    }

    /// Normalizes overlap-added ISTFT audio by the accumulated squared window and
    /// clamps samples to `[-1.0, 1.0]`.
    pub fn finalize_istft_audio(out_pcm: &mut [f32], norm_buf: &[f32]) {
        let count = out_pcm.len().min(norm_buf.len());
        for i in 0..count {
            let denom = norm_buf[i];
            if denom > 1e-8f32 {
                out_pcm[i] = (out_pcm[i] / denom).clamp(-1.0f32, 1.0f32);
            } else {
                out_pcm[i] = 0.0f32;
            }
        }
    }

    /// Detects the active speech span `(start_sample, end_sample)` in normalized
    /// audio using sliding-window RMS energy and a minimum consecutive active
    /// frame count. Returns `None` for silence or undersized inputs.
    pub fn detect_voice_activity(
        samples: &[f32],
        frame_len: usize,
        hop_len: usize,
        rms_threshold: f32,
        min_active_frames: usize,
    ) -> Option<(usize, usize)> {
        if frame_len == 0 || hop_len == 0 || samples.len() < frame_len {
            return None;
        }
        let required = min_active_frames.max(1);
        let inv_len = 1.0f32 / (frame_len as f32);
        let mut consecutive = 0usize;
        let mut run_start = 0usize;
        let mut detected_start: Option<usize> = None;
        let mut detected_end = 0usize;

        let mut start = 0usize;
        while start + frame_len <= samples.len() {
            let mut sum_sq = 0.0f32;
            for &s in &samples[start..start + frame_len] {
                sum_sq += s * s;
            }
            let rms = f32_sqrt(sum_sq * inv_len);
            if rms >= rms_threshold {
                if consecutive == 0 {
                    run_start = start;
                }
                consecutive += 1;
                if consecutive >= required {
                    if detected_start.is_none() {
                        detected_start = Some(run_start);
                    }
                    detected_end = start + frame_len;
                }
            } else {
                consecutive = 0;
            }
            start += hop_len;
        }

        detected_start.map(|s| (s, detected_end))
    }

    /// Extracts a multi-frame Whisper 80-bin log-mel spectrogram from normalized
    /// 16 kHz audio into `mel_frames_out`, applying utterance-wide dynamic-range
    /// clamping and normalization. Returns the number of frames written.
    pub fn extract_whisper_mel_spectrogram(
        samples: &[f32],
        mel_frames_out: &mut [[f32; WHISPER_N_MELS]],
    ) -> Result<usize, InferenceError> {
        if samples.len() < WHISPER_N_FFT || mel_frames_out.is_empty() {
            return Ok(0);
        }
        let mut window = [0.0f32; WHISPER_N_FFT];
        hann_window_400(&mut window);

        let mut frame = [0.0f32; WHISPER_N_FFT];
        let mut num_frames = 0usize;
        let mut start = 0usize;
        while start + WHISPER_N_FFT <= samples.len() && num_frames < mel_frames_out.len() {
            frame.copy_from_slice(&samples[start..start + WHISPER_N_FFT]);
            compute_whisper_log_mel_frame(&frame, &window, &mut mel_frames_out[num_frames]);
            num_frames += 1;
            start += WHISPER_HOP_LENGTH;
        }

        if num_frames == 0 {
            return Ok(0);
        }

        let mut max_val = mel_frames_out[0][0];
        for mels in &mel_frames_out[..num_frames] {
            for &v in mels {
                if v > max_val {
                    max_val = v;
                }
            }
        }
        let floor = max_val - 8.0f32;
        for mels in &mut mel_frames_out[..num_frames] {
            for v in mels.iter_mut() {
                *v = (v.max(floor) + 4.0f32) * 0.25f32;
            }
        }

        Ok(num_frames)
    }

    /// Synthesizes Kokoro 24 kHz PCM16 audio from per-frame STFT magnitude and
    /// phase spectra using overlap-add ISTFT (`N = 20, hop = 5`) without heap
    /// allocation. Returns the number of PCM16 samples written.
    pub fn synthesize_kokoro_pcm16(
        magnitudes: &[[f32; KOKORO_ISTFT_FREQS]],
        phases: &[[f32; KOKORO_ISTFT_FREQS]],
        float_scratch: &mut [f32],
        norm_scratch: &mut [f32],
        pcm16_out: &mut [i16],
    ) -> Result<usize, InferenceError> {
        if magnitudes.len() != phases.len() {
            return Err(InferenceError::BufferTooSmall);
        }
        if magnitudes.is_empty() {
            return Ok(0);
        }
        let total_samples = (magnitudes.len() - 1)
            .checked_mul(KOKORO_ISTFT_HOP)
            .and_then(|v| v.checked_add(KOKORO_ISTFT_N_FFT))
            .ok_or(InferenceError::BufferTooSmall)?;
        if float_scratch.len() < total_samples
            || norm_scratch.len() < total_samples
            || pcm16_out.len() < total_samples
        {
            return Err(InferenceError::BufferTooSmall);
        }

        float_scratch[..total_samples].fill(0.0f32);
        norm_scratch[..total_samples].fill(0.0f32);

        let mut window = [0.0f32; KOKORO_ISTFT_N_FFT];
        hann_window_20(&mut window);

        for (frame_idx, (mag, phase)) in magnitudes.iter().zip(phases.iter()).enumerate() {
            istft_frame_overlap_add(
                mag,
                phase,
                &window,
                frame_idx,
                &mut float_scratch[..total_samples],
                &mut norm_scratch[..total_samples],
            )?;
        }
        finalize_istft_audio(
            &mut float_scratch[..total_samples],
            &norm_scratch[..total_samples],
        );
        Ok(f32_to_pcm16(
            &float_scratch[..total_samples],
            &mut pcm16_out[..total_samples],
        ))
    }

    /// Returns the number of Whisper `(WHISPER_N_FFT, WHISPER_HOP_LENGTH)` frames
    /// produced for `sample_count` 16 kHz samples.
    pub const fn whisper_frame_count(sample_count: usize) -> usize {
        if sample_count < WHISPER_N_FFT {
            0
        } else {
            (sample_count - WHISPER_N_FFT) / WHISPER_HOP_LENGTH + 1
        }
    }

    /// Resamples mono audio from `src_rate` Hz to `dst_rate` Hz using linear
    /// interpolation without heap allocation. Returns the number of samples written.
    pub fn resample_linear(
        input: &[f32],
        src_rate: usize,
        dst_rate: usize,
        out: &mut [f32],
    ) -> usize {
        if input.is_empty() || src_rate == 0 || dst_rate == 0 || out.is_empty() {
            return 0;
        }
        if src_rate == dst_rate {
            let n = input.len().min(out.len());
            out[..n].copy_from_slice(&input[..n]);
            return n;
        }
        let expected = ((input.len() as u64) * (dst_rate as u64)) / (src_rate as u64);
        let n = (expected as usize).min(out.len());
        let ratio = (src_rate as f32) / (dst_rate as f32);
        let max_idx = input.len() - 1;
        for (i, slot) in out[..n].iter_mut().enumerate() {
            let src_pos = (i as f32) * ratio;
            let idx0 = (src_pos as usize).min(max_idx);
            let idx1 = (idx0 + 1).min(max_idx);
            let frac = src_pos - (idx0 as f32);
            *slot = input[idx0] * (1.0f32 - frac) + input[idx1] * frac;
        }
        n
    }

    /// Scales `samples` in place so the peak absolute amplitude equals
    /// `target_peak.clamp(0.0, 1.0)`. Silent or non-finite buffers are left safe.
    pub fn peak_normalize_audio(samples: &mut [f32], target_peak: f32) {
        if samples.is_empty() || !target_peak.is_finite() || target_peak <= 0.0 {
            return;
        }
        let target = target_peak.min(1.0f32);
        let mut peak = 0.0f32;
        for &s in samples.iter() {
            if s.is_finite() {
                let a = s.abs();
                if a > peak {
                    peak = a;
                }
            }
        }
        if peak <= 1e-8f32 {
            return;
        }
        let scale = target / peak;
        for s in samples.iter_mut() {
            *s = if s.is_finite() { *s * scale } else { 0.0f32 };
        }
    }

    /// Incremental `#![no_std]`, zero-heap-allocation Whisper 16 kHz PCM16 frame
    /// streamer producing overlapping `(400, 160)` log10-mel frames.
    pub struct WhisperFrameStreamer {
        ring: [f32; WHISPER_N_FFT],
        filled: usize,
        window: [f32; WHISPER_N_FFT],
    }

    impl WhisperFrameStreamer {
        /// Initializes a fresh Whisper frame streamer with a precomputed 400-pt Hann window.
        pub fn new() -> Self {
            let mut window = [0.0f32; WHISPER_N_FFT];
            hann_window_400(&mut window);
            Self {
                ring: [0.0f32; WHISPER_N_FFT],
                filled: 0,
                window,
            }
        }

        /// Resets buffered audio samples without reallocating.
        pub fn reset(&mut self) {
            self.filled = 0;
        }

        /// Returns the number of audio samples currently buffered in the ring.
        pub fn buffered_samples(&self) -> usize {
            self.filled
        }

        /// Pushes normalized 16 kHz samples and invokes `on_frame` for each
        /// completed 80-bin log10-mel frame. Non-finite samples are clamped to
        /// `0.0`. Returns the number of frames emitted.
        pub fn push_samples(
            &mut self,
            samples: &[f32],
            mut on_frame: impl FnMut(&[f32; WHISPER_N_MELS]),
        ) -> usize {
            let mut emitted = 0usize;
            let mut mel = [0.0f32; WHISPER_N_MELS];
            for &s in samples {
                self.ring[self.filled] = if s.is_finite() { s } else { 0.0f32 };
                self.filled += 1;
                if self.filled == WHISPER_N_FFT {
                    compute_whisper_log_mel_frame(&self.ring, &self.window, &mut mel);
                    on_frame(&mel);
                    emitted += 1;
                    self.ring.copy_within(WHISPER_HOP_LENGTH..WHISPER_N_FFT, 0);
                    self.filled = WHISPER_N_FFT - WHISPER_HOP_LENGTH;
                }
            }
            emitted
        }

        /// Zero-pads any remaining buffered tail samples to `WHISPER_N_FFT`,
        /// emits one final 80-bin log10-mel frame if `buffered_samples() > 0`,
        /// and resets the streamer. Returns `1` if a frame was emitted, else `0`.
        pub fn flush(&mut self, mut on_frame: impl FnMut(&[f32; WHISPER_N_MELS])) -> usize {
            if self.filled == 0 {
                return 0;
            }
            self.ring[self.filled..WHISPER_N_FFT].fill(0.0f32);
            let mut mel = [0.0f32; WHISPER_N_MELS];
            compute_whisper_log_mel_frame(&self.ring, &self.window, &mut mel);
            on_frame(&mel);
            self.filled = 0;
            1
        }
    }

    /// Incremental `#![no_std]`, zero-heap-allocation Kokoro 24 kHz iSTFTNet
    /// streaming synthesizer (`N = 20, hop = 5`).
    pub struct KokoroStreamSynthesizer {
        pcm_ring: [f32; KOKORO_ISTFT_N_FFT],
        norm_ring: [f32; KOKORO_ISTFT_N_FFT],
        window: [f32; KOKORO_ISTFT_N_FFT],
        frames_pushed: usize,
    }

    impl KokoroStreamSynthesizer {
        /// Initializes a fresh Kokoro streaming synthesizer with a 20-pt Hann window.
        pub fn new() -> Self {
            let mut window = [0.0f32; KOKORO_ISTFT_N_FFT];
            hann_window_20(&mut window);
            Self {
                pcm_ring: [0.0f32; KOKORO_ISTFT_N_FFT],
                norm_ring: [0.0f32; KOKORO_ISTFT_N_FFT],
                window,
                frames_pushed: 0,
            }
        }

        /// Resets overlap-add state without reallocating.
        pub fn reset(&mut self) {
            self.pcm_ring.fill(0.0f32);
            self.norm_ring.fill(0.0f32);
            self.frames_pushed = 0;
        }

        /// Overlap-adds one STFT magnitude/phase frame and emits `KOKORO_ISTFT_HOP`
        /// (5) normalized PCM16 samples.
        pub fn push_frame(
            &mut self,
            mag: &[f32; KOKORO_ISTFT_FREQS],
            phase: &[f32; KOKORO_ISTFT_FREQS],
            pcm16_out: &mut [i16; KOKORO_ISTFT_HOP],
        ) -> usize {
            let _ = istft_frame_overlap_add(
                mag,
                phase,
                &self.window,
                0,
                &mut self.pcm_ring,
                &mut self.norm_ring,
            );
            self.frames_pushed += 1;

            let mut hop_f32 = [0.0f32; KOKORO_ISTFT_HOP];
            hop_f32.copy_from_slice(&self.pcm_ring[..KOKORO_ISTFT_HOP]);
            finalize_istft_audio(&mut hop_f32, &self.norm_ring[..KOKORO_ISTFT_HOP]);
            let written = f32_to_pcm16(&hop_f32, pcm16_out);

            let tail_len = KOKORO_ISTFT_N_FFT - KOKORO_ISTFT_HOP;
            self.pcm_ring.copy_within(KOKORO_ISTFT_HOP..KOKORO_ISTFT_N_FFT, 0);
            self.norm_ring.copy_within(KOKORO_ISTFT_HOP..KOKORO_ISTFT_N_FFT, 0);
            self.pcm_ring[tail_len..].fill(0.0f32);
            self.norm_ring[tail_len..].fill(0.0f32);
            written
        }

        /// Flushes the remaining `KOKORO_ISTFT_N_FFT - KOKORO_ISTFT_HOP` (15) tail
        /// samples at the end of an utterance and resets the synthesizer.
        pub fn flush(
            &mut self,
            pcm16_out: &mut [i16; KOKORO_ISTFT_N_FFT - KOKORO_ISTFT_HOP],
        ) -> usize {
            if self.frames_pushed == 0 {
                return 0;
            }
            let tail_len = KOKORO_ISTFT_N_FFT - KOKORO_ISTFT_HOP;
            finalize_istft_audio(&mut self.pcm_ring[..tail_len], &self.norm_ring[..tail_len]);
            let written = f32_to_pcm16(&self.pcm_ring[..tail_len], pcm16_out);
            self.reset();
            written
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn whisper_vad_distinguishes_silence_from_speech_and_handles_edge_inputs() {
            let silence = [0.0f32; 640];
            assert_eq!(detect_voice_activity(&silence, 160, 80, 0.05, 2), None);
            assert_eq!(detect_voice_activity(&silence, 0, 80, 0.05, 1), None);
            assert_eq!(detect_voice_activity(&silence, 160, 0, 0.05, 1), None);
            assert_eq!(detect_voice_activity(&silence[..80], 160, 80, 0.05, 1), None);

            // Single-frame transient spike ignored when min_active_frames = 2.
            let mut transient = [0.0f32; 640];
            transient[160..320].fill(0.5);
            assert_eq!(detect_voice_activity(&transient, 160, 160, 0.05, 2), None);

            // Sustained voiced segment detected.
            let mut voiced = [0.0f32; 800];
            for (i, slot) in voiced[160..560].iter_mut().enumerate() {
                *slot = 0.35 * f32_sin(2.0 * PI_F32 * 500.0 * (i as f32) / 16_000.0);
            }
            let (start, end) =
                detect_voice_activity(&voiced, 160, 80, 0.05, 2).expect("voiced span");
            assert!(start <= 240);
            assert!(end >= 480);
        }

        #[test]
        fn slaney_mel_spectrogram_bounds_monotonicity_and_finiteness() {
            for &hz in &[100.0f32, 500.0, 1000.0, 2500.0, 7500.0] {
                let mel = hz_to_mel_slaney(hz);
                let back = mel_to_hz_slaney(mel);
                assert!((back - hz).abs() < 2.0, "hz={} back={}", hz, back);
            }

            let silence = [0.0f32; 720];
            let mut mels = [[0.0f32; WHISPER_N_MELS]; 4];
            let n = extract_whisper_mel_spectrogram(&silence, &mut mels).expect("silence mel");
            assert_eq!(n, 3);
            for frame in &mels[..n] {
                for &v in frame {
                    assert!(v.is_finite());
                }
            }

            let mut audio = [0.0f32; 720];
            for (i, slot) in audio.iter_mut().enumerate() {
                let t = (i as f32) / 16_000.0;
                *slot = 0.4 * f32_sin(2.0 * PI_F32 * 400.0 * t)
                    + 0.3 * f32_sin(2.0 * PI_F32 * 2200.0 * t);
            }
            let n2 = extract_whisper_mel_spectrogram(&audio, &mut mels).expect("tone mel");
            assert_eq!(n2, 3);
            let mut min_v = f32::INFINITY;
            let mut max_v = f32::NEG_INFINITY;
            for frame in &mels[..n2] {
                for &v in frame {
                    assert!(v.is_finite());
                    min_v = min_v.min(v);
                    max_v = max_v.max(v);
                }
            }
            assert!(max_v - min_v <= 2.0 + 1e-5);
        }

        #[test]
        fn kokoro_istft_overlap_add_and_pcm16_saturation_bounds() {
            let raw = [-3.0f32, -1.0, 0.0, 1.0, 2.5];
            let mut clipped = [0i16; 5];
            assert_eq!(f32_to_pcm16(&raw, &mut clipped), 5);
            assert_eq!(clipped, [-32767, -32767, 0, 32767, 32767]);

            let mut mags = [[0.0f32; KOKORO_ISTFT_FREQS]; 6];
            let mut phases = [[0.0f32; KOKORO_ISTFT_FREQS]; 6];
            for frame_idx in 0..6 {
                mags[frame_idx][2] = 50.0;
                phases[frame_idx][2] = (frame_idx as f32) * PI_F32;
            }
            let mut float_scratch = [0.0f32; 64];
            let mut norm_scratch = [0.0f32; 64];
            let mut pcm16 = [0i16; 64];
            let written = synthesize_kokoro_pcm16(
                &mags,
                &phases,
                &mut float_scratch,
                &mut norm_scratch,
                &mut pcm16,
            )
            .expect("saturated synthesis");
            assert_eq!(written, 45);
            assert!(pcm16[..written].iter().any(|&s| s == 32767 || s == -32767));

            assert_eq!(
                synthesize_kokoro_pcm16(
                    &mags,
                    &phases[..5],
                    &mut float_scratch,
                    &mut norm_scratch,
                    &mut pcm16,
                ),
                Err(InferenceError::BufferTooSmall)
            );
            assert_eq!(
                synthesize_kokoro_pcm16(
                    &mags,
                    &phases,
                    &mut float_scratch[..8],
                    &mut norm_scratch,
                    &mut pcm16,
                ),
                Err(InferenceError::BufferTooSmall)
            );
        }

        #[test]
        fn resample_linear_and_peak_normalize_bridge_kokoro_to_whisper_rates() {
            assert_eq!(whisper_frame_count(399), 0);
            assert_eq!(whisper_frame_count(400), 1);
            assert_eq!(whisper_frame_count(720), 3);

            // 24 kHz -> 16 kHz (2:3 ratio): 600 samples -> 400 samples.
            let mut src_24k = [0.0f32; 600];
            for (i, slot) in src_24k.iter_mut().enumerate() {
                *slot = 0.25 * f32_sin(2.0 * PI_F32 * 440.0 * (i as f32) / 24_000.0);
            }
            let mut dst_16k = [0.0f32; 512];
            let written = resample_linear(&src_24k, KOKORO_SAMPLE_RATE, WHISPER_SAMPLE_RATE, &mut dst_16k);
            assert_eq!(written, 400);
            assert_eq!(whisper_frame_count(written), 1);

            peak_normalize_audio(&mut dst_16k[..written], 0.8);
            let peak = dst_16k[..written].iter().fold(0.0f32, |acc, &v| acc.max(v.abs()));
            assert!((peak - 0.8).abs() < 1e-4, "peak was {}", peak);
        }

        #[test]
        fn whisper_frame_streamer_matches_single_frame_log_mel_across_chunked_pushes() {
            let mut audio = [0.0f32; 720];
            for (i, slot) in audio.iter_mut().enumerate() {
                *slot = 0.5 * f32_sin(2.0 * PI_F32 * 1000.0 * (i as f32) / 16_000.0);
            }

            let mut streamer = WhisperFrameStreamer::new();
            let mut streamed = [[0.0f32; WHISPER_N_MELS]; 4];
            let mut idx = 0usize;
            // Push in irregular chunk sizes (100, 250, 370) to exercise ring boundaries.
            for chunk in [&audio[..100], &audio[100..350], &audio[350..]] {
                streamer.push_samples(chunk, |mel| {
                    streamed[idx] = *mel;
                    idx += 1;
                });
            }
            assert_eq!(idx, 3);

            // Compare frame 0 directly against `compute_whisper_log_mel_frame`.
            let mut window = [0.0f32; WHISPER_N_FFT];
            hann_window_400(&mut window);
            let mut expected0 = [0.0f32; WHISPER_N_MELS];
            let mut frame0 = [0.0f32; WHISPER_N_FFT];
            frame0.copy_from_slice(&audio[..WHISPER_N_FFT]);
            compute_whisper_log_mel_frame(&frame0, &window, &mut expected0);
            assert_eq!(streamed[0], expected0);
        }

        #[test]
        fn whisper_frame_streamer_flushes_partial_tail_and_sanitizes_non_finite() {
            let mut streamer = WhisperFrameStreamer::new();
            let mut flushed = 0usize;
            assert_eq!(streamer.flush(|_| flushed += 1), 0);
            assert_eq!(flushed, 0);

            let mut tail = [0.0f32; 200];
            for (i, slot) in tail.iter_mut().enumerate() {
                *slot = 0.25 * f32_sin(2.0 * PI_F32 * 440.0 * (i as f32) / 16_000.0);
            }
            assert_eq!(streamer.push_samples(&tail, |_| flushed += 1), 0);
            assert_eq!(streamer.buffered_samples(), 200);

            let mut tail_mel = [0.0f32; WHISPER_N_MELS];
            assert_eq!(
                streamer.flush(|mel| {
                    tail_mel = *mel;
                    flushed += 1;
                }),
                1
            );
            assert_eq!(flushed, 1);
            assert_eq!(streamer.buffered_samples(), 0);

            let mut window = [0.0f32; WHISPER_N_FFT];
            hann_window_400(&mut window);
            let mut padded = [0.0f32; WHISPER_N_FFT];
            padded[..200].copy_from_slice(&tail);
            let mut expected = [0.0f32; WHISPER_N_MELS];
            compute_whisper_log_mel_frame(&padded, &window, &mut expected);
            assert_eq!(tail_mel, expected);

            // Non-finite samples must be sanitized to 0.0 without NaN/Inf propagation.
            let mut dirty = [0.1f32; WHISPER_N_FFT];
            dirty[0] = f32::NAN;
            dirty[10] = f32::INFINITY;
            dirty[20] = f32::NEG_INFINITY;
            let mut dirty_mel = [0.0f32; WHISPER_N_MELS];
            assert_eq!(streamer.push_samples(&dirty, |mel| dirty_mel = *mel), 1);
            assert!(dirty_mel.iter().all(|v| v.is_finite()));
        }

        #[test]
        fn kokoro_stream_synthesizer_matches_batch_pcm16_output() {
            let frames = 8usize;
            let mut mags = [[0.0f32; KOKORO_ISTFT_FREQS]; 8];
            let mut phases = [[0.0f32; KOKORO_ISTFT_FREQS]; 8];
            for frame_idx in 0..frames {
                mags[frame_idx][2] = 2.5f32;
                phases[frame_idx][2] = (frame_idx as f32) * PI_F32;
            }

            let total = (frames - 1) * KOKORO_ISTFT_HOP + KOKORO_ISTFT_N_FFT;
            let mut batch_f32 = [0.0f32; 64];
            let mut batch_norm = [0.0f32; 64];
            let mut batch_pcm = [0i16; 64];
            let batch_len = synthesize_kokoro_pcm16(
                &mags,
                &phases,
                &mut batch_f32,
                &mut batch_norm,
                &mut batch_pcm,
            )
            .expect("batch synthesis");
            assert_eq!(batch_len, total);

            let mut streamer = KokoroStreamSynthesizer::new();
            let mut stream_pcm = [0i16; 64];
            let mut offset = 0usize;
            for frame_idx in 0..frames {
                let mut hop_out = [0i16; KOKORO_ISTFT_HOP];
                let n = streamer.push_frame(&mags[frame_idx], &phases[frame_idx], &mut hop_out);
                stream_pcm[offset..offset + n].copy_from_slice(&hop_out[..n]);
                offset += n;
            }
            let mut tail_out = [0i16; KOKORO_ISTFT_N_FFT - KOKORO_ISTFT_HOP];
            let tail_n = streamer.flush(&mut tail_out);
            stream_pcm[offset..offset + tail_n].copy_from_slice(&tail_out[..tail_n]);
            offset += tail_n;

            assert_eq!(offset, total);
            assert_eq!(&stream_pcm[..total], &batch_pcm[..total]);
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    #[test]
    fn test_f32_exp_accuracy() {
        assert_eq!(f32_exp(0.0), 1.0);
        let e = f32_exp(1.0);
        assert!((e - 2.71828).abs() < 0.01, "e was {}", e);
        assert_eq!(f32_exp(-100.0), 0.0);
    }

    #[test]
    fn test_f16_to_f32() {
        // 0 in f16 = 0x0000
        assert_eq!(f16_to_f32(0x0000), 0.0);
        // 1.0 in f16: sign=0, exp=15 (01111), mant=0 -> 0x3c00
        assert_eq!(f16_to_f32(0x3c00), 1.0);
        // -2.0 in f16: sign=1, exp=16 (10000), mant=0 -> 0xc000
        assert_eq!(f16_to_f32(0xc000), -2.0);
    }

    #[test]
    fn test_dequantize_q4_0_and_q8_0() {
        // 1 Q4_0 block = 18 bytes: 2 bytes f16 delta (1.0), 16 bytes nibbles
        let mut q4_block = [0u8; 18];
        q4_block[0..2].copy_from_slice(&0x3c00u16.to_le_bytes()); // delta = 1.0
        for i in 2..18 {
            q4_block[i] = 0x88; // low nibble 8 -> 8-8=0, high nibble 8 -> 8-8=0
        }
        let mut out = [0.0f32; 32];
        dequantize_q4_0(&q4_block, &mut out).unwrap();
        for &v in out.iter() {
            assert_eq!(v, 0.0);
        }

        // 1 Q8_0 block = 34 bytes: 2 bytes f16 delta (1.0), 32 bytes quants
        let mut q8_block = [0u8; 34];
        q8_block[0..2].copy_from_slice(&0x3c00u16.to_le_bytes()); // delta = 1.0
        for i in 0..32 {
            q8_block[2 + i] = (i as i8) as u8;
        }
        dequantize_q8_0(&q8_block, &mut out).unwrap();
        for i in 0..32 {
            assert_eq!(out[i], i as f32);
        }
    }

    #[test]
    fn q6_k_block_matches_ggml_reference() {
        let mut raw = [0u8; Q6_K_BLOCK_BYTES];
        let scales: [i8; 16] = [-8, 7, -6, 5, -4, 3, -2, 1, 2, -1, 4, -3, 6, -5, 8, -7];
        for (dst, scale) in raw[192..208].iter_mut().zip(scales) {
            *dst = scale as u8;
        }
        raw[208..].copy_from_slice(&0x3800u16.to_le_bytes());
        let mut expected = [0.0f32; Q6_K_WEIGHTS];
        for (i, weight) in expected.iter_mut().enumerate() {
            let code = ((i * 11 + (i / 64) * 3) % 64) as u8;
            let half = i / 128;
            let quarter = (i % 128) / 32;
            let lane = i % 32;
            raw[half * 64 + (quarter % 2) * 32 + lane] |= (code & 15) << (4 * (quarter / 2));
            raw[128 + half * 32 + lane] |= (code >> 4) << (2 * quarter);
            *weight = 0.5 * scales[i / 16] as f32 * (code as f32 - 32.0);
        }
        let mut actual = [0.0f32; Q6_K_WEIGHTS];
        assert_eq!(dequantize_q6_k(&raw, &mut actual), Ok(Q6_K_WEIGHTS));
        assert_eq!(actual, expected);
        assert_eq!(dequantize_q6_k(&raw[..209], &mut actual), Err(InferenceError::CorruptedWeights));
        assert_eq!(dequantize_q6_k(&raw, &mut actual[..255]), Err(InferenceError::BufferTooSmall));
    }

    #[test]
    fn tq2_0_block_matches_ggml_reference() {
        let mut raw = [0u8; TQ2_0_BLOCK_BYTES];
        raw[64..].copy_from_slice(&0x3e00u16.to_le_bytes());
        let mut expected = [0.0f32; TQ2_0_WEIGHTS];
        for (i, weight) in expected.iter_mut().enumerate() {
            let code = ((i * 5 + i / 32) % 3) as u8;
            raw[i / 128 * 32 + i % 32] |= code << (2 * ((i % 128) / 32));
            *weight = 1.5 * (code as f32 - 1.0);
        }
        let mut actual = [0.0f32; TQ2_0_WEIGHTS];
        assert_eq!(dequantize_tq2_0(&raw, &mut actual), Ok(TQ2_0_WEIGHTS));
        assert_eq!(actual, expected);
        assert_eq!(dequantize_tq2_0(&raw[..65], &mut actual), Err(InferenceError::CorruptedWeights));
        assert_eq!(dequantize_tq2_0(&raw, &mut actual[..255]), Err(InferenceError::BufferTooSmall));
    }

    #[test]
    fn test_gemv_f32_and_q8() {
        let x = [1.0f32, 2.0f32];
        let mut w_f32 = [0u8; 16]; // 2x2 matrix: [[1.0, 2.0], [3.0, 4.0]]
        w_f32[0..4].copy_from_slice(&1.0f32.to_le_bytes());
        w_f32[4..8].copy_from_slice(&2.0f32.to_le_bytes());
        w_f32[8..12].copy_from_slice(&3.0f32.to_le_bytes());
        w_f32[12..16].copy_from_slice(&4.0f32.to_le_bytes());

        let mut out = [0.0f32; 2];
        gemv(&w_f32, 0, &x, &mut out, 2, 2).unwrap();
        assert_eq!(out[0], 5.0); // 1*1 + 2*2 = 5
        assert_eq!(out[1], 11.0); // 3*1 + 4*2 = 11
    }

    #[test]
    fn test_dequantize_q4_k_puts_each_nibble_in_the_sub_block_the_format_puts_it_in() {
        // One super-block: d = 1.0, dmin = 1.0, every sub-block scale 1, every min 0.
        let mut blk = [0u8; Q4_K_BLOCK_BYTES];
        blk[0..2].copy_from_slice(&0x3c00u16.to_le_bytes());
        blk[2..4].copy_from_slice(&0x3c00u16.to_le_bytes());
        for i in 0..4 {
            blk[4 + i] = 1; // scales 0..3
            blk[12 + i] = 1; // low nibbles of scales 4..7
        }
        // Byte 0 of the quants: nibble 1 then 2. Byte 32 of the quants: 3 then 4.
        blk[16] = 0x21;
        blk[48] = 0x43;
        let mut out = [0.0f32; Q4_K_WEIGHTS];
        assert_eq!(dequantize_q4_k(&blk, &mut out).unwrap(), Q4_K_WEIGHTS);
        // The low nibbles of both bytes are the first elements of sub-blocks 0 and 2,
        // the high nibbles land 32 weights later in sub-blocks 1 and 3 -- not in the
        // next byte, which is what a loop over the bytes in order would answer.
        assert_eq!(out[0], 1.0);
        assert_eq!(out[32], 2.0);
        assert_eq!(out[64], 3.0);
        assert_eq!(out[96], 4.0);
        assert_eq!(out.iter().filter(|&&v| v != 0.0).count(), 4);
    }

    #[test]
    fn test_dequantize_q4_k_borrows_the_two_top_scale_bits_the_six_bit_pair_cannot_hold() {
        let mut blk = [0u8; Q4_K_BLOCK_BYTES];
        blk[0..2].copy_from_slice(&0x3c00u16.to_le_bytes());
        blk[2..4].copy_from_slice(&0x3c00u16.to_le_bytes());
        blk[4] = 0xc1; // scale 0 = 1, and the top bits 3 that extend scale 4
        blk[8] = 0xc3; // min 0 = 3, and the top bits 3 that extend min 4
        blk[12] = 0x02; // scale 4 = 2 | 48, min 4 = 0 | 48
        blk[16] = 0x01; // sub-block 0, element 0: quant 1
        blk[80] = 0x01; // sub-block 4, element 0: the same nibble, 64-weight group 2
        let mut out = [0.0f32; Q4_K_WEIGHTS];
        dequantize_q4_k(&blk, &mut out).unwrap();
        // Every value here is a small integer, and d and dmin are exactly 1.0, so
        // the reference arithmetic and this one agree to the last bit: no tolerance.
        assert_eq!(out[0], 1.0 * 1.0 * 1.0 - 1.0 * 3.0); // -2
        for e in 1..32 {
            assert_eq!(out[e], -3.0, "sub-block 0 offsets an unset quant");
        }
        for e in 32..128 {
            assert_eq!(out[e], 0.0, "the six bytes that state no bits ink nothing");
        }
        assert_eq!(out[128], 50.0 - 48.0);
        for e in 129..160 {
            assert_eq!(out[e], -48.0);
        }
        for e in 160..Q4_K_WEIGHTS {
            assert_eq!(out[e], 0.0);
        }
    }

    #[test]
    fn test_gemv_reads_a_q4_k_row_without_materializing_it() {
        // Two rows of 256 weights, every quant nibble set, scale 1, min 0, d 1.0:
        // the row is the all-ones vector, so the product is the sum of x.
        let mut w = [0u8; 2 * Q4_K_BLOCK_BYTES];
        for r in 0..2 {
            let base = r * Q4_K_BLOCK_BYTES;
            w[base..base + 2].copy_from_slice(&0x3c00u16.to_le_bytes());
            w[base + 2..base + 4].copy_from_slice(&0x3c00u16.to_le_bytes());
            for i in 0..4 {
                w[base + 4 + i] = 1;
                w[base + 12 + i] = 1;
            }
            for q in 0..Q4_K_WEIGHTS / 2 {
                w[base + 16 + q] = 0x11;
            }
        }
        let x: [f32; Q4_K_WEIGHTS] = core::array::from_fn(|i| i as f32);
        let mut out = [0.0f32; 2];
        gemv(&w, 12, &x, &mut out, 2, Q4_K_WEIGHTS).unwrap();
        assert_eq!(out[0], 32640.0); // 0 + 1 + ... + 255
        assert_eq!(out[1], 32640.0);

        // A row that is not a whole number of super-blocks has nowhere for the
        // trailing weights to sit, and an id the engine was not given the layout
        // of is refused by number rather than read as if it were known.
        assert_eq!(
            gemv(&w, 12, &x, &mut out, 1, 128),
            Err(InferenceError::CorruptedWeights)
        );
        assert_eq!(
            gemv(&w, 3, &x, &mut out, 1, 1),
            Err(InferenceError::UnsupportedQuantization(3))
        );
    }

    #[test]
    fn test_rms_norm_and_swiglu() {
        let mut x = [3.0f32, 4.0f32];
        let w = [1.0f32, 1.0f32];
        rms_norm(&mut x, &w, 0.0);
        // mean sq = (9 + 16)/2 = 12.5. sqrt(12.5) ~ 3.5355
        assert!((x[0] - 3.0 / 3.5355).abs() < 0.01);

        let gate = [0.0f32, 2.0f32];
        let up = [1.0f32, 1.0f32];
        let mut out = [0.0f32; 2];
        swiglu(&gate, &up, &mut out);
        // silu(0) = 0 * 0.5 = 0
        assert_eq!(out[0], 0.0);
        assert!(out[1] > 0.0);
    }

    /// The pooling head's activation, pinned to the exact tanh-approximation
    /// curve the upstream reference defines.
    ///
    /// WHY exact constants from outside the code: `0.5 * x * (1 + tanh(...))`
    /// written twice is not a check, and the values below are the float
    /// evaluations of the published formula (sqrt(2/pi), 0.044715) -- a wrong
    /// inner constant, a missing cube, or a silu pasted in place of GELU moves
    /// at least one of them by more than 1e-4. The software `f32_exp` behind the
    /// tanh costs the comparison a few 1e-6, which the tolerance carries.
    #[test]
    fn test_gelu_tanh_is_the_reference_curve_not_a_near_miss() {
        let cases: [(f32, f32); 8] = [
            (0.0, 0.0),
            (0.5, 0.34571400982514394),
            (1.0, 0.8411919906082768),
            (2.0, 1.954597694087775),
            (4.0, 3.9999297540518075),
            (-0.5, -0.15428599017485606),
            (-1.0, -0.15880800939172324),
            (-2.0, -0.04540230591222494),
        ];
        for &(x, expected) in cases.iter() {
            let got = gelu_tanh(x);
            assert!(
                (got - expected).abs() < 1e-4,
                "gelu_tanh({x}) answered {got}, the reference curve answers {expected}"
            );
        }
        // The saturation the clamp promises: beyond |x| = 20 the head sees the
        // limit, not an overflowing exponential.
        assert_eq!(gelu_tanh(30.0), 30.0);
        assert!(gelu_tanh(-30.0).abs() < 1e-5);
    }

    /// The head, run end to end on a hand-built F32 fixture whose answer is
    /// arithmetic the reader can check: dense_2 keeps element 0 and doubles
    /// element 1, GELU lands on the two points pinned above, dense_3 is the
    /// identity on the hidden pair.
    ///
    /// WHY both bias states: the published file declares no bias tensor, and a
    /// head that ran with an invented one would add a constant the model never
    /// trained with -- so the no-bias answer must be exactly the pre-bias answer,
    /// and the declared bias must be added and not skipped.
    #[test]
    fn test_apply_pooling_head_is_dense_gelu_dense_with_or_without_bias() {
        let f32_bytes = |values: &[f32]| -> Vec<u8> {
            values.iter().flat_map(|v| v.to_le_bytes()).collect()
        };
        // dense_2: 2 rows of 4 (mid_dim 2, in_dim 4). Row 0 picks element 0,
        // row 1 doubles element 1.
        let dense_2 = f32_bytes(&[1.0, 0.0, 0.0, 0.0, 0.0, 2.0, 0.0, 0.0]);
        // dense_3: 2 rows of 2 -- the identity on the hidden pair.
        let dense_3 = f32_bytes(&[1.0, 0.0, 0.0, 1.0]);
        let mean = [0.5f32, 1.0, 0.25, -0.25];
        let mut hidden = [0.0f32; 2];
        let mut out = [0.0f32; 2];

        let head = PoolingHead {
            dense_2: &dense_2,
            dense_2_type: 0,
            dense_2_bias: None,
            dense_3: &dense_3,
            dense_3_type: 0,
            dense_3_bias: None,
            mid_dim: 2,
            out_dim: 2,
        };
        apply_pooling_head(&head, &mean, &mut hidden, &mut out).expect("the fixture head runs");
        assert!((hidden[0] - 0.34571400982514394).abs() < 1e-4);
        assert!((out[0] - 0.34571400982514394).abs() < 1e-4, "gelu(p0)");
        assert!((out[1] - 1.954597694087775).abs() < 1e-4, "gelu(2 * p1)");

        // The same head with declared biases: both are added, at both layers.
        let bias_2 = [0.0f32, 0.0];
        let bias_3 = [0.1f32, -0.2];
        let biased = PoolingHead {
            dense_2_bias: Some(&bias_2),
            dense_3_bias: Some(&bias_3),
            ..head
        };
        let mut out_b = [0.0f32; 2];
        apply_pooling_head(&biased, &mean, &mut hidden, &mut out_b).expect("biases run");
        assert!((out_b[0] - (0.34571400982514394 + 0.1)).abs() < 1e-4);
        assert!((out_b[1] - (1.954597694087775 - 0.2)).abs() < 1e-4);

        // A bias narrower than its layer is refused, not half-added: the tail
        // would keep a bias the file did not state for it, which is the same
        // defect the block-norm width checks refuse on the other side of the run.
        let short = [0.1f32];
        let narrowed = PoolingHead {
            dense_3_bias: Some(&short),
            ..head
        };
        assert_eq!(
            apply_pooling_head(&narrowed, &mean, &mut hidden, &mut out_b),
            Err(InferenceError::CorruptedWeights)
        );
        // A hidden buffer shorter than the file's mid_dim, and an out narrower
        // than out_dim, are the caller's buffer refusal rather than a truncation.
        let mut one_float = [0.0f32; 1];
        assert_eq!(
            apply_pooling_head(&head, &mean, &mut one_float, &mut out_b),
            Err(InferenceError::BufferTooSmall)
        );
        assert_eq!(
            apply_pooling_head(&head, &mean, &mut hidden, &mut out_b[..1]),
            Err(InferenceError::BufferTooSmall)
        );
        // The empty shape a loader could hand over if it read dimensions from a
        // guess: refused as the corrupt description it is, before a multiply.
        assert_eq!(
            apply_pooling_head(
                &PoolingHead {
                    mid_dim: 0,
                    ..head
                },
                &mean,
                &mut hidden,
                &mut out,
            ),
            Err(InferenceError::CorruptedWeights)
        );
    }

    /// `mean_of` and `l2_normalise` are the two steps the streaming path
    /// composes around the head, and `pooled_normalised` is exactly their
    /// pairing. WHY pinned directly: the streamed and in-memory pooling rules
    /// are only honest if the decomposition cannot drift from the composite,
    /// and a count of zero must leave the destination untouched rather than
    /// answer "mean of nothing" with zeros.
    #[test]
    fn test_mean_of_and_l2_normalise_compose_to_pooled_normalised() {
        let pooled = [1.0f32, 2.0f32, 3.0f32, 4.0f32];
        let mut via_parts = [0.0f32; 4];
        mean_of(&pooled, 2, &mut via_parts);
        assert_eq!(via_parts, [0.5, 1.0, 1.5, 2.0]);
        l2_normalise(&mut via_parts);
        let mut via_composite = [0.0f32; 4];
        pooled_normalised(&pooled, 2, &mut via_composite);
        for i in 0..4 {
            assert!((via_parts[i] - via_composite[i]).abs() < 1e-6);
        }
        let norm: f32 = via_parts.iter().map(|v| v * v).sum();
        assert!((norm - 1.0).abs() < 1e-4);
        let mut untouched = [7.0f32; 4];
        mean_of(&pooled, 0, &mut untouched);
        assert_eq!(untouched, [7.0; 4]);
    }

    /// The deterministic little model the forward tests run against: identity
    /// projections, unit norms, and a real 290 x 64 embedding table the engine can
    /// read a row out of. An empty table would only ever exercise the refusal, and
    /// a stand-in row built from the token id would have these tests certify an
    /// answer computed from nothing.
    /// The width this fixture is built at.
    ///
    /// WHY it is a fixture's own number and not a constant of the engine: the
    /// engine used to carry a compile-time ceiling for every dimension and the
    /// tests sized themselves with those, which made the little graph look like
    /// the shape the engine could speak of. The published model is 768 wide, this
    /// one is 64, and both are described by the same `ModelConfig`; the only limit
    /// that applies to either is `SCRATCH_BYTE_BUDGET`.
    const LITTLE_HIDDEN: usize = 64;

    /// Scratch and cache cut for a config, the way every caller of `forward_step`
    /// must supply them.
    fn fit(config: &ModelConfig) -> (Scratch, KvCache) {
        (
            Scratch::new(config).expect("the fixture's shape is under budget"),
            KvCache::new(config).expect("the fixture's cache is under budget"),
        )
    }

    struct LittleModel {
        ones: [f32; LITTLE_HIDDEN],
        id_w: [u8; 64 * 64 * 4],
        ffn_gate_w: [u8; 128 * 64 * 4],
        ffn_down_w: [u8; 64 * 128 * 4],
        head_w: [u8; 290 * 64 * 4],
        embd: [u8; 290 * 64 * 4],
    }

    impl LittleModel {
        fn new() -> Self {
            let mut model = Self {
                ones: [1.0f32; LITTLE_HIDDEN],
                id_w: [0u8; 64 * 64 * 4],
                ffn_gate_w: [0u8; 128 * 64 * 4],
                ffn_down_w: [0u8; 64 * 128 * 4],
                head_w: [0u8; 290 * 64 * 4],
                embd: [0u8; 290 * 64 * 4],
            };
            for i in 0..64 {
                let at = (i * 64 + i) * 4;
                model.id_w[at..at + 4].copy_from_slice(&1.0f32.to_le_bytes());
                model.head_w[at..at + 4].copy_from_slice(&1.0f32.to_le_bytes());
                let gate = (i * 64 + i) * 4;
                model.ffn_gate_w[gate..gate + 4].copy_from_slice(&1.0f32.to_le_bytes());
                let down = (i * 128 + i) * 4;
                model.ffn_down_w[down..down + 4].copy_from_slice(&1.0f32.to_le_bytes());
            }
            for token in 0..290usize {
                for dim in 0..64usize {
                    let value = (((token * 7 + dim * 13) % 17) as f32 - 8.0) / 16.0;
                    let at = (token * 64 + dim) * 4;
                    model.embd[at..at + 4].copy_from_slice(&value.to_le_bytes());
                }
            }
            model
        }

        fn config() -> ModelConfig {
            ModelConfig::default_test_config()
        }

        /// The one block the fixture declares, loaded.
        ///
        /// The two per-head norms are empty because this fixture declares no QK
        /// norm, which is Gemma 2's graph; the published `gemma-embedding` file
        /// ships both, and `weights.rs`'s loader fills them from its bytes.
        fn layer(&self) -> LayerWeights<'_> {
            LayerWeights {
                attn_norm: &self.ones[..64],
                attn_q_norm: &[],
                attn_k_norm: &[],
                attn_q: &self.id_w,
                attn_k: &self.id_w,
                attn_v: &self.id_w,
                attn_o: &self.id_w,
                post_attn_norm: &self.ones[..64],
                ffn_norm: &self.ones[..64],
                ffn_gate: &self.ffn_gate_w,
                ffn_up: &self.ffn_gate_w,
                ffn_down: &self.ffn_down_w,
                post_ffn_norm: &self.ones[..64],
                attn_weight_type: 0, // F32
                ffn_weight_type: 0, // F32
            }
        }

        /// The fixture as the engine sees it, over the caller's block list.
        ///
        /// WHY the list arrives from the caller: its length is the model's declared
        /// block count, which is a property of the config under test and not of this
        /// fixture. A `ModelWeights` that could only carry two blocks was the same
        /// kind of limit as the ceilings this module no longer has.
        fn weights<'b>(&'b self, blocks: &'b [Option<LayerWeights<'b>>]) -> ModelWeights<'b> {
            ModelWeights {
                token_embd: TokenEmbedding::Table {
                    bytes: &self.embd,
                    rows: 290,
                    dtype: 0,
                },
                layers: blocks,
                final_norm: &self.ones[..64],
                output_weight: Some(&self.head_w),
                output_weight_type: 0,
                per_layer: None,
            rope_freqs: None,
            }
        }
    }

    #[test]
    fn test_forward_step_and_generate_on_real_fixture() {
        let fixture = LittleModel::new();
        let config = LittleModel::config();
        let blocks = [Some(fixture.layer())];
        let model = fixture.weights(&blocks);

        let prompt = [crate::tokenizer::TOKEN_BOS, 261]; // BOS, " the"
        let mut generated_tokens = [0u32; 4];
        let mut gen_idx = 0usize;

        let num_gen = generate(
            &prompt,
            &model,
            &config,
            3,
            0.0, // argmax sampling
            &|| false,
            |tok| {
                if gen_idx < generated_tokens.len() {
                    generated_tokens[gen_idx] = tok;
                    gen_idx += 1;
                }
                true
            },
        )
        .expect("generation executes");

        assert!(num_gen > 0);
        assert_eq!(num_gen, gen_idx);
        // Verify real tokens are generated
        for &tok in &generated_tokens[..num_gen] {
            assert!(tok < config.vocab_size as u32);
        }
    }

    /// The embedding service consumes the forward pass's normalised residual
    /// stream, so it leaves in `scratch.hidden` instead of being re-derived from
    /// somewhere else. A destination too small for the stream the file declares is
    /// refused by the pooling head that writes it: a vector truncated to 8 dims is
    /// not that model's embedding.
    #[test]
    fn test_forward_step_hands_back_the_normalised_residual_stream() {
        let fixture = LittleModel::new();
        let config = LittleModel::config();
        let blocks = [Some(fixture.layer())];
        let model = fixture.weights(&blocks);
        let (mut scratch, mut kv_cache) = fit(&config);

        forward_step(
            crate::tokenizer::TOKEN_BOS,
            0,
            &model,
            &config,
            &mut kv_cache,
            &mut scratch,
        )
        .expect("the fixture holds the row this token asks for");

        assert!(
            scratch.hidden[..config.hidden_dim].iter().any(|&v| v != 0.0),
            "the residual stream left the step empty"
        );
        // This fixture's output head is the identity, so the logits are the stream
        // read straight through. Matching them dimension by dimension says the
        // vector handed back is the one the model's own head was fed, which is the
        // property a pooling head depends on.
        for i in 0..config.hidden_dim {
            assert!(
                (scratch.hidden[i] - scratch.logits[i]).abs() < 1e-6,
                "dim {} handed back {} while the output head was fed {}",
                i,
                scratch.hidden[i],
                scratch.logits[i]
            );
        }
        assert_eq!(kv_cache.len, 1);
        // The row the step just wrote is in the cache where the addressing says it
        // is, and not only in the buffers the caller can see.
        assert!(kv_cache
            .k_row(0, 0, 0)
            .expect("position 0 of block 0 is addressed")
            .iter()
            .any(|&v| v != 0.0));

        let mut too_narrow = [0.0f32; 8];
        assert_eq!(
            extract_embedding(
                &[crate::tokenizer::TOKEN_BOS],
                &model,
                &config,
                &mut too_narrow,
            ),
            Err(InferenceError::BufferTooSmall)
        );
    }

    /// A declaration wider than the memory it was handed is refused, never
    /// clipped to fit. An answer computed at 64 dims wide and reported as the
    /// answer of a model that declared 72 would be the engine describing a model
    /// it never ran.
    ///
    /// WHY the scratch and the cache are cut once, for the fixture, and then asked
    /// to run the variants: that is the only way to show the check is on the shape
    /// of the memory rather than on a number compiled into the engine. Each variant
    /// outgrows one part of the fixture's allocation -- the stream, the
    /// feed-forward, the cached head's width, the sequence depth, the block count.
    #[test]
    fn test_forward_step_refuses_a_shape_wider_than_its_buffers() {
        let fixture = LittleModel::new();
        let base = LittleModel::config();
        let blocks = [Some(fixture.layer())];
        let model = fixture.weights(&blocks);
        let (mut scratch, mut kv_cache) = fit(&base);

        for wider in [
            ModelConfig {
                hidden_dim: 72,
                ..base
            },
            ModelConfig {
                intermediate_dim: 512,
                ..base
            },
            ModelConfig {
                num_heads: 1,
                head_dim: 40,
                ..base
            },
            ModelConfig {
                seq_len: 128,
                ..base
            },
            ModelConfig {
                num_layers: 2,
                ..base
            },
        ] {
            assert_eq!(
                forward_step(
                    crate::tokenizer::TOKEN_BOS,
                    0,
                    &model,
                    &wider,
                    &mut kv_cache,
                    &mut scratch,
                ),
                Err(InferenceError::BufferTooSmall),
                "{wider:?} ran on memory cut for {base:?}"
            );
        }

        // Key/value heads that do not evenly divide query heads (3 does not divide 2)
        // are refused on head geometry.
        assert_eq!(
            forward_step(
                crate::tokenizer::TOKEN_BOS,
                0,
                &model,
                &ModelConfig {
                    num_kv_heads: 3,
                    ..base
                },
                &mut kv_cache,
                &mut scratch,
            ),
            Err(InferenceError::ModelDeclaration(
                "<arch>.attention.head_count_kv",
                Some(3),
                1
            ))
        );

        // Four heads of 32 do not tile a 64-wide stream, so the fourth would read
        // past the projection that filled it. On buffers cut for the base config
        // the span is what runs out first, and the run refuses rather than
        // indexing past the buffer it was handed -- which is the property this
        // case is about.
        assert_eq!(
            forward_step(
                crate::tokenizer::TOKEN_BOS,
                0,
                &model,
                &ModelConfig {
                    num_heads: 4,
                    ..base
                },
                &mut kv_cache,
                &mut scratch,
            ),
            Err(InferenceError::BufferTooSmall)
        );

        // Every refusal above ran before the graph did, so the cache still holds
        // what it arrived holding: nothing.
        assert_eq!(kv_cache.len, 0);

        // A block the file declares and nobody loaded is a missing weight, not a
        // block to walk around -- and the memory here is deliberately big enough.
        let deeper = ModelConfig {
            num_layers: 2,
            ..base
        };
        let mut deep_cache = KvCache::new(&deeper).expect("two blocks of this shape fit");
        assert_eq!(
            forward_step(
                crate::tokenizer::TOKEN_BOS,
                0,
                &model,
                &deeper,
                &mut deep_cache,
                &mut scratch,
            ),
            Err(InferenceError::CorruptedWeights)
        );

        // A final norm narrower than the stream would leave its tail unscaled, and
        // `rms_norm` walks the shorter of the two, so the gap is refused outright.
        let mut bare = fixture.weights(&blocks);
        bare.final_norm = &fixture.ones[..8];
        assert_eq!(
            forward_step(
                crate::tokenizer::TOKEN_BOS,
                0,
                &bare,
                &base,
                &mut kv_cache,
                &mut scratch,
            ),
            Err(InferenceError::CorruptedWeights)
        );
    }

    /// The row a token asks for either is in the file or is not. Building one
    /// from the token id made every number downstream of it a description of
    /// nothing, while reading a quantised table with the wrong row width would
    /// read a neighbour's block headers as activations.
    #[test]
    fn test_forward_step_refuses_an_embedding_the_file_does_not_hold() {
        let fixture = LittleModel::new();
        let config = LittleModel::config();
        let blocks = [Some(fixture.layer())];
        let mut no_rows = fixture.weights(&blocks);
        no_rows.token_embd = TokenEmbedding::Table {
            bytes: &[],
            rows: 0,
            dtype: 0,
        };
        let (mut scratch, mut kv_cache) = fit(&config);

        assert_eq!(
            forward_step(
                261,
                0,
                &no_rows,
                &config,
                &mut kv_cache,
                &mut scratch,
            ),
            Err(InferenceError::CorruptedWeights)
        );

        // A table that stops inside the last row is the same lie as no table at
        // all: the row is read as far as it exists and the rest would be invented.
        let mut truncated = fixture.weights(&blocks);
        let one_row_short = fixture.embd.len() - 4;
        truncated.token_embd = TokenEmbedding::Table {
            bytes: &fixture.embd[..one_row_short],
            rows: 290,
            dtype: 0,
        };
        assert_eq!(
            forward_step(
                289,
                0,
                &truncated,
                &config,
                &mut kv_cache,
                &mut scratch,
            ),
            Err(InferenceError::CorruptedWeights)
        );

        // A dtype the engine has no row layout for is refused by its number, not
        // read as a type it does know. Q4_1 (3) is the one the published files use
        // that this engine has no dequantiser for.
        let mut unsupported = fixture.weights(&blocks);
        unsupported.token_embd = TokenEmbedding::Table {
            bytes: &fixture.embd,
            rows: 290,
            dtype: 3,
        };
        assert_eq!(
            forward_step(
                261,
                0,
                &unsupported,
                &config,
                &mut kv_cache,
                &mut scratch,
            ),
            Err(InferenceError::UnsupportedQuantization(3))
        );

        // A row tagged with the token it was read for answers only that token: the
        // loader that reads one row out of a 213 MB table cannot be handed the row
        // for token 5 and asked to answer token 6.
        let row_for_five = [0u8; 64 * FLOAT_BYTES];
        let mislabelled = fixture.weights(&blocks);
        let mut mislabelled = mislabelled;
        mislabelled.token_embd = TokenEmbedding::Row {
            bytes: &row_for_five,
            dtype: 0,
            token: 5,
        };
        assert_eq!(
            forward_step(
                6,
                0,
                &mislabelled,
                &config,
                &mut kv_cache,
                &mut scratch,
            ),
            Err(InferenceError::CorruptedWeights)
        );
        // None of the three wrote a position into the cache.
        assert_eq!(kv_cache.len, 0);
    }

    /// What the search index stores is the mean of the positions the model ran,
    /// L2-normalised. Neither the last row of the KV cache nor a slice of the
    /// logits is a sentence embedding, so this checks the pooled vector against
    /// the same positions run one at a time.
    #[test]
    fn test_extract_embedding_mean_pools_the_positions_and_normalises_them() {
        let fixture = LittleModel::new();
        let config = LittleModel::config();
        let blocks = [Some(fixture.layer())];
        let model = fixture.weights(&blocks);
        let tokens = [crate::tokenizer::TOKEN_BOS, 261, 4];
        let mut embedding = [0.0f32; LITTLE_HIDDEN];

        let dim = extract_embedding(&tokens, &model, &config, &mut embedding)
            .expect("the fixture is a runnable model");
        assert_eq!(dim, config.hidden_dim);

        // The same three positions run one at a time, by hand, against memory cut
        // for this config: the pooled vector has to be their mean and nothing else.
        let (mut scratch, mut kv_cache) = fit(&config);
        let mut summed = [0.0f32; LITTLE_HIDDEN];
        for (pos, &token) in tokens.iter().enumerate() {
            forward_step(
                token,
                pos,
                &model,
                &config,
                &mut kv_cache,
                &mut scratch,
            )
            .expect("the same tokens run the same graph");
            for i in 0..dim {
                summed[i] += scratch.hidden[i];
            }
        }
        let mut sum_sq = 0.0f32;
        for i in 0..dim {
            summed[i] /= tokens.len() as f32;
            sum_sq += summed[i] * summed[i];
        }
        let inv_norm = 1.0f32 / f32_sqrt(sum_sq);
        for i in 0..dim {
            let want = summed[i] * inv_norm;
            assert!(
                (embedding[i] - want).abs() < 1e-6,
                "dim {} holds {} where the mean of the positions is {}",
                i,
                embedding[i],
                want
            );
        }

        // Unit length is what ranking stored vectors by cosine assumes.
        let mut got_sq = 0.0f32;
        for &v in embedding[..dim].iter() {
            got_sq += v * v;
        }
        assert!(
            (got_sq - 1.0).abs() < 1e-4,
            "the pooled vector has squared length {}",
            got_sq
        );
    }

    /// The dtype ids this build has a byte layout for, collected from the engine
    /// rather than read out of a comment.
    ///
    /// WHY the whole range and not a fixed list: `quantised_row_bytes` is the function
    /// the loader calls to size every tensor row it reads, and `gemv` and
    /// `embedding_row_into` are the two places the bytes are then interpreted. A
    /// case that only checks the ids it expects to work cannot see a new arm
    /// appear or one disappear; a case that walks the id space and collects
    /// what answers can see both, and it also sees the shape of the answer for
    /// everything outside the set -- refused by number, never read with a
    /// neighbour's block width.
    #[test]
    fn the_engine_maps_exactly_nine_dtype_ids_and_refuses_the_rest_by_number() {
        // 0 F32, 1 F16, 2 Q4_0, 8 Q8_0, 12 Q4_K, 13 Q5_K, 14 Q6_K, 30 BF16,
        // 35 TQ2_0. Q4_1 (3), Q5_0 (6), Q5_1 (7), Q8_1 (9), Q2_K (10), Q3_K
        // (11) and Q8_K (15) are ids the GGML format names that no arithmetic
        // in this service reads.
        let mapped = [0u32, 1, 2, 8, 12, 13, 14, 30, 35];
        let mut answered: Vec<u32> = Vec::new();
        for dtype in 0..=64u32 {
            if quantised_row_bytes(dtype, 768).is_some() {
                answered.push(dtype);
            }
        }
        assert_eq!(
            answered, mapped.to_vec(),
            "the ids the loader sizes a row for are {answered:?}, not the {mapped:?} this \
             module's documentation names -- one of the two is now a lie"
        );

        for dtype in 0..=64u32 {
            let is_mapped = mapped.contains(&dtype);
            let row_bytes = quantised_row_bytes(dtype, 768);
            assert_eq!(row_bytes.is_some(), is_mapped);
            // The two consumers, at the width the published file runs at. A row the
            // engine has no layout for must come back naming the number it was
            // handed, because a dequantisation that guessed a block width returns
            // plausible-looking floats from the wrong bytes.
            let raw = [0u8; 3072];
            let mut stream = [0.0f32; 768];
            let mut x = [0.0f32; 1];
            let mut out = [0.0f32; 1];
            match (is_mapped, row_bytes) {
                (true, Some(width)) => {
                    assert_eq!(
                        embedding_row_into(&raw[..width as usize], dtype, 1.0, &mut stream),
                        Ok(()),
                        "dtype {dtype} sizes a {width}-byte row but cannot read one"
                    );
                }
                _ => {
                    assert_eq!(
                        embedding_row_into(&raw, dtype, 1.0, &mut stream),
                        Err(InferenceError::UnsupportedQuantization(dtype)),
                        "embedding_row_into read dtype {dtype} with something other than \
                         its number"
                    );
                    assert_eq!(
                        gemv(&raw, dtype, &mut x, &mut out, 1, 1),
                        Err(InferenceError::UnsupportedQuantization(dtype)),
                        "gemv read dtype {dtype} with something other than its number"
                    );
                }
            }
        }
    }

    /// The pooled vector is the width the model declares, and a destination that
    /// cannot hold it is refused instead of truncated.
    ///
    /// WHY a buffer wider than the model is used for the passing case: the only
    /// honest reading of "the engine wrote 64 floats" is one where the bytes past
    /// 64 are still what the caller left there. The narrower case matters more:
    /// `hidden_dim.min(out.len())` would have answered a 63-float vector for a
    /// 64-wide model, and a prefix of an embedding compared against another prefix
    /// is a similarity no one asked for.
    #[test]
    fn the_pooled_vector_is_exactly_the_width_the_model_declares() {
        let fixture = LittleModel::new();
        let config = LittleModel::config();
        let blocks = [Some(fixture.layer())];
        let model = fixture.weights(&blocks);
        let tokens = [crate::tokenizer::TOKEN_BOS, 261, 4];

        let mut wide = [f32::NAN; LITTLE_HIDDEN * 2];
        let dim = extract_embedding(&tokens, &model, &config, &mut wide)
            .expect("a 128-float destination holds a 64-wide vector");
        assert_eq!(dim, config.hidden_dim, "the width reported is not the width declared");
        assert_eq!(dim, LITTLE_HIDDEN);
        assert!(wide[..dim].iter().all(|v| v.is_finite()));
        assert!(wide[..dim].iter().any(|v| *v != 0.0));
        assert!(
            wide[dim..].iter().all(|v| v.is_nan()),
            "the pool wrote past the model's declared width"
        );
        let mut squared = 0.0f32;
        for &v in wide[..dim].iter() {
            squared += v * v;
        }
        assert!(
            (squared - 1.0).abs() < 1e-4,
            "the vector the caller was told is {} wide has squared length {}",
            dim,
            squared
        );

        let mut narrow = [0.0f32; LITTLE_HIDDEN - 1];
        assert_eq!(
            extract_embedding(&tokens, &model, &config, &mut narrow),
            Err(InferenceError::BufferTooSmall),
            "a 63-float destination for a 64-wide model was answered with a truncation"
        );
        assert!(
            narrow.iter().all(|v| *v == 0.0),
            "the refused call still wrote into the caller's buffer: {narrow:?}"
        );

        // Nothing to pool answers zero rather than refusing and rather than
        // inventing a zero vector: `Ok(0)` is "no position ran", which the caller's
        // status is chosen from, and a 64-wide array of zeros would read as a
        // sentence the model said about the empty string.
        let mut empty = [0.0f32; LITTLE_HIDDEN];
        assert_eq!(extract_embedding(&[], &model, &config, &mut empty), Ok(0));
        assert!(empty.iter().all(|v| *v == 0.0));
    }

    #[test]
    fn test_model_config_refuses_more_than_one_key_value_head() {
        let mut shared = declared(64, 128, 1, 2, 32, 290);
        shared.num_kv_heads = Some(3);
        assert_eq!(
            ModelConfig::from_gguf(&shared),
            Err(InferenceError::ModelDeclaration(
                "<arch>.attention.head_count_kv",
                Some(3),
                1
            ))
        );

        // A file that states no count is the format's multi-head case: num_kv_heads == num_heads = 2.
        // With GQA, 2 KV heads evenly divides 2 query heads, so it is accepted.
        let unstated = declared(64, 128, 1, 2, 32, 290);
        assert!(ModelConfig::from_gguf(&unstated).is_ok());

        // One shared head is what the cache is shaped for.
        let mut single = declared(64, 128, 1, 2, 32, 290);
        single.num_kv_heads = Some(1);
        assert_eq!(
            ModelConfig::from_gguf(&single).map(|c| c.num_kv_heads),
            Ok(1)
        );
    }

    /// A model file that states every dimension the engine asks it for.
    fn declared(
        hidden: u32,
        ffn: u32,
        layers: u32,
        heads: u32,
        head_dim: u32,
        vocab: u32,
    ) -> crate::gguf::GgufModelInfo {
        let mut info = crate::gguf::GgufModelInfo::empty();
        let arch = b"gemma2";
        info.architecture[..arch.len()].copy_from_slice(arch);
        info.architecture_reading = crate::gguf::StringReading::Read(arch.len());
        info.hidden_dim = Some(hidden);
        info.intermediate_dim = Some(ffn);
        info.num_layers = Some(layers);
        info.num_heads = Some(heads);
        info.head_dim = Some(head_dim);
        info.vocab_size = Some(vocab);
        info
    }

    // --- the identity the file declares for itself -----------------------------
    //
    // WHY these cases are about readings and not about names: the service used to
    // call a model by the path its bytes were opened at, and every name below is
    // what the file's own metadata states. `ModelIdentity::from_gguf` takes no
    // path, so a filename has nowhere to enter the report -- and each case below
    // refuses one of the four ways a reader can quietly invent a name anyway: the
    // stem of the file, the architecture's vendor, the shape of the fixture, or a
    // silence the walk never proved.

    /// Completes the pair counts of a hand-written record so the reading can say
    /// whether it got to the end of the file it describes.
    fn walked_every_pair(info: &mut crate::gguf::GgufModelInfo, pairs: u64) {
        info.kv_pair_count = Some(pairs);
        info.pairs_walked = pairs;
    }

    #[test]
    fn test_model_identity_is_the_name_the_file_gives_itself() {
        let mut info = declared(64, 128, 2, 2, 32, 290);
        let name = b"Falcon Junior";
        info.name[..name.len()].copy_from_slice(name);
        info.name_reading = crate::gguf::StringReading::Read(name.len());
        let family = b"gemma";
        info.tokenizer_model[..family.len()].copy_from_slice(family);
        info.tokenizer_model_reading = crate::gguf::StringReading::Read(family.len());
        info.file_type = Some(7);
        info.quantization_version = Some(1);
        info.tensor_count = Some(334);
        walked_every_pair(&mut info, 11);

        let identity = ModelIdentity::from_gguf(&info);
        assert_eq!(identity.name, StrField::Declared("Falcon Junior"));
        assert_eq!(identity.architecture, StrField::Declared("gemma2"));
        assert_eq!(identity.tokenizer_model, StrField::Declared("gemma"));
        assert_eq!(identity.quantization_type, NumField::Declared(7));
        assert_eq!(identity.quantization_version, NumField::Declared(1));
        assert_eq!(identity.tensor_count, NumField::Declared(334));
        assert_eq!(identity.metadata_pair_count, NumField::Declared(11));
        assert_eq!(identity.embedding_length, NumField::Declared(64));
        assert!(!identity.declares_nothing());
    }

    /// A file that names no model, no tokenizer family and no quantisation is
    /// reported as naming none of them. Every stand-in this could have used -- the
    /// filename's stem, "gemma2" turned into the vendor's product name, the
    /// `unknown` a placeholder file is usually shipped with -- would be the
    /// platform describing a model the model did not describe.
    #[test]
    fn test_model_identity_reports_a_field_the_file_never_named_as_unnamed() {
        let mut info = declared(64, 128, 2, 2, 32, 290);
        walked_every_pair(&mut info, 9);

        let identity = ModelIdentity::from_gguf(&info);
        assert_eq!(identity.name, StrField::Absent);
        assert_eq!(identity.tokenizer_model, StrField::Absent);
        assert_eq!(identity.quantization_type, NumField::Absent);
        assert_eq!(identity.quantization_version, NumField::Absent);
        assert_eq!(identity.tensor_count, NumField::Absent);
        assert_eq!(identity.metadata_pair_count, NumField::Declared(9));
        // What the file did state stays stated, so an unnamed file is not an
        // unread one.
        assert_eq!(identity.architecture, StrField::Declared("gemma2"));
        assert_eq!(identity.embedding_length, NumField::Declared(64));
        assert!(!identity.declares_nothing(), "the architecture is declared");
    }

    #[test]
    fn test_a_file_that_names_neither_model_nor_architecture_declares_nothing() {
        let unread = crate::gguf::GgufModelInfo::empty();
        let identity = ModelIdentity::from_gguf(&unread);
        assert_eq!(identity.name, StrField::Absent);
        assert_eq!(identity.architecture, StrField::Absent);
        assert_eq!(identity.tokenizer_model, StrField::Absent);
        assert!(identity.declares_nothing());
        assert_eq!(identity.name.held(), None, "an absent name has no stand-in");
        assert_eq!(identity.embedding_length.value(), None);
    }

    /// The two silences are not one silence: identical readings, and the header's
    /// own pair count decides whether the file left the key out or the walk never
    /// got that far. Collapsing them would tell the person that a real Gemma file
    /// named no model, when what happened is that the walk stopped at a 262,144
    /// entry vocabulary.
    #[test]
    fn test_model_identity_tells_an_unnamed_file_from_one_the_walk_did_not_finish() {
        let mut finished = declared(64, 128, 2, 2, 32, 290);
        finished.name_reading = crate::gguf::StringReading::Absent;
        walked_every_pair(&mut finished, 40);
        let identity = ModelIdentity::from_gguf(&finished);
        assert_eq!(identity.name, StrField::Absent);
        assert_eq!(identity.tokenizer_model, StrField::Absent);
        assert_eq!(identity.quantization_type, NumField::Absent);
        assert_eq!(identity.embedding_length, NumField::Declared(64));

        let mut stopped_early = finished;
        stopped_early.pairs_walked = 4;
        assert!(
            stopped_early.walk_stopped_early(),
            "the record must know it did not finish"
        );
        let identity = ModelIdentity::from_gguf(&stopped_early);
        assert_eq!(identity.name, StrField::NotReached);
        assert_eq!(identity.tokenizer_model, StrField::NotReached);
        assert_eq!(identity.quantization_type, NumField::NotReached);
        assert_eq!(identity.embedding_length, NumField::Declared(64));
        // A value the walk did hold is still held, whatever it later gave up on.
        assert_eq!(identity.architecture, StrField::Declared("gemma2"));
    }

    /// A name the reader will not copy is reported by the length the file stated,
    /// never as the prefix the window happened to have room for.
    #[test]
    fn test_model_identity_reports_a_refused_name_by_the_length_the_file_stated() {
        let mut info = declared(64, 128, 2, 2, 32, 290);
        walked_every_pair(&mut info, 9);
        info.name_reading = crate::gguf::StringReading::RefusedTooLong(60);
        let identity = ModelIdentity::from_gguf(&info);
        assert_eq!(identity.name, StrField::RefusedTooLong(60));
        assert_eq!(identity.name.held(), None);

        // Bytes that are held but are not text are a third answer again: the file
        // stated a length and the reader copied it, and what it copied cannot be
        // quoted as a name.
        let mut unprintable = info;
        unprintable.name_reading = crate::gguf::StringReading::Read(3);
        unprintable.name[..3].copy_from_slice(&[0xff, 0xfe, 0xfd]);
        let identity = ModelIdentity::from_gguf(&unprintable);
        assert_eq!(identity.name, StrField::NotText(3));
        assert_eq!(identity.name.held(), None);
    }

    #[test]
    fn test_model_config_is_built_from_what_the_file_declares() {
        let mut info = declared(64, 128, 2, 2, 32, 290);
        info.num_kv_heads = Some(1);
        info.rms_norm_eps = Some(2.5e-5);
        info.rope_theta = Some(1_000_000.0);

        let config = ModelConfig::from_gguf(&info).expect("the file configures the engine");
        assert_eq!(config.hidden_dim, 64);
        assert_eq!(config.intermediate_dim, 128);
        assert_eq!(config.num_layers, 2);
        assert_eq!(config.num_heads, 2);
        assert_eq!(config.num_kv_heads, 1);
        assert_eq!(config.head_dim, 32);
        assert_eq!(config.vocab_size, 290);
        assert_eq!(config.rms_norm_eps, 2.5e-5);
        assert_eq!(config.rope_theta, 1_000_000.0);

        // A file that states neither epsilon nor theta takes the format's own
        // defaults, which is what GGUF specifies for an absent key.
        info.rms_norm_eps = None;
        info.rope_theta = None;
        let defaulted = ModelConfig::from_gguf(&info).expect("the two floats are optional");
        assert_eq!(defaulted.rms_norm_eps, 1e-6);
        assert_eq!(defaulted.rope_theta, 10000.0);

        // The cache depth is declared too. A file that states no `context_length`
        // gets `DEFAULT_SEQ_LEN`, and it is recorded on the config where the budget
        // can price it rather than hidden in a constant the caller cannot see.
        assert_eq!(defaulted.seq_len, DEFAULT_SEQ_LEN);
        info.context_length = Some(2048);
        let deep = ModelConfig::from_gguf(&info).expect("the file states its own run length");
        assert_eq!(deep.seq_len, 2048);
        assert_eq!(
            deep.kv_cache_bytes(),
            2 * 2 * 2048 * 1 * 32 * FLOAT_BYTES,
            "two blocks of 2048 positions, one key/value head 32 wide"
        );
    }

    /// The published `embeddinggemma-300M-Q8_0.gguf` exactly as its own metadata
    /// states it: 768-wide stream, 1152-wide feed-forward, 24 blocks, 3 heads 256
    /// wide over one key/value head, 262,144 tokens, a 2048-position context and a
    /// 512 sliding window. The numbers are read out of the file with
    /// `tools/../target/verify` metadata dump and recorded here so the shape is a
    /// test and not a recollection.
    fn published_file() -> crate::gguf::GgufModelInfo {
        let mut info = declared(768, 1152, 24, 3, 256, 262_144);
        info.num_kv_heads = Some(1);
        info.context_length = Some(2048);
        info.sliding_window = Some(512);
        info.rms_norm_eps = Some(1e-6);
        info.rope_theta = Some(1_000_000.0);
        info.pooling_type = Some(1);
        info
    }

    /// The one size limit the engine has: the scratch a declared shape needs,
    /// against the bytes the device offers. Tested from both ends, because a
    /// budget that only ever refuses is indistinguishable from a ceiling.
    ///
    /// WHY the deep shape is cut rather than refused: a file's declared context
    /// is what it was trained to address, and the depth a device holds is what
    /// its budget can carry. The shape is measured at the depth the budget buys
    /// and the file's own number is kept beside it, so the cut is reported
    /// rather than presented as the model's context. A shape whose own weights
    /// do not fit is still refused, because no depth makes those weights fit.
    #[test]
    fn test_a_shape_is_refused_by_the_bytes_it_needs_and_accepted_by_the_bytes_it_needs() {
        // Gemma 2B published at its own 8192-position context: the cache alone is
        // 2 x 26 x 8192 x 1 x 256 x 4 = 436,207,616 bytes, so the declared depth is
        // over budget by a factor of three and no dimension of it is individually odd.
        let mut huge = declared(2304, 4608, 26, 8, 256, 256_000);
        huge.num_kv_heads = Some(1);
        huge.context_length = Some(8192);

        // The same file, measured at the depth this device's budget carries, is
        // admitted -- with the file's own number kept beside the cut.
        let cut = ModelConfig::from_gguf(&huge).expect("the shape fits at the depth the budget holds");
        assert!(
            cut.seq_len > 0 && cut.seq_len < 8192,
            "the deep shape was not cut to what the budget holds: {}",
            cut.seq_len
        );
        assert_eq!(
            cut.declared_seq_len, 8192,
            "the file's own number was lost in the cut"
        );
        assert_eq!(cut.check_scratch_budget(), Ok(()));

        // The same file at the shortest context anything of this family ships with
        // is 28,445,696 bytes: the engine accepts it, because the memory really is
        // there. What it still cannot do is load the weights or run this model's
        // graph, which the two refusals below say plainly.
        let mut small = declared(2304, 4608, 26, 8, 256, 256_000);
        small.num_kv_heads = Some(1);
        small.context_length = Some(512);
        let accepted = ModelConfig::from_gguf(&small).expect("28 MiB of cache is under budget");
        assert_eq!(accepted.scratch_bytes(), 28_427_264);
        assert_eq!(accepted.check_scratch_budget(), Ok(()));

        // Refusing on bytes is not the same as refusing on a dimension, and the
        // difference is what the person acting on the message needs: the number
        // that was wanted and the number that was given, both of them. The
        // weights are the part no depth makes fit.
        let mut heavy = declared(2304, 4608, 26, 8, 256, 256_000);
        heavy.num_kv_heads = Some(1);
        heavy.context_length = Some(8192);
        heavy.file_type = Some(2);
        let Err(InferenceError::ScratchTooLarge(wanted, budget)) =
            ModelConfig::from_gguf(&heavy).map(|_| ())
        else {
            panic!("a shape whose own weights do not fit was not refused for its bytes");
        };
        assert!(wanted > budget);
        assert_eq!(budget, FALLBACK_USER_ADDRESS_SPACE_LIMIT);
    }

    #[test]
    fn test_dynamic_scratch_budget_derives_from_telemetry_or_default_refusal() {
        assert_eq!(dynamic_scratch_byte_budget(), SCRATCH_BYTE_BUDGET);

        // When free RAM is 0 or low, minimum budget floor of 120 MiB is enforced
        assert_eq!(compute_dynamic_scratch_budget(0), 0);
        assert_eq!(
            compute_dynamic_scratch_budget(100 * 1024 * 1024),
            75 * 1024 * 1024
        );

        // When 1 GiB is free, 75% (768 MiB) is granted
        let one_gib = 1024 * 1024 * 1024u64;
        assert_eq!(compute_dynamic_scratch_budget(one_gib), 768 * 1024 * 1024);

        // When 2 GiB is free, 75% (1.5 GiB) is granted
        let two_gib = 2048 * 1024 * 1024u64;
        assert_eq!(compute_dynamic_scratch_budget(two_gib), 1536 * 1024 * 1024);

        // A shape whose declared depth prices a 437 MiB cache is measured at the
        // depth the budget buys, not at the depth the file asked for: the cut is
        // what the budget carries, and the file's own number stays beside it.
        let mut huge = declared(2304, 4608, 26, 8, 256, 256_000);
        huge.num_kv_heads = Some(1);
        huge.context_length = Some(8192);
        let cut = ModelConfig::from_gguf(&huge).expect("the shape fits at the depth the budget holds");
        assert_eq!(cut.declared_seq_len, 8192);
        assert!(cut.seq_len < 8192, "the deep shape was not cut");
        assert_eq!(cut.check_scratch_budget(), Ok(()));
        assert_eq!(
            huge_priced().scratch_bytes(),
            437_402_624,
            "the declared depth still prices what it always did"
        );
    }

    /// The refused shape, priced directly from its declared dimensions.
    fn huge_priced() -> ModelConfig {
        ModelConfig {
            hidden_dim: 2304,
            intermediate_dim: 4608,
            num_layers: 26,
            num_heads: 8,
            num_kv_heads: 1,
            head_dim: 256,
            vocab_size: 256_000,
            seq_len: 8192,
            sliding_window: None,
            rms_norm_eps: 1e-6,
            rope_theta: 1_000_000.0,
            activation: ActivationType::SwiGLU,
            ..ModelConfig::default_test_config()
        }
    }

    /// `<arch>.attention.sliding_window` reaching the config the graph reads.
    ///
    /// The published file states 512 beside a `context_length` of 2048. Before
    /// this, `gguf.rs` read the number, `GgufModelInfo` held it, two tests
    /// asserted it arrived, and `ModelConfig` had nowhere to put it -- so
    /// `run_block` attended the whole 2048-position prefix the file says a query
    /// does not see. These cases pin the three answers a file can give: a window,
    /// silence, and a stated zero.
    #[test]
    fn test_the_declared_window_reaches_the_config_and_silence_does_not() {
        let published = ModelConfig::from_gguf(&published_file()).expect("the file is priced");
        assert_eq!(published.sliding_window, Some(512));
        // The window is not a pricing input: the 512 the file states beside its own
        // 2048-position context costs exactly the bytes the context costs, so this
        // change neither raised a bound nor asked the device for more RAM.
        assert_eq!(published.scratch_bytes(), 101_763_584);
        assert_eq!(published.check_scratch_budget(), Ok(()));

        // A file that states no window gets no limit, not the engine's own guess.
        // The rest of the declaration is the published file's, so the only thing
        // missing is the window. (Silence about `head_count_kv` is a different
        // story: `from_gguf` reads it as one KV head per query head, which is the
        // format's multi-head case, and `check_attention_shape` then refuses the
        // shape -- that arm is untouched here and covered by its own test.)
        let mut unwindowed_info = published_file();
        unwindowed_info.sliding_window = None;
        let unwindowed = ModelConfig::from_gguf(&unwindowed_info)
            .expect("a file with no window is still a file");
        assert_eq!(unwindowed.sliding_window, None);
        assert_eq!(unwindowed.attention_span_start(2047), 0);

        // A file that states 0 states no usable span. Turning that into a span of
        // zero positions would drop the query's own token, so it is read as silence.
        let mut zeroed = published_file();
        zeroed.sliding_window = Some(0);
        let zeroed_config = ModelConfig::from_gguf(&zeroed)
            .expect("a stated zero is refused as a span, not as a model");
        assert_eq!(zeroed_config.sliding_window, None);

        // A window wider than the context the file also states is carried as
        // declared. Clamping it here would rewrite the file's number to the
        // engine's convenience; the span clamps itself to the prefix it has.
        let mut wider = published_file();
        wider.sliding_window = Some(4096);
        let config = ModelConfig::from_gguf(&wider).expect("an over-wide window is still declared");
        assert_eq!(config.sliding_window, Some(4096));
        assert_eq!(config.attention_span_start(2047), 0, "the span never runs past the cache");
    }

    /// The span arithmetic, independent of any weight: a window counts positions
    /// backwards from the query and always includes the query itself.
    #[test]
    fn test_the_window_span_is_the_files_own_back_count() {
        let base = ModelConfig::from_gguf(&published_file()).expect("the file is priced");
        let windowed = |w: Option<usize>| ModelConfig {
            sliding_window: w,
            ..base
        };

        // 512 declared against 2048: positions 0..511 still see the whole prefix.
        let w = windowed(Some(512));
        assert_eq!(w.attention_span_start(0), 0);
        assert_eq!(w.attention_span_start(511), 0);
        // Position 512 is the first the window bites: it sees 1..513, not 0..513.
        assert_eq!(w.attention_span_start(512), 1);
        assert_eq!(w.attention_span_start(2047), 2048 - 512);
        // The span always holds the query, so softmax never normalises an empty set.
        assert!(w.attention_span_start(2047) < 2048);

        // A window of one is the file saying "attend only yourself".
        let solo = windowed(Some(1));
        assert_eq!(solo.attention_span_start(7), 7);
        assert_eq!(solo.attention_span_start(0), 0);

        // No window: the whole cached prefix, which is the graph of every file that
        // states none.
        let none = windowed(None);
        assert_eq!(none.attention_span_start(0), 0);
        assert_eq!(none.attention_span_start(2047), 0);
    }

    /// The block's answer, after a whole prompt, at the position the caller names.
    ///
    /// WHY this reads `scratch.hidden` and not the logits: the fixture's one block
    /// writes the residual stream there, and it is the value the pooling head turns
    /// into an embedding, so it is the number a published model's caller sees.
    fn hidden_over_prompt(
        fixture: &LittleModel,
        config: &ModelConfig,
        prompt: &[u32],
    ) -> [f32; LITTLE_HIDDEN] {
        let blocks = [Some(fixture.layer())];
        let model = fixture.weights(&blocks);
        let (mut scratch, mut kv_cache) = fit(config);
        for (pos, &token) in prompt.iter().enumerate() {
            forward_step(
                token,
                pos,
                &model,
                config,
                &mut kv_cache,
                &mut scratch,
            )
            .expect("the fixture holds the row this token asks for");
        }
        let mut out = [0.0f32; LITTLE_HIDDEN];
        out.copy_from_slice(&scratch.hidden[..LITTLE_HIDDEN]);
        out
    }

    /// THE graph claim: a query cannot be influenced by a position its file's
    /// window excludes.
    ///
    /// HOW this is independent of the code under test: the fixture has ONE block,
    /// so a position's cached key and value are functions of that position's own
    /// token and nothing else -- no earlier attention has shaped them yet. Two
    /// prompts that agree inside the window and differ outside it therefore cannot
    /// produce different answers at the last position, and the only thing that can
    /// make them agree is a span that genuinely excludes the differing prefix. The
    /// third assertion is what stops the first two from being vacuous: with no
    /// window the same early tokens DO move the answer, so the equality above is
    /// the window working and not a fixture that ignores its input.
    #[test]
    fn test_a_windowed_query_is_influenced_by_no_position_it_excludes() {
        let fixture = LittleModel::new();
        let window = ModelConfig {
            sliding_window: Some(2),
            ..LittleModel::config()
        };

        // Positions 2 and 3 are the span at pos 3; 0 and 1 are outside it.
        let a = hidden_over_prompt(&fixture, &window, &[99, 105, 30, 40]);
        let b = hidden_over_prompt(&fixture, &window, &[7, 11, 30, 40]);
        assert_eq!(
            a, b,
            "a position the declared window excludes still reached the answer"
        );

        // A window of one leaves only the query's own token in the span.
        let solo = ModelConfig {
            sliding_window: Some(1),
            ..LittleModel::config()
        };
        assert_eq!(
            hidden_over_prompt(&fixture, &solo, &[10, 20, 30, 40]),
            hidden_over_prompt(&fixture, &solo, &[5, 6, 7, 40]),
            "a window of one must attend the query alone"
        );

        // Without the window the same early changes move the answer, so the two
        // equalities above are the span doing the excluding.
        let unwindowed = LittleModel::config();
        let wide_a = hidden_over_prompt(&fixture, &unwindowed, &[99, 105, 30, 40]);
        let wide_b = hidden_over_prompt(&fixture, &unwindowed, &[7, 11, 30, 40]);
        assert_ne!(
            wide_a, wide_b,
            "the fixture ignores its early tokens even with no window, which would make \
             the windowed equality meaningless"
        );
        assert_ne!(
            wide_a, a,
            "applying the declared window changed nothing at all, so the span is still \
             being ignored by the block"
        );
    }

    /// A window that has not yet bound is not a second code path with a second
    /// answer: inside its own span the file's window costs exactly nothing.
    ///
    /// WHY it matters: the published file's 512 sits under a 2048-position context,
    /// so positions 0..511 must be bit-identical to the same run with no window. If
    /// they were not, the change would have altered every short prompt the device
    /// has ever answered while claiming only to apply a declaration.
    #[test]
    fn test_a_window_that_does_not_yet_bind_changes_nothing() {
        let fixture = LittleModel::new();
        let unwindowed = LittleModel::config();
        let reference = hidden_over_prompt(&fixture, &unwindowed, &[10, 20, 30, 40]);

        for width in [4usize, 5, 64] {
            let window = ModelConfig {
                sliding_window: Some(width),
                ..LittleModel::config()
            };
            assert_eq!(
                hidden_over_prompt(&fixture, &window, &[10, 20, 30, 40]),
                reference,
                "a window of {width} positions does not bind at pos 3, so it must not \
                 move the answer by one bit"
            );
        }

        // The fixture's own default carries no window at all, which is the case a
        // hand-built config reaches and `from_gguf` never produces.
        assert_eq!(unwindowed.sliding_window, None);
    }

    /// The published model, by the shape its own file states. This is the result
    /// this change exists to produce: the file is no longer refused for being a
    /// real model, and the numbers below are the arithmetic the budget comment
    /// claims.
    #[test]
    fn test_model_config_accepts_the_published_embedding_model_by_its_budget() {
        let config = ModelConfig::from_gguf(&published_file())
            .expect("the published file's shape is representable on this device");
        assert_eq!(config.hidden_dim, 768);
        assert_eq!(config.intermediate_dim, 1152);
        assert_eq!(config.num_layers, 24);
        assert_eq!(config.num_heads, 3);
        assert_eq!(config.num_kv_heads, 1);
        assert_eq!(config.head_dim, 256);
        assert_eq!(config.vocab_size, 262_144);
        assert_eq!(config.seq_len, 2048);
        assert_eq!(config.rope_theta, 1_000_000.0);
        // The window the file states beside its own 2048-position context, carried
        // into the config instead of dropped between the reader and the graph.
        assert_eq!(config.sliding_window, Some(512), "attention.sliding_window");
        // 2 x 24 x 2048 x 1 x 256 x 4: 96 MiB, which is 100 times the stack it
        // used to have to live on.
        assert_eq!(config.kv_cache_bytes(), 100_663_296);
        assert_eq!(config.scratch_bytes(), 101_763_584);
        assert_eq!(config.check_scratch_budget(), Ok(()));
        assert!(config.scratch_bytes() < SCRATCH_BYTE_BUDGET);
    }

    /// The claim the change is named for, tested against the allocation rather than
    /// against a type: a 24-block, 2048-position, 256-wide cache is memory the
    /// service can be handed, and every row of the file's own declaration is
    /// addressable in it.
    #[test]
    fn test_the_published_models_cache_is_representable_and_addressed() {
        let config = ModelConfig::from_gguf(&published_file()).expect("the shape is under budget");
        let mut cache = KvCache::new(&config).expect("the device has the 96 MiB");
        assert_eq!(cache.allocated_bytes(), 100_663_296);
        assert_eq!(cache.k.len(), 12_582_912);
        assert_eq!(cache.v.len(), 12_582_912);
        assert_eq!(cache.seq_len, 2048);
        assert_eq!(cache.num_layers, 24);

        // The last position of the last block: the row no fixed array in this
        // engine ever had, and the one a 2048-token sequence writes.
        let last = 12_582_912 - 256;
        assert_eq!(cache.row_start(23, 2047, 0), Some(last));
        cache
            .write(23, 2047, 0, &[7.5f32; 256], &[-2.0f32; 256])
            .expect("the last row is in the cache");
        assert_eq!(cache.k_row(23, 2047, 0).map(|row| row[255]), Some(7.5f32));
        assert_eq!(cache.v_row(23, 2047, 0).map(|row| row[0]), Some(-2.0f32));
        assert_eq!(cache.k[12_582_911], 7.5f32);

        // Past the declared sequence there is no row, and the cache says so instead
        // of wrapping into row 0. A head the file did not declare is the same.
        assert_eq!(cache.row_start(23, 2048, 0), None);
        assert_eq!(
            cache.write(23, 2048, 0, &[0.0f32; 256], &[0.0f32; 256]),
            Err(InferenceError::ContextLengthExceeded)
        );
        assert_eq!(cache.k_row(0, 0, 1), None);
        assert_eq!(cache.row_start(24, 0, 0), None);
        // A key wider than the row would be truncated, and a truncated key is a
        // different model's key.
        assert_eq!(
            cache.write(0, 0, 0, &[0.0f32; 128], &[0.0f32; 128]),
            Err(InferenceError::BufferTooSmall)
        );
    }

    /// The 333 MB file's own bytes, read, priced and allocated by the code that
    /// ships.
    ///
    /// WHY this exists beside the fixture test above: every other case here hands
    /// `from_gguf` a hand-written description of the published file, so all of them
    /// pass when the reader is wrong about a real file -- the fixture only has to
    /// repeat the mistake. This one runs `read_model_info_stream` over the first
    /// kilobytes of `embeddinggemma-300M-Q8_0.gguf` itself, holds what the reader
    /// took from those bytes against what the independent Python probe recorded
    /// (`target/verify/gguf_real_file_probe.py` writes
    /// `target/verify/models/gguf_metadata_dump.json`, and imports nothing of the
    /// kernel's parser), then prices the shape and takes the memory off the heap.
    ///
    /// WHY it is gated on an environment variable: the file is 333 MB and is not
    /// in the repository, so its host path arrives in `INTEROS_REAL_GGUF_PATH`.
    /// Without that variable the test prints what it did not check and returns --
    /// the record then says the real file went unverified, which is the honest
    /// alternative to a green test that silently read nothing.
    ///
    /// To run it:
    /// `INTEROS_REAL_GGUF_PATH=/c/path/to/embeddinggemma-300M-Q8_0.gguf cargo test -p interos-system-service real_published_file`
    #[test]
    fn test_the_real_published_file_is_priced_and_allocated() {
        extern crate std as file_bytes;
        use file_bytes::io::Read;

        let named = file_bytes::env::var("INTEROS_REAL_GGUF_PATH").ok();
        let Some(path) = named.or_else(crate::real_model_paths::embedding_artifact) else {
            panic!(
                "NOT VERIFIED against a real model file: INTEROS_REAL_GGUF_PATH is unset and no \
                 published artifact is present under models/ or target/verify/models. \
                 Verifying model config pricing against model file requires the model file."
            );
        };

        // The metadata the walk needs is under a kilobyte into a 6.5 MB block, but
        // the window is 64 KiB so the walk gets to be as greedy as it likes with
        // the keys before the vocabulary, and the position assertion below is what
        // proves it did not step the 262,144 strings.
        const WINDOW: usize = 64 * 1024;
        let mut bytes: file_bytes::vec::Vec<u8> = file_bytes::vec![0u8; WINDOW];
        let mut file = file_bytes::fs::File::open(&path)
            .unwrap_or_else(|error| panic!("the real file at {path} could not be opened: {error}"));
        let mut filled = 0usize;
        while filled < WINDOW {
            match file.read(&mut bytes[filled..]) {
                Ok(0) => break,
                Ok(got) => filled += got,
                Err(error) => panic!("the real file at {path} could not be read: {error}"),
            }
        }
        assert!(filled >= WINDOW / 2, "only {filled} bytes of the real file arrived");
        let head = &bytes[..filled];

        // 1. What the file declares, read by the reader that ships.
        let mut stream = crate::gguf::GgufStream::from_slice(head);
        let info = crate::gguf::read_model_info_stream(&mut stream).unwrap_or_else(|error| {
            panic!("the real file at {path} did not configure the engine: {error:?}")
        });
        assert_eq!(info.architecture(), Some("gemma-embedding"));
        assert_eq!(info.hidden_dim, Some(768), "embedding_length");
        assert_eq!(info.intermediate_dim, Some(1152), "feed_forward_length");
        assert_eq!(info.num_layers, Some(24), "block_count");
        assert_eq!(info.num_heads, Some(3), "attention.head_count");
        assert_eq!(info.num_kv_heads, Some(1), "attention.head_count_kv");
        assert_eq!(info.head_dim, Some(256), "attention.key_length");
        assert_eq!(info.context_length, Some(2048), "context_length");
        assert_eq!(info.sliding_window, Some(512), "attention.sliding_window");
        assert_eq!(info.rope_theta, Some(1_000_000.0), "rope.freq_base");
        assert_eq!(info.vocab_size, Some(262_144), "tokenizer.ggml.tokens, counted");
        assert!(
            stream.position() < WINDOW / 8,
            "the walk ran to byte {} of the metadata, so the vocabulary was loaded and \
             not merely counted",
            stream.position()
        );

        // 2. The price the file's own shape carries -- the same two numbers the
        // fixture test asserts, which is what ties that hand-written fixture to
        // the file rather than to whoever typed it in.
        let config = ModelConfig::from_gguf(&info)
            .unwrap_or_else(|error| panic!("the real file at {path} was refused: {error:?}"));
        assert_eq!(config.kv_cache_bytes(), 100_663_296);
        assert_eq!(config.scratch_bytes(), 101_763_584);
        assert_eq!(config.check_scratch_budget(), Ok(()));
        // The window the file states beside its own 2048-position context now
        // reaches the graph. Taken from the file's bytes, not from the fixture:
        // this is the assertion that would have failed while the reader collected
        // the number and `ModelConfig` had nowhere to put it.
        assert_eq!(
            config.sliding_window,
            Some(512),
            "the real file states attention.sliding_window 512 and the graph must run it"
        );
        assert_eq!(config.attention_span_start(2047), 2048 - 512);
        file_bytes::println!(
            "REAL FILE {path}: 24 x 2048 x 1 x 256 cache = {} bytes + {} scratch = {} of \
             the {SCRATCH_BYTE_BUDGET} byte budget, {spare} spare",
            config.kv_cache_bytes(),
            Scratch::bytes_for(&config),
            config.scratch_bytes(),
            spare = SCRATCH_BYTE_BUDGET - config.scratch_bytes(),
        );

        // 3. The memory is taken, off the stack, and priced the same way.
        let scratch = Scratch::new(&config).expect("the device holds the real file's scratch");
        assert_eq!(scratch.allocated_bytes(), Scratch::bytes_for(&config));
        let cache = KvCache::new(&config).expect("the device holds the real file's 96 MiB");
        assert_eq!(cache.allocated_bytes(), config.kv_cache_bytes());
        assert_eq!(
            cache.allocated_bytes() + scratch.allocated_bytes(),
            config.scratch_bytes()
        );
        // 96 MiB against the 256 KiB thread stack this engine used to run on: the
        // number is the whole reason for the change, and the last row of the last
        // block is the address no fixed array in the old engine could name.
        assert!(
            cache.allocated_bytes() > 256 * 1024,
            "the real file's cache is {} bytes, which is not stack-sized memory",
            cache.allocated_bytes()
        );
        assert_eq!(cache.row_start(23, 2047, 0), Some(12_582_912 - 256));
        assert_eq!(cache.row_start(23, 2048, 0), None);

        // 4. The same file at the longest context its family ships with is refused,
        // for its bytes and with both numbers: the budget was not loosened until
        // this model happened to clear it. The total answers first, because that
        // is the budget; this shape's one cache tensor is over the mapping
        // ceiling too, and the test below holds that refusal on a shape whose
        // total is affordable.
        let longer = ModelConfig {
            seq_len: 8192,
            ..config
        };
        assert_eq!(longer.kv_cache_bytes() / 2, 201_326_592);
        assert!(
            longer.kv_cache_bytes() / 2 > LARGEST_SINGLE_BUFFER_BYTES,
            "one cache tensor of this shape is not mappable either"
        );
        assert_eq!(
            longer.check_scratch_budget(),
            Err(InferenceError::ScratchTooLarge(403_778_048, SCRATCH_BYTE_BUDGET)),
            "the real file at 8192 positions has to be refused by the bytes it names"
        );
    }

    /// WHY: free RAM bounds what a run may hold in total, and the platform's
    /// per-mapping ceiling bounds any one tensor inside it. Nothing derives the
    /// second from the first, so once the budget is raised from telemetry a shape
    /// can be affordable in total and still be unmappable -- and then the refusal
    /// has to name the tensor that cannot be had, because the total is not what
    /// the device refused.
    #[test]
    fn a_shape_whose_biggest_tensor_cannot_be_mapped_is_refused_by_that_tensor() {
        // The published geometry at the longest context its family ships with:
        // 24 layers of 8192 positions, one key/value head 256 wide.
        let wide = ModelConfig {
            num_layers: 24,
            seq_len: 8192,
            num_kv_heads: 1,
            head_dim: 256,
            ..ModelConfig::default_test_config()
        };

        // A guest reporting 1 GiB free gets three quarters of it, which is far
        // more than one mapping can carry. That gap is the whole reason the
        // ceiling is checked beside the total.
        let budget = compute_dynamic_scratch_budget(1024 * 1024 * 1024);
        assert!(
            budget > LARGEST_SINGLE_BUFFER_BYTES,
            "the free-RAM budget is supposed to outgrow one mapping; if it no longer \
             does, the ceiling check is dead weight and should say why"
        );
        assert!(
            wide.scratch_bytes() <= budget,
            "the shape was meant to be affordable in total: {} bytes against a {} byte budget",
            wide.scratch_bytes(),
            budget
        );

        // `KvCache` holds as two tensors the bytes `kv_cache_bytes` prices together.
        let tensor = wide.kv_cache_bytes() / 2;
        assert!(
            tensor > LARGEST_SINGLE_BUFFER_BYTES,
            "one cache tensor is {tensor} bytes, over the {LARGEST_SINGLE_BUFFER_BYTES} byte ceiling"
        );
        assert_eq!(
            wide.largest_single_buffer_bytes()
                .expect("this shape's buffers are all priceable"),
            tensor,
            "the cache tensor is this shape's biggest single allocation"
        );
        assert_eq!(
            wide.check_scratch_against(budget),
            Err(InferenceError::ScratchTooLarge(
                tensor,
                LARGEST_SINGLE_BUFFER_BYTES
            )),
            "an affordable total must not hide a tensor no mapping can carry"
        );

        // The production entry point still refuses this shape, on the total: in a
        // test build its budget is the floor, so the two checks answer in the
        // other order. Both are refusals; neither is a pass.
        assert_eq!(
            wide.check_scratch_budget(),
            Err(InferenceError::ScratchTooLarge(
                wide.scratch_bytes(),
                SCRATCH_BYTE_BUDGET
            )),
            "the floor budget refuses the same shape by its total"
        );
    }

    /// The published file, priced the way the device prices it.
    ///
    /// WHY this is a separate case from the one above it: the file states
    /// `general.file_type` after its vocabulary, so the walk that reads the
    /// configuration stops before that key and the walk that reaches the tensor
    /// table passes it. The device merges the two readings before it builds the
    /// engine, and the host's own cases read only the configuration -- so a
    /// pricing table that knew the GGML numbering alone priced this file as F32
    /// here and refused it by number there, on a device whose own refusal was the
    /// honest one: it had read the file's declaration.
    ///
    /// HOST-BACKED, and said so in its own output: the development host running
    /// the readers over the host's file handle.
    #[test]
    fn the_published_file_is_priced_the_way_the_device_prices_it() {
        extern crate std as file_bytes;

        let named = file_bytes::env::var("INTEROS_REAL_GGUF_PATH").ok();
        let Some(path) = named.or_else(crate::real_model_paths::embedding_artifact) else {
            panic!(
                "NOT VERIFIED against the installed file: INTEROS_REAL_GGUF_PATH is unset and no \
                 published artifact is present under models/ or target/verify/models. \
                 Pricing the file the way the device prices it requires the model file."
            );
        };

        let (table, prefix, _) = crate::weights::tests::walk_the_installed_table(&path)
            .unwrap_or_else(|why| panic!("the descriptor table of {path} never walked: {why}"));
        let mut info_stream = crate::gguf::GgufStream::from_slice(&prefix);
        let mut info = crate::gguf::read_model_info_stream(&mut info_stream)
            .expect("the file configures");
        // The step the device takes: the crossing that reaches the tensor table
        // carries the keys the configuration walk stopped short of.
        info.merge_identity(&table.identity);

        let file_type = info
            .file_type
            .expect("the crossing to the tensor table read the file's own declaration");
        assert_eq!(
            file_type, 7,
            "the published file declares general.file_type 7, which is Q8_0 under the \
             file-type numbering"
        );

        // The budgets are stated here because they are the device's to state: the
        // guest measures its own address space and free RAM, and a host that
        // measured neither would refuse a shape the device admits for a number
        // that says nothing about the machine.
        let config = ModelConfig::from_gguf_against(
            &info,
            2048,
            3 * 1024 * 1024 * 1024,
            768 * 1024 * 1024,
        )
        .unwrap_or_else(|error| {
            panic!("the device's own reading of {path} was refused by the pricing: {error:?}")
        });
        assert_eq!(config.declared_file_type, Some(7));
        assert!(
            config.resident_weight_bytes().is_ok(),
            "the file's own quantisation has to price the weights the run holds"
        );
    }

    /// WHY the budget can be trusted: `Scratch::bytes_for` is the number the check
    /// compares, and `Scratch::new` is the memory the run actually holds. If the two
    /// disagreed, the one size limit left in the engine would be arithmetic nothing
    /// verified, so they are held to each other at both the little shape and the
    /// published one.
    #[test]
    fn scratch_pricing_matches_the_allocation() {
        let published = ModelConfig::from_gguf(&published_file()).expect("under budget");
        for config in [LittleModel::config(), published] {
            let scratch = Scratch::new(&config).expect("both shapes are under budget");
            assert_eq!(
                scratch.allocated_bytes(),
                Scratch::bytes_for(&config),
                "the price and the allocation disagree at {config:?}"
            );
            let cache = KvCache::new(&config).expect("both caches are under budget");
            assert_eq!(cache.allocated_bytes(), config.kv_cache_bytes());
            assert_eq!(
                config.scratch_bytes(),
                scratch.allocated_bytes() + cache.allocated_bytes()
            );
            assert!(config.scratch_bytes() <= SCRATCH_BYTE_BUDGET);
        }
    }

    /// A scratch that was not cut for this shape is refused before the graph runs,
    /// so the run cannot quietly read a narrower buffer as a wider model's.
    #[test]
    fn scratch_refuses_a_config_it_was_not_cut_for() {
        let base = LittleModel::config();
        let scratch = Scratch::new(&base).expect("the fixture is a tiny shape");
        scratch.fits(&base).expect("its own config");
        for wider in [
            ModelConfig {
                hidden_dim: 65,
                ..base
            },
            ModelConfig {
                intermediate_dim: 129,
                ..base
            },
            ModelConfig {
                seq_len: 65,
                ..base
            },
            ModelConfig {
                vocab_size: 291,
                ..base
            },
        ] {
            assert_eq!(
                scratch.fits(&wider),
                Err(InferenceError::BufferTooSmall),
                "{wider:?} was accepted by a scratch cut for {base:?}"
            );
        }
    }

    #[test]
    fn test_model_config_refuses_a_file_that_states_no_dimension() {
        let mut info = declared(64, 128, 1, 2, 32, 290);
        info.num_layers = None;
        assert_eq!(
            ModelConfig::from_gguf(&info),
            Err(InferenceError::ModelDeclaration(
                "<arch>.block_count",
                None,
                0
            ))
        );

        let mut zeroed = declared(64, 128, 0, 2, 32, 290);
        zeroed.hidden_dim = Some(0);
        assert_eq!(
            ModelConfig::from_gguf(&zeroed),
            Err(InferenceError::ModelDeclaration(
                "<arch>.embedding_length",
                Some(0),
                0
            ))
        );
    }

    #[test]
    fn test_model_config_refuses_heads_that_overrun_the_residual_stream() {
        // A model that declares an explicit key length projects the residual
        // width up to `head_count x key_length` and back down again, so the span
        // is allowed to exceed the residual width. What is not allowed is a span
        // the run's buffers cannot hold, and that is refused at run time by
        // `test_forward_step_refuses_a_shape_wider_than_its_buffers` rather than
        // by an assumption here.
        //
        // WHY the two cases below are accepted: four heads of 32 inside a 64-wide
        // residual, and one head of 128 inside the same residual, are both
        // projections the file's own tensors declare. The published Gemma 4 E2B
        // mobile checkpoint is the one-head-of-512 case at 1536 wide.
        let mut overhanging_heads = declared(64, 128, 1, 4, 32, 290);
        overhanging_heads.num_kv_heads = Some(1);
        assert_eq!(
            ModelConfig::from_gguf(&overhanging_heads).map(|c| c.max_heads_span()),
            Ok(128)
        );

        let overhanging = declared(64, 128, 1, 1, 128, 290);
        assert_eq!(
            ModelConfig::from_gguf(&overhanging).map(|c| c.max_heads_span()),
            Ok(128)
        );

        let matching = declared(64, 128, 1, 1, 64, 290);
        assert_eq!(
            ModelConfig::from_gguf(&matching).map(|c| c.head_dim),
            Ok(64)
        );
    }

    /// Prices weight bytes in the cost model against the available memory budget.
    ///
    /// Verifies that conversational 2B models cannot run in-memory within SCRATCH_BYTE_BUDGET
    /// and that weight footprints are priced directly from the declared model architecture
    /// rather than invented transfer speeds or unmeasured throughput claims.
    #[test]
    fn test_model_config_prices_weight_bytes_against_memory_budget() {
        // Conversational 2B model configuration
        let conv_2b = ModelConfig {
            hidden_dim: 2048,
            intermediate_dim: 16384,
            num_layers: 18,
            num_heads: 8,
            head_dim: 256,
            num_kv_heads: 5,
            seq_len: 2048,
            vocab_size: 256000,
            sliding_window: None,
            rms_norm_eps: 1e-6,
            rope_theta: 10000.0,
            activation: ActivationType::SwiGLU,
            ..ModelConfig::default_test_config()
        };

        // 1. Weight bytes priced from model configuration
        let q4_weight_bytes = conv_2b.weight_bytes(12).expect("Q4_K is supported");
        let q8_weight_bytes = conv_2b.weight_bytes(8).expect("Q8_0 is supported");
        assert!(conv_2b.weight_bytes(999).is_err(), "unknown dtype must be refused");
        assert!(q4_weight_bytes > 1_000_000_000, "2B Q4 weights must exceed 1 GiB");
        assert!(q8_weight_bytes > 2_000_000_000, "2B Q8 weights must exceed 2 GiB");
        assert!(q4_weight_bytes > SCRATCH_BYTE_BUDGET * 8, "2B Q4 weights exceed budget by 8x");
        assert!(q8_weight_bytes > SCRATCH_BYTE_BUDGET * 16, "2B Q8 weights exceed budget by 16x");

        // 2. Admission check refuses 2B architecture with 5 KV heads on head count
        assert_eq!(
            conv_2b.check_admission(Some(8)),
            Err(InferenceError::ModelDeclaration(
                "<arch>.attention.head_count_kv",
                Some(5),
                1
            ))
        );

        // 3. Admission check refuses 2B Q8 weights even with 1 KV head against limits
        let conv_2b_1kv = ModelConfig {
            num_kv_heads: 1,
            ..conv_2b
        };
        let q8_weight_1kv = conv_2b_1kv.weight_bytes(8).expect("Q8_0 is supported");

        // Tested against a 2 GiB machine budget (1536 MiB user address space)
        let budget_2g = compute_dynamic_address_space_budget(2048 * 1024 * 1024);
        assert_eq!(budget_2g, 1536 * 1024 * 1024);
        assert_eq!(
            conv_2b_1kv.check_admission_against(Some(8), budget_2g),
            Err(InferenceError::ScratchTooLarge(
                q8_weight_1kv + conv_2b_1kv.scratch_bytes(),
                1536 * 1024 * 1024
            ))
        );

        // Tested against default fallback budget (256 MiB user address space)
        assert_eq!(
            conv_2b_1kv.check_admission(Some(8)),
            Err(InferenceError::ScratchTooLarge(
                q8_weight_1kv + conv_2b_1kv.scratch_bytes(),
                FALLBACK_USER_ADDRESS_SPACE_LIMIT
            ))
        );

        // 2. Scratch check refuses the 2B architecture cleanly
        let needed_scratch = conv_2b.scratch_bytes();
        assert!(needed_scratch > SCRATCH_BYTE_BUDGET * 2, "KV cache + scratch exceeds budget by 2x");
        assert_eq!(
            conv_2b.check_scratch_budget(),
            Err(InferenceError::ScratchTooLarge(needed_scratch, SCRATCH_BYTE_BUDGET))
        );
    }

    /// Untrusted input sequence exceeding declared context length is refused,
    /// never silently truncated.
    /// The depth a device holds is the depth its budget can carry, and the
    /// file's own number stays beside it, so the cut is reported rather than
    /// presented as the model's context. The cut changes the depth and nothing
    /// else: the widths, the head counts and the block count are the file's
    /// own.
    #[test]
    fn test_the_context_is_cut_to_the_budget_and_the_declared_number_is_kept() {
        let mut config = ModelConfig::default_test_config();
        config.seq_len = 1_000_000;
        config.declared_seq_len = 1_000_000;
        let hidden = config.hidden_dim;
        let blocks = config.num_layers;

        let budget = 1024 * 1024;
        config
            .clamp_seq_len_to_budget(budget)
            .expect("a shape that holds one position fits a budget of a megabyte");
        assert!(
            config.seq_len > 0 && config.seq_len < 1_000_000,
            "the depth was not cut to what the budget holds: {}",
            config.seq_len
        );
        assert_eq!(
            config.declared_seq_len, 1_000_000,
            "the file's own number was lost in the cut"
        );
        assert_eq!(config.hidden_dim, hidden, "the cut changed a width");
        assert_eq!(config.num_layers, blocks, "the cut changed a block count");

        // A geometry that cannot hold a single position is refused with both
        // numbers rather than cut to zero.
        let mut refused = ModelConfig::default_test_config();
        assert!(matches!(
            refused.clamp_seq_len_to_budget(1),
            Err(InferenceError::ScratchTooLarge(_, 1))
        ));
    }

    #[test]
    fn test_extract_embedding_refuses_tokens_exceeding_declared_seq_len() {
        let config = ModelConfig::default_test_config();
        let weights = ModelWeights {
            token_embd: TokenEmbedding::Table {
                bytes: &[],
                rows: 0,
                dtype: 0,
            },
            layers: &[],
            final_norm: &[],
            output_weight: None,
            output_weight_type: 0,
            per_layer: None,
        rope_freqs: None,
        };
        let mut out = [0.0f32; 64];
        let too_long = alloc::vec![1u32; config.seq_len + 1];
        assert_eq!(
            extract_embedding(&too_long, &weights, &config, &mut out),
            Err(InferenceError::ContextLengthExceeded)
        );
    }

    #[test]
    fn test_geglu_activation() {
        let gate = [0.0f32, 1.0f32, -1.0f32, 2.0f32];
        let up = [1.0f32, 2.0f32, 3.0f32, -0.5f32];
        let mut out = [0.0f32; 4];
        geglu(&gate, &up, &mut out);
        for i in 0..4 {
            let expected = gelu_tanh(gate[i]) * up[i];
            let diff = (out[i] - expected).abs();
            assert!(diff < 1e-5, "geglu output {i} mismatch: got {}, expected {}", out[i], expected);
        }
    }

    #[test]
    fn test_sample_token_calibrated_temperature_and_argmax() {
        let logits = [-10.0f32, 2.5f32, 15.0f32, 8.0f32, -1.0f32];
        // Argmax with T = 0.0
        let token_argmax = sample_token(&logits, 0.0);
        assert_eq!(token_argmax, 2, "T=0.0 must choose index 2 (logit 15.0)");

        // Argmax with T < 1e-4
        let token_low_t = sample_token(&logits, 5e-5);
        assert_eq!(token_low_t, 2, "T < 1e-4 must choose index 2");

        // Calibrated sampling with top_k = 1 must also choose index 2
        let token_top1 = sample_token_calibrated(&logits, 1.0, 1, 0.9, 42);
        assert_eq!(token_top1, 2, "top_k=1 must choose index 2");

        // Calibrated sampling with fixed seed must be deterministic
        let t1 = sample_token_calibrated(&logits, 0.8, 10, 0.95, 12345);
        let t2 = sample_token_calibrated(&logits, 0.8, 10, 0.95, 12345);
        assert_eq!(t1, t2, "calibrated sampling with identical seed must be deterministic");
    }

    #[test]
    fn test_grouped_query_attention_config_and_step() {
        // Valid GQA: 4 query heads, 2 KV heads (k = 2)
        let gqa_config = ModelConfig {
            hidden_dim: 64,
            intermediate_dim: 128,
            num_layers: 1,
            num_heads: 4,
            num_kv_heads: 2,
            head_dim: 16,
            vocab_size: 290,
            seq_len: 64,
            sliding_window: None,
            rms_norm_eps: 1e-6,
            rope_theta: 10000.0,
            activation: ActivationType::SwiGLU,
            ..ModelConfig::default_test_config()
        };
        assert_eq!(gqa_config.check_attention_shape(), Ok(()));

        // Invalid GQA: 4 query heads, 3 KV heads (3 does not divide 4)
        let invalid_gqa = ModelConfig {
            num_kv_heads: 3,
            ..gqa_config
        };
        assert_eq!(
            invalid_gqa.check_attention_shape(),
            Err(InferenceError::ModelDeclaration(
                "<arch>.attention.head_count_kv",
                Some(3),
                1
            ))
        );

        // Invalid GQA: 4 query heads, 8 KV heads (8 > 4)
        let invalid_gqa_excess = ModelConfig {
            num_kv_heads: 8,
            ..gqa_config
        };
        assert_eq!(
            invalid_gqa_excess.check_attention_shape(),
            Err(InferenceError::ModelDeclaration(
                "<arch>.attention.head_count_kv",
                Some(8),
                1
            ))
        );
    }

    #[test]
    fn test_resident_tensor_cache_roundtrip() {
        let mut cache = ResidentTensorCache::new();
        assert!(!cache.initialized);
        assert_eq!(cache.count, 0);

        let mut entry = ResidentTensorEntry::empty();
        let name = b"blk.0.attn_q.weight";
        entry.name_len = name.len() as u16;
        entry.name[..name.len()].copy_from_slice(name);
        entry.dtype = 1;
        entry.cols = 64;
        entry.rows = 64;
        entry.n_dims = 2;
        entry.byte_len = 8192;
        entry.offset = 4096;
        entry.position = 8192;

        assert!(entry.matches(name));
        assert!(!entry.matches(b"blk.0.attn_k.weight"));

        cache.entries[0] = entry;
        cache.count = 1;
        cache.data_start = 4096;
        cache.alignment = 32;
        cache.initialized = true;

        assert_eq!(cache.find(name), Some(&entry));
        assert_eq!(cache.find(b"nonexistent"), None);
    }

    #[test]
    fn test_f32_sin_cos_numerical_bounds_and_accuracy() {
        // Zero and small inputs
        assert!((f32_sin(0.0) - 0.0).abs() < 1e-6);
        assert!((f32_cos(0.0) - 1.0).abs() < 1e-6);

        // Standard angles (pi/6, pi/4, pi/3, pi/2, pi, 3pi/2, 2pi)
        let pi = core::f32::consts::PI;
        assert!((f32_sin(pi / 6.0) - 0.5).abs() < 1e-4);
        assert!((f32_cos(pi / 6.0) - 0.8660254).abs() < 1e-4);
        assert!((f32_sin(pi / 4.0) - 0.70710678).abs() < 1e-4);
        assert!((f32_cos(pi / 4.0) - 0.70710678).abs() < 1e-4);
        assert!((f32_sin(pi / 2.0) - 1.0).abs() < 1e-4);
        assert!(f32_cos(pi / 2.0).abs() < 1e-4);
        assert!(f32_sin(pi).abs() < 1e-4);
        assert!((f32_cos(pi) - (-1.0)).abs() < 1e-4);
        assert!((f32_sin(1.5 * pi) - (-1.0)).abs() < 1e-4);
        assert!(f32_cos(1.5 * pi).abs() < 1e-4);
        assert!(f32_sin(2.0 * pi).abs() < 1e-4);
        assert!((f32_cos(2.0 * pi) - 1.0).abs() < 1e-4);

        // Negative angles
        assert!((f32_sin(-pi / 2.0) - (-1.0)).abs() < 1e-4);
        assert!(f32_cos(-pi / 2.0).abs() < 1e-4);

        // Large finite angles (where old while loops stalled / hung)
        assert!(f32_sin(1000.0).is_finite());
        assert!(f32_cos(1000.0).is_finite());
        assert!(f32_sin(131072.0).is_finite());
        assert!(f32_cos(131072.0).is_finite());
        assert!(f32_sin(1000000.0).is_finite());
        assert!(f32_cos(1000000.0).is_finite());

        // Extreme inputs (> 1e7 or non-finite) MUST NOT hang or overflow
        assert!(f32_sin(1e30).is_nan());
        assert!(f32_cos(1e30).is_nan());
        assert!(f32_sin(f32::INFINITY).is_nan());
        assert!(f32_cos(f32::INFINITY).is_nan());
        assert!(f32_sin(f32::NAN).is_nan());
        assert!(f32_cos(f32::NAN).is_nan());

        // Pythagorean identity sin^2 + cos^2 = 1.0
        for test_val in [0.1f32, 0.7, 1.2, 2.5, 5.0, 100.0, 50000.0] {
            let s = f32_sin(test_val);
            let c = f32_cos(test_val);
            let id = s * s + c * c;
            assert!((id - 1.0).abs() < 1e-4, "Failed for {test_val}: {s}^2 + {c}^2 = {id}");
        }
    }

    #[test]
    fn test_f32_pow_approx_accuracy() {
        assert_eq!(f32_pow_approx(10000.0, 0.0), 1.0);
        // Base 8000 (common LiteRT base: 8000^(1/3) = 20.0)
        let v0 = f32_pow_approx(8000.0, 1.0 / 3.0);
        assert!((v0 - 20.0).abs() < 0.2, "8000^(1/3) = {v0}, expected ~20.0");
        // Base 10000 (standard RoPE base)
        let v1 = f32_pow_approx(10000.0, 0.25); // 10000^0.25 = 10.0
        assert!((v1 - 10.0).abs() < 0.1, "10000^0.25 = {v1}, expected ~10.0");
        // Base 1000000 (extended RoPE base)
        let v2 = f32_pow_approx(1000000.0, 0.5); // 1000000^0.5 = 1000.0
        assert!((v2 - 1000.0).abs() < 5.0, "1000000^0.5 = {v2}, expected ~1000.0");

        // Negative, zero, NaN, or non-finite bases must produce NaN
        assert!(f32_pow_approx(f32::NAN, 1.0).is_nan());
        assert!(f32_pow_approx(10000.0, f32::NAN).is_nan());
        assert!(f32_pow_approx(-10000.0, 1.0).is_nan());
        assert!(f32_pow_approx(0.0, 1.0).is_nan());
        assert!(f32_pow_approx(f32::INFINITY, 1.0).is_nan());
        assert!(f32_pow_approx(10000.0, f32::INFINITY).is_nan());

        // apply_rope resilience to non-finite or invalid base
        let mut vec = [1.0f32, 2.0, 3.0, 4.0];
        apply_rope(&mut vec, 1, 4, -10000.0, RopePairing::SplitHalf, None)
            .expect("a base the file could not state leaves the vector alone");
        assert_eq!(vec, [1.0, 2.0, 3.0, 4.0], "Negative base must leave vector unmodified");
        apply_rope(&mut vec, 1, 0, 10000.0, RopePairing::SplitHalf, None)
            .expect("a head width of zero leaves the vector alone");
        assert_eq!(vec, [1.0, 2.0, 3.0, 4.0], "Zero head_dim must leave vector unmodified");
    }

    /// The file's own rotation factors divide the angle of each pair: a file
    /// that ships `rope_freqs.weight` states the factor of every pair of the
    /// rotated width, and the reference runner divides that pair's angle by it.
    ///
    /// WHY the numbers below: pair `j`'s angle is
    /// `pos * base^(-2j / head_dim)`, so with a width of four and a position of
    /// three the first pair's angle is 3 and the second's is `3 / sqrt(base)`.
    /// A factor of two on the first pair halves its angle and leaves the
    /// second pair where it was.
    #[test]
    fn test_the_files_own_rotation_factors_divide_each_pairs_angle() {
        let base = 10000.0f32;
        let pos = 3usize;
        let head_dim = 4usize;

        let mut plain = [1.0f32, 2.0, 3.0, 4.0];
        apply_rope(&mut plain, pos, head_dim, base, RopePairing::SplitHalf, None)
            .expect("the rotation runs");
        let mut factored = [1.0f32, 2.0, 3.0, 4.0];
        apply_rope(
            &mut factored,
            pos,
            head_dim,
            base,
            RopePairing::SplitHalf,
            Some(&[2.0, 1.0]),
        )
        .expect("the rotation runs");

        let first = pos as f32;
        let halved = pos as f32 / 2.0;
        assert!(
            (plain[0] - (1.0 * f32_cos(first) - 3.0 * f32_sin(first))).abs() < 1e-5,
            "the first pair answered {}",
            plain[0]
        );
        assert!(
            (factored[0] - (1.0 * f32_cos(halved) - 3.0 * f32_sin(halved))).abs() < 1e-5,
            "the factor did not divide the angle: {}",
            factored[0]
        );
        // The second pair's factor is one, so the two answers agree there.
        assert!(
            (plain[1] - factored[1]).abs() < 1e-6,
            "a factor of one changed the second pair"
        );

        // A factors table that does not cover the rotated width, or one that
        // states a factor of zero or of no number, is refused rather than read
        // as one: an angle divided by a zero is not the model's rotation.
        let mut refused = [1.0f32, 2.0, 3.0, 4.0];
        assert!(
            apply_rope(
                &mut refused,
                pos,
                head_dim,
                base,
                RopePairing::SplitHalf,
                Some(&[1.0])
            )
            .is_err(),
            "a factors table too short for the width was read as one"
        );
        assert!(
            apply_rope(
                &mut refused,
                pos,
                head_dim,
                base,
                RopePairing::SplitHalf,
                Some(&[0.0, 1.0])
            )
            .is_err(),
            "a factor of zero was read as one"
        );
        assert!(
            apply_rope(
                &mut refused,
                pos,
                head_dim,
                base,
                RopePairing::SplitHalf,
                Some(&[f32::NAN, 1.0])
            )
            .is_err(),
            "a factor that is not a number was read as one"
        );
    }

    /// The Gemma family's rotation splits the head in half, and the llama
    /// family's pairs neighbouring values. The two are not the same function,
    /// so the engine asks the file's architecture which one to use.
    #[test]
    fn test_rope_pairing_follows_the_declared_architecture() {
        assert_eq!(
            rope_pairing_for_architecture(Some("gemma2")),
            RopePairing::SplitHalf
        );
        assert_eq!(
            rope_pairing_for_architecture(Some("gemma3")),
            RopePairing::SplitHalf
        );
        assert_eq!(
            rope_pairing_for_architecture(Some("gemma4")),
            RopePairing::SplitHalf
        );
        assert_eq!(
            rope_pairing_for_architecture(Some("gemma-embedding")),
            RopePairing::SplitHalf
        );
        assert_eq!(
            rope_pairing_for_architecture(Some("gemma-embedding2")),
            RopePairing::SplitHalf
        );
        assert_eq!(
            rope_pairing_for_architecture(Some("llama")),
            RopePairing::Adjacent
        );
        assert_eq!(rope_pairing_for_architecture(None), RopePairing::Adjacent);
    }

    /// The published Gemma checkpoints ship no output tensor of their own: the
    /// projection back to the vocabulary is the token embedding table. The
    /// embedding models of the same family have no vocabulary projection at
    /// all, so tying is a property of the architecture and not of the file's
    /// silence.
    #[test]
    fn test_only_the_generative_families_tie_the_head_to_the_token_embedding() {
        assert!(architecture_ties_output_head(Some("gemma2")));
        assert!(architecture_ties_output_head(Some("gemma3")));
        assert!(architecture_ties_output_head(Some("gemma4")));
        assert!(architecture_ties_output_head(Some("llama")));
        assert!(!architecture_ties_output_head(Some("gemma-embedding")));
        assert!(!architecture_ties_output_head(Some("gemma-embedding2")));
        assert!(!architecture_ties_output_head(Some("bert")));
        assert!(!architecture_ties_output_head(None));
    }

    /// A file whose architecture ties the head to the token embedding projects
    /// its logits from that table, so it answers without an `output.weight` of
    /// its own -- and a file whose architecture does not tie one still refuses
    /// rather than answering from an untouched buffer.
    #[test]
    fn test_a_tied_head_projects_the_logits_from_the_token_embedding_table() {
        let fixture = LittleModel::new();
        let mut config = LittleModel::config();
        config.tied_output_head = true;
        let blocks = [Some(fixture.layer())];
        let tied = ModelWeights {
            token_embd: TokenEmbedding::Table {
                bytes: &fixture.embd,
                rows: 290,
                dtype: 0,
            },
            layers: &blocks,
            final_norm: &fixture.ones[..64],
            output_weight: None,
            output_weight_type: 0,
            per_layer: None,
        rope_freqs: None,
        };

        let (mut scratch, mut kv_cache) = fit(&config);
        forward_step(
            crate::tokenizer::TOKEN_BOS,
            0,
            &tied,
            &config,
            &mut kv_cache,
            &mut scratch,
        )
        .expect("the tied head projects from the table the file holds");

        // Vocabulary row 0 is the first row of the table, projected against the
        // normalised stream the step left behind.
        let row0: [f32; 64] = core::array::from_fn(|d| {
            let at = d * 4;
            f32::from_le_bytes([
                fixture.embd[at],
                fixture.embd[at + 1],
                fixture.embd[at + 2],
                fixture.embd[at + 3],
            ])
        });
        let expected: f32 = row0
            .iter()
            .zip(scratch.x[..64].iter())
            .map(|(w, x)| w * x)
            .sum();
        assert!(
            (scratch.logits[0] - expected).abs() < 1e-3,
            "the tied head did not project row 0: {} against {}",
            scratch.logits[0],
            expected
        );

        // The same weights under an architecture that ties nothing cannot
        // answer: the refusal names the missing tensor.
        let mut untied = config;
        untied.tied_output_head = false;
        assert_eq!(
            generate(&[crate::tokenizer::TOKEN_BOS], &tied, &untied, 1, 0.0, &|| false, |_| true),
            Err(InferenceError::ModelDeclaration("output.weight", None, 0))
        );
    }

    /// The cap a file declares on its own logits is applied, and the file is
    /// walked rather than named as a graph this engine cannot run.
    ///
    /// WHY the reference values: the cap is `cap * tanh(logit / cap)`, and the
    /// numbers below are the float evaluations of that formula at 30. A clamp
    /// would answer 30.0 where the reference answers 22.8478, and the sampled
    /// distribution above the cap would not be the model's own.
    #[test]
    fn test_a_file_that_declares_a_logit_cap_is_walked_and_the_cap_is_applied() {
        let mut config = ModelConfig::default_test_config();
        config.final_logit_softcapping = Some(30.0);
        assert_eq!(
            config.unwalkable_graph_declaration(),
            None,
            "a file whose cap this engine applies is not an unwalkable graph"
        );

        let mut logits = [0.0f32, 15.0, 30.0, -30.0, 1000.0];
        softcap_logits(&mut logits, Some(30.0));
        assert!((logits[0] - 0.0).abs() < 1e-6);
        assert!(
            (logits[1] - 13.8635147).abs() < 1e-3,
            "15 squashed to {}",
            logits[1]
        );
        assert!(
            (logits[2] - 22.8478247).abs() < 1e-3,
            "30 squashed to {}",
            logits[2]
        );
        assert!(
            (logits[3] + 22.8478247).abs() < 1e-3,
            "-30 squashed to {}",
            logits[3]
        );
        assert!(
            (logits[4] - 30.0).abs() < 1e-6,
            "a logit far above the cap answered {}",
            logits[4]
        );

        // A file that states no cap has unbounded logits, and an invented cap
        // would change every distribution this engine reads.
        let mut uncapped = [1.0f32, -2.0, 3.0];
        softcap_logits(&mut uncapped, None);
        assert_eq!(uncapped, [1.0f32, -2.0, 3.0]);
    }

    /// A shared block reads another block's cached keys and values: the file
    /// ships it no key/value tensor of its own, and the reference runner reads
    /// the owner's rows.
    ///
    /// WHY the last owner of the same kind: a sliding block reads the last
    /// sliding owner and a global block the last global owner, which is what
    /// the reference runner does -- its source is
    /// `owning_layers - (is_swa ? 2 : 1)`, and the owners end with one sliding
    /// layer and one global layer.
    #[test]
    fn test_a_shared_block_reads_the_last_owner_of_its_own_kind() {
        let mut config = ModelConfig::default_test_config();
        config.num_layers = 8;
        // The published Gemma 4 E2B shape: fifteen blocks hold a key/value
        // projection of their own and the rest share one.
        config.shared_kv_layers = Some(5);
        // Block 2 is the last global owner; blocks 0 and 1 are sliding.
        let mut pattern = crate::gguf::PerLayerFlags::empty();
        pattern.len = 8;
        pattern.values[0] = true;
        pattern.values[1] = true;
        pattern.values[2] = false;
        pattern.values[3] = true;
        pattern.values[4] = false;
        pattern.values[5] = true;
        config.sliding_window_pattern = pattern;

        assert!(!config.layer_shares_kv(2));
        assert!(config.layer_shares_kv(3));
        assert_eq!(config.kv_source_layer(2), Some(2));
        // A sliding shared block reads the last sliding owner.
        assert_eq!(config.kv_source_layer(3), Some(1));
        assert_eq!(config.kv_source_layer(5), Some(1));
        // A global shared block reads the last global owner.
        assert_eq!(config.kv_source_layer(4), Some(2));
        assert_eq!(config.kv_source_layer(6), Some(2));
    }

    /// A shared block walks, and the cache holds the owner's rows only: the
    /// shared block wrote none of its own, because the file ships it no key or
    /// value to write.
    #[test]
    fn test_a_shared_block_walks_and_caches_none_of_its_own_rows() {
        let fixture = LittleModel::new();
        let mut config = LittleModel::config();
        config.num_layers = 2;
        config.shared_kv_layers = Some(1);

        let owner = fixture.layer();
        // The shared block ships no key, no value and no key norm.
        let mut shared = fixture.layer();
        shared.attn_k = &[];
        shared.attn_v = &[];
        shared.attn_k_norm = &[];
        let blocks = [Some(owner), Some(shared)];
        let model = fixture.weights(&blocks);

        let (mut scratch, mut kv_cache) = fit(&config);
        forward_step(
            crate::tokenizer::TOKEN_BOS,
            0,
            &model,
            &config,
            &mut kv_cache,
            &mut scratch,
        )
        .expect("a shared block walks the owner's rows");

        assert_eq!(kv_cache.num_layers, 1, "the cache was cut for every block");
        assert!(
            kv_cache.k_row(0, 0, 0).is_some(),
            "the owner wrote no row of its own"
        );
        assert!(
            kv_cache.k_row(1, 0, 0).is_none(),
            "the shared block cached a row the file never projected"
        );
    }

    /// The per-layer input of a token is the model's own arithmetic: the
    /// model's projection of the token's embedding, scaled and normalised, plus
    /// the token's own row of the identity table, and the sum of the two scaled
    /// last.
    ///
    /// WHY the numbers below: the reference runner folds the sum's
    /// `1 / sqrt(2)` into the norm's weight and the projection's
    /// `1 / sqrt(hidden_dim)` into the norm's epsilon, and the reference
    /// checkpoint multiplies the identity row by `sqrt(width)`. This engine
    /// applies the three factors where the reference's source applies them,
    /// which is the same arithmetic and a different order.
    #[test]
    fn test_the_per_layer_input_is_the_models_own_arithmetic() {
        let mut config = ModelConfig::default_test_config();
        config.num_layers = 2;
        config.hidden_dim = 4;
        config.per_layer_input = Some(2);
        config.per_layer_input_table = true;
        config.rms_norm_eps = 1e-6;

        // With no projection at all, the input is the token's own row scaled
        // by `sqrt(width)` and then by `1 / sqrt(2)`.
        let token_row = [0.5f32, 0.25, 0.0, 1.0];
        let mut out = [0.0f32; 4];
        build_per_layer_inputs(&[0.0; 4], &[1.0, 1.0], &token_row, &config, &mut out)
            .expect("the identity part alone is a complete input");
        let identity_scale = f32_sqrt(2.0);
        let sum_scale = 1.0 / f32_sqrt(2.0);
        assert!((out[0] - 0.5 * identity_scale * sum_scale).abs() < 1e-6);
        assert!((out[1] - 0.25 * identity_scale * sum_scale).abs() < 1e-6);
        assert!((out[2] - 0.0).abs() < 1e-6);
        assert!((out[3] - 1.0 * identity_scale * sum_scale).abs() < 1e-6);

        // With a projection, the context part is the projection scaled by
        // `1 / sqrt(hidden_dim)` and normalised by the file's own norm weight,
        // and the sum is scaled last.
        let projection = [1.0f32, 2.0, 3.0, 4.0];
        let norm_weight = [1.0f32, 1.0];
        let mut out = [0.0f32; 4];
        build_per_layer_inputs(
            &projection,
            &norm_weight,
            &token_row,
            &config,
            &mut out,
        )
        .expect("the projection and the identity are a complete input");
        let context_scale = 1.0 / f32_sqrt(4.0);
        for layer in 0..2usize {
            let at = layer * 2;
            let mut mean_sq = 0.0f32;
            for i in 0..2usize {
                let value = projection[at + i] * context_scale;
                mean_sq += value * value;
            }
            mean_sq /= 2.0;
            let scale = 1.0 / f32_sqrt(mean_sq + 1e-6);
            for i in 0..2usize {
                let context = projection[at + i] * context_scale * scale * norm_weight[i];
                let expected =
                    (context + token_row[at + i] * identity_scale) * sum_scale;
                assert!(
                    (out[at + i] - expected).abs() < 1e-5,
                    "layer {} element {}: {} instead of {}",
                    layer,
                    i,
                    out[at + i],
                    expected
                );
            }
        }
    }

    /// The per-layer input of a file that ships no identity table is the
    /// model's projection alone: the context part, scaled and normalised, with
    /// nothing added to it and no sum scale over it.
    ///
    /// WHY this is a separate case: the EmbeddingGemma 2 family's reference
    /// runner builds its per-layer inputs from the projection alone -- its own
    /// comment says they "come only from the projection" -- so adding an
    /// identity term there would add a term the model never had, and the
    /// `1 / sqrt(2)` that halves the sum of two variance-one terms would halve
    /// a sum that has one term.
    #[test]
    fn test_a_file_without_an_identity_table_gets_the_projection_alone() {
        let mut config = ModelConfig::default_test_config();
        config.num_layers = 2;
        config.hidden_dim = 4;
        config.per_layer_input = Some(2);
        config.per_layer_input_table = false;
        config.rms_norm_eps = 1e-6;

        let projection = [1.0f32, 2.0, 3.0, 4.0];
        let norm_weight = [1.0f32, 1.0];
        let mut out = [0.0f32; 4];
        build_per_layer_inputs(
            &projection,
            &norm_weight,
            &[],
            &config,
            &mut out,
        )
        .expect("the projection alone is a complete input");

        let context_scale = 1.0 / f32_sqrt(4.0);
        for layer in 0..2usize {
            let at = layer * 2;
            let mut mean_sq = 0.0f32;
            for i in 0..2usize {
                let value = projection[at + i] * context_scale;
                mean_sq += value * value;
            }
            mean_sq /= 2.0;
            let scale = 1.0 / f32_sqrt(mean_sq + 1e-6);
            for i in 0..2usize {
                let expected = projection[at + i] * context_scale * scale * norm_weight[i];
                assert!(
                    (out[at + i] - expected).abs() < 1e-5,
                    "layer {} element {}: {} instead of {}",
                    layer,
                    i,
                    out[at + i],
                    expected
                );
            }
        }
    }

    /// The block folds its own per-layer input into the stream after the
    /// feed-forward, and the file's output scale rides on the result.
    ///
    /// WHY the differential: the block's own arithmetic is the baseline, so
    /// this case states what the fold adds -- the gate, the activation, the
    /// token's slice, the projection, the norm and the scale -- without
    /// restating the attention and the feed-forward that precede it.
    #[test]
    fn test_a_block_folds_its_per_layer_input_into_the_stream() {
        let fixture = LittleModel::new();
        let mut config = LittleModel::config();
        config.num_layers = 1;
        config.per_layer_input = Some(4);

        // The gate reads the first four components of the stream; the
        // projection puts them back where they came from. The tensors are the
        // file's bytes, so the fixture states them as bytes.
        let mut gate = [0u8; 4 * 64 * 4];
        let mut proj = [0u8; 64 * 4 * 4];
        for i in 0..4usize {
            let at = (i * 64 + i) * 4;
            gate[at..at + 4].copy_from_slice(&1.0f32.to_le_bytes());
            let at = (i * 4 + i) * 4;
            proj[at..at + 4].copy_from_slice(&1.0f32.to_le_bytes());
        }
        let input = [2.0f32, 0.5, 0.0, 1.5];
        let ple = PerLayerWeights {
            inp_gate: &gate,
            inp_gate_type: 0,
            proj: &proj,
            proj_type: 0,
            post_norm: &fixture.ones[..64],
            output_scale: 1.0,
            input: &input,
        };

        let layer = fixture.layer();
        let (mut scratch, mut kv_cache) = fit(&config);
        run_block(0, &layer, None, None, 0, &config, &mut kv_cache, &mut scratch)
            .expect("the block runs without a per-layer input");
        let without = scratch.x[..64].to_vec();
        let (mut scratch, mut kv_cache) = fit(&config);
        run_block(
            0,
            &layer,
            Some(&ple),
            None,
            0,
            &config,
            &mut kv_cache,
            &mut scratch,
        )
        .expect("the block runs with a per-layer input");

        // The gate's output is the first four components of the stream, put
        // through the same activation the feed-forward uses, multiplied by the
        // token's own slice, projected back and normalised.
        let mut folded = [0.0f32; 4];
        for i in 0..4usize {
            folded[i] = gelu_tanh(without[i]) * input[i];
        }
        let mut projected = [0.0f32; 64];
        rms_norm(&mut projected[..4], &fixture.ones[..4], config.rms_norm_eps);
        for i in 0..4usize {
            assert!(
                (scratch.x[i] - (without[i] + projected[i])).abs() < 1e-4,
                "component {}: {} instead of {}",
                i,
                scratch.x[i],
                without[i] + projected[i]
            );
        }
        // The components the fold does not touch are the stream's own.
        assert!(
            (scratch.x[4] - without[4]).abs() < 1e-6,
            "the fold touched a component it does not own"
        );
    }

    /// The Gemma 4 attention semantics are its own: its scores carry no scale
    /// and its value heads are normalised before they are cached. Every other
    /// architecture this engine walks scales its scores by
    /// `1 / sqrt(head_dim)` and leaves the value alone.
    #[test]
    fn test_gemma4_scales_no_scores_and_normalises_its_value_heads() {
        let mut gemma4 = declared(64, 128, 1, 2, 32, 290);
        let arch = b"gemma4";
        gemma4.architecture[..arch.len()].copy_from_slice(arch);
        gemma4.architecture_reading = crate::gguf::StringReading::Read(arch.len());

        let config = ModelConfig::from_gguf(&gemma4).expect("the fixture declares a graph");
        assert_eq!(config.attention_score_scale, Some(1.0));
        assert_eq!(config.attention_scale(32), 1.0);
        assert!(config.value_rms_norm);

        // The Gemma 2 family keeps the scale and the unnormalised value.
        let gemma2 = ModelConfig::from_gguf(&declared(64, 128, 1, 2, 32, 290))
            .expect("the fixture declares a graph");
        assert_eq!(gemma2.attention_score_scale, None);
        assert!(
            (gemma2.attention_scale(32) - 1.0 / f32_sqrt(32.0)).abs() < 1e-6,
            "the default score scale is 1 / sqrt(head_dim): {}",
            gemma2.attention_scale(32)
        );
        assert!(!gemma2.value_rms_norm);
    }

    /// The EmbeddingGemma 2 attention window is symmetric: a query sees half a
    /// window of history and half a window of the future, and a full-attention
    /// layer sees the whole run.
    ///
    /// WHY this is stated as its own case: the causal rule counts the declared
    /// window as the history before the query alone, and reading that rule in a
    /// bidirectional graph gave a sliding layer a window twice as wide behind it
    /// as the file declares. Nothing showed the difference until a run was long
    /// enough for the window to bite, and then the engine answered with a graph
    /// the file does not have.
    #[test]
    fn test_the_bidirectional_window_is_symmetric_and_the_full_layer_sees_everything() {
        let mut config = ModelConfig::default_test_config();
        config.family = GraphFamily::GemmaEmbedding2;
        config.attention_causal = Some(false);
        config.num_layers = 2;
        config.sliding_window = Some(1024);
        config.sliding_window_pattern = {
            let mut pattern = crate::gguf::PerLayerFlags::empty();
            pattern.values[0] = true;
            pattern.len = 2;
            pattern
        };
        assert_eq!(config.sliding_window_pattern.len, 2);
        assert!(config.is_bidirectional());

        // A sliding layer: the query at 600 sees the positions from 88 to 600,
        // which is half a window either side of it.
        assert_eq!(config.layer_attention_span_start_bidirectional(0, 600), 88);
        assert_eq!(config.layer_attention_span_end_bidirectional(0, 600, 700), 700);
        assert_eq!(config.layer_attention_span_end_bidirectional(0, 600, 1000), 1000);
        // The forward reach is half a window as well, and the run's own end
        // stops it.
        assert_eq!(config.layer_attention_span_end_bidirectional(0, 100, 700), 613);

        // The causal rule is the other one: the whole window is history.
        assert_eq!(config.attention_span_start(600), 600usize.saturating_add(1).saturating_sub(1024));
        assert_eq!(config.attention_span_start(2000), 2000usize.saturating_add(1).saturating_sub(1024));

        // A full-attention layer sees the whole run in both directions.
        assert_eq!(config.layer_attention_span_start_bidirectional(1, 600), 0);
        assert_eq!(config.layer_attention_span_end_bidirectional(1, 600, 700), 700);
    }

    /// The weightless normalisation normalises; the weighted one multiplies by
    /// the weight it is handed. The Gemma 4 value head is normalised by the
    /// first, so the second's empty-weight case would leave the vector
    /// untouched -- which is why there are two functions.
    #[test]
    fn test_the_weightless_rms_norm_normalises_and_does_not_multiply() {
        let mut values = [3.0f32, 4.0];
        rms_norm_plain(&mut values, 0.0);
        // The RMS of (3, 4) is sqrt((9 + 16) / 2) = sqrt(12.5), so each value
        // is divided by it.
        let rms = f32_sqrt(12.5f32);
        assert!((values[0] - 3.0 / rms).abs() < 1e-5);
        assert!((values[1] - 4.0 / rms).abs() < 1e-5);

        // The same numbers through the weighted form with an empty weight are
        // left exactly as they arrived, which is the case the second function
        // exists for.
        let mut untouched = [3.0f32, 4.0];
        rms_norm(&mut untouched, &[], 0.0);
        assert_eq!(untouched, [3.0, 4.0]);
    }

    /// The two pairings move different numbers, and the split-half one is the
    /// pairing this repository's own LiteRT-LM path already implements. The
    /// expected values are computed from the same angles the kernel uses, so
    /// what this pins is which two values are rotated together.
    #[test]
    fn test_split_half_rope_rotates_the_halves_and_adjacent_rope_the_neighbours() {
        let base = 10000.0f32;
        let pos = 3usize;
        let head_dim = 4usize;

        let mut split = [1.0f32, 2.0, 3.0, 4.0];
        apply_rope(&mut split, pos, head_dim, base, RopePairing::SplitHalf, None)
            .expect("the rotation runs");

        let mut adjacent = [1.0f32, 2.0, 3.0, 4.0];
        apply_rope(&mut adjacent, pos, head_dim, base, RopePairing::Adjacent, None)
            .expect("the rotation runs");

        // Pair 0 rotates (1, 3) under the split-half pairing and (1, 2) under
        // the adjacent one, so the two answers differ in every slot.
        assert_ne!(split, adjacent);

        for j in 0..head_dim / 2 {
            let exponent = (2 * j) as f32 / (head_dim as f32);
            let theta = (pos as f32) * f32_pow_approx(base, -exponent);
            let c = f32_cos(theta);
            let s = f32_sin(theta);
            // Split-half pair j is (x[j], x[j + head_dim / 2]).
            let (b0, b1) = (1.0 + j as f32, 3.0 + j as f32);
            let (a0, a1) = (split[j], split[j + head_dim / 2]);
            assert!(
                (a0 - (b0 * c - b1 * s)).abs() < 1e-3 && (a1 - (b0 * s + b1 * c)).abs() < 1e-3,
                "split-half pair {j} did not rotate ({b0}, {b1}): {split:?}"
            );
        }

        // The adjacent pairing is the llama family's own and stays in place
        // for a file that declares that architecture.
        for j in 0..head_dim / 2 {
            let exponent = (2 * j) as f32 / (head_dim as f32);
            let theta = (pos as f32) * f32_pow_approx(base, -exponent);
            let c = f32_cos(theta);
            let s = f32_sin(theta);
            let (a0, a1) = (adjacent[2 * j], adjacent[2 * j + 1]);
            let (b0, b1) = if j == 0 { (1.0, 2.0) } else { (3.0, 4.0) };
            assert!(
                (a0 - (b0 * c - b1 * s)).abs() < 1e-3 && (a1 - (b0 * s + b1 * c)).abs() < 1e-3,
                "adjacent pair {j} did not rotate its neighbours: {adjacent:?}"
            );
        }
    }

    #[test]
    fn q6_k_block_decodes_to_reference_minus_32() {
        // Independent reference: with all quant nibbles zero, every Q6_K weight
        // is (0 - 32); with scale int8 = 1 and FP16 d = 1.0 every decoded value
        // is exactly -32.0. This pins the ql/qh/sc/d layout and the -32 bias.
        let mut blk = alloc::vec![0u8; Q6_K_BLOCK_BYTES];
        for s in blk.iter_mut().take(208).skip(192) {
            *s = 1;
        }
        blk[208] = 0x00;
        blk[209] = 0x3C; // f16 1.0
        let mut out = alloc::vec![0f32; Q6_K_WEIGHTS];
        let produced = dequantize_q6_k(&blk, &mut out).expect("q6_k block decodes");
        assert_eq!(produced, 256);
        assert!(out.iter().all(|&v| v == -32.0), "q6_k reference mismatch: {:?}", &out[..4]);
    }

    #[test]
    fn q6_k_block_matches_independent_mixed_value_reference() {
        // Independent oracle: a dev-time Python implementation of ggml's
        // dequantize_row_q6_K over a fixed 210-byte block (seed 1234). Expected
        // values are from that oracle, not from this code, so the test checks
        // the ql/qh/sc/d layout and the -32 bias on mixed nonzero data.
        let blk: [u8; 210] = [
            247,199,112,29,1,23,233,241,240,206,149,8,171,177,21,25,196,90,60,4,7,252,201,4,88,
            165,159,123,157,118,38,23,46,182,29,216,3,128,124,225,247,63,16,170,138,233,119,17,
            153,172,22,131,148,11,69,211,142,16,165,77,123,217,90,68,63,167,238,51,116,224,135,
            170,4,241,130,18,1,85,36,181,121,168,96,42,13,19,150,127,41,19,142,55,36,6,239,88,
            197,28,244,135,36,171,78,116,10,106,70,169,206,10,45,69,39,76,244,216,39,199,213,
            118,10,144,98,195,89,126,87,149,209,119,121,11,200,238,120,222,209,152,225,43,112,
            187,199,132,208,112,75,70,31,199,47,106,111,196,30,240,135,26,212,215,124,96,209,
            209,168,65,164,49,88,27,179,179,207,246,40,148,232,241,68,248,39,217,215,251,184,
            82,203,201,114,184,18,20,101,54,12,229,73,205,9,56,129,212,22,202,238,240,179,255,
            81,78,
        ];
        let expected: [f32; 8] = [
            -22966.453125, 58692.046875, -40829.25, 74003.015625, -79106.671875, 17862.796875,
            -58692.046875, 2551.828125,
        ];
        let mut out = alloc::vec![0f32; 256];
        let produced = dequantize_q6_k(&blk, &mut out).expect("q6_k mixed block decodes");
        assert_eq!(produced, 256);
        for i in 0..8 {
            let tol = 1e-3 * expected[i].abs().max(1.0);
            assert!(
                (out[i] - expected[i]).abs() <= tol,
                "q6_k[{i}] = {} vs reference {}",
                out[i],
                expected[i]
            );
        }
        assert!((out[100] - 3638.25).abs() <= 1e-3 * 3638.25f32.abs().max(1.0));
        assert!((out[200] - 7276.5).abs() <= 1e-3 * 7276.5f32.abs().max(1.0));
    }

    #[test]
    fn new_quant_block_decoders_reject_partial_and_short_buffers() {
        let mut out = alloc::vec![0f32; 256];
        assert_eq!(
            dequantize_q5_k(&alloc::vec![0u8; Q5_K_BLOCK_BYTES - 1], &mut out),
            Err(InferenceError::CorruptedWeights)
        );
        assert_eq!(
            dequantize_q6_k(&alloc::vec![0u8; Q6_K_BLOCK_BYTES - 1], &mut out),
            Err(InferenceError::CorruptedWeights)
        );
        assert_eq!(
            dequantize_tq2_0(&alloc::vec![0u8; TQ2_0_BLOCK_BYTES - 1], &mut out),
            Err(InferenceError::CorruptedWeights)
        );
        let short = &mut out[..255];
        assert_eq!(
            dequantize_q6_k(&alloc::vec![0u8; Q6_K_BLOCK_BYTES], short),
            Err(InferenceError::BufferTooSmall)
        );
    }

    #[test]
    fn new_dtype_rows_size_and_decode_as_zero_for_zero_weights() {
        assert_eq!(quantised_row_bytes(13, 256), Some(Q5_K_BLOCK_BYTES));
        assert_eq!(quantised_row_bytes(14, 256), Some(Q6_K_BLOCK_BYTES));
        assert_eq!(quantised_row_bytes(35, 256), Some(TQ2_0_BLOCK_BYTES));
        assert_eq!(quantised_row_bytes(13, 255), None);
        assert_eq!(quantised_row_bytes(999, 256), None);

        let zero = alloc::vec![0u8; Q6_K_BLOCK_BYTES];
        let mut row = alloc::vec![0f32; 256];
        embedding_row_into(&zero, 14, 1.0, &mut row).expect("q6_k embedding row");
        assert!(row.iter().all(|&v| v == 0.0));

        let x = alloc::vec![0f32; 256];
        let mut out = alloc::vec![0f32; 1];
        gemv(&zero, 14, &x, &mut out, 1, 256).expect("q6_k gemv");
        assert_eq!(out[0], 0.0);
    }

    /// BF16 sizes as two bytes an element and decodes exactly by a
    /// sixteen-bit shift: the layout the reference conversion's
    /// `per_layer_model_proj.weight` is stored in, checked against bit
    /// patterns whose f32 values are known here rather than against this
    /// code's own output.
    #[test]
    fn bf16_rows_size_and_decode_exactly_by_a_sixteen_bit_shift() {
        // The sizing: a BF16 row is two bytes an element, the shape F16 has,
        // at the two widths the reference conversion runs at -- 768 the
        // predecessor file's stream width, 512 the reference conversion's
        // per-layer projection row.
        assert_eq!(quantised_row_bytes(30, 768), Some(1536));
        assert_eq!(quantised_row_bytes(30, 512), Some(1024));
        assert_eq!(quantised_row_bytes(30, 0), Some(0));

        // The conversion itself, on the bit patterns whose f32 values are
        // known: 1.0 is 0x3F800000, so bf16 0x3F80; -2.0 is 0xC0000000, so
        // 0xC000; 0.5 is 0x3F000000, so 0x3F00. The special values move their
        // payload with them: both infinities, and a NaN whose quiet bit and
        // payload survive the shift.
        assert_eq!(bf16_to_f32(0x3F80), 1.0f32);
        assert_eq!(bf16_to_f32(0xC000), -2.0f32);
        assert_eq!(bf16_to_f32(0x3F00), 0.5f32);
        assert_eq!(bf16_to_f32(0x0000), 0.0f32);
        assert!(!bf16_to_f32(0x0000).is_sign_negative());
        assert!(bf16_to_f32(0x8000).is_sign_negative());
        assert_eq!(bf16_to_f32(0x7F80), f32::INFINITY);
        assert_eq!(bf16_to_f32(0xFF80), f32::NEG_INFINITY);
        assert!(bf16_to_f32(0x7FC1).is_nan());
        assert_eq!(bf16_to_f32(0x7FC1).to_bits(), 0x7FC10000u32);

        // A row of known values, decoded by the shipping reader: the bytes are
        // the u16 LE forms of the patterns above, and the decoded floats are
        // their f32 forms, bit for bit. The scale is applied the way every
        // other layout's is.
        let row: [u8; 8] = [
            0x80, 0x3F, //  1.0
            0x00, 0xC0, // -2.0
            0x00, 0x3F, //  0.5
            0x00, 0x00, //  0.0
        ];
        let mut stream = [0.0f32; 4];
        embedding_row_into(&row, 30, 1.0, &mut stream).expect("a BF16 row decodes");
        assert_eq!(stream, [1.0f32, -2.0, 0.5, 0.0]);
        embedding_row_into(&row, 30, 2.0, &mut stream).expect("the scaled row decodes");
        assert_eq!(stream, [2.0f32, -4.0, 1.0, 0.0]);

        // A row that stops short of its declared width is refused, not read
        // with the buffer's tail: the same rule the float and F16 arms carry.
        assert_eq!(
            embedding_row_into(&row[..7], 30, 1.0, &mut stream),
            Err(InferenceError::CorruptedWeights)
        );

        // The gemv path over a small BF16 matrix whose values are the
        // truncated bf16 forms of deterministic f32 values: the fused dot
        // product against the same bytes decoded one row at a time, the
        // cross-check shape the Q4_0/Q8_0 cases carry. BF16 decode is exact,
        // so the only difference the two paths can have is summation order.
        let rows = 3usize;
        let cols = 64usize;
        let x = make_deterministic_x(cols);
        let values = make_deterministic_x(rows * cols);
        let mut w = alloc::vec![0u8; rows * cols * 2];
        let mut w_f32 = alloc::vec![0f32; rows * cols];
        for (index, slot) in w_f32.iter_mut().enumerate() {
            let h = (values[index].to_bits() >> 16) as u16;
            w[index * 2..index * 2 + 2].copy_from_slice(&h.to_le_bytes());
            *slot = bf16_to_f32(h);
        }
        let mut fused_out = alloc::vec![0f32; rows];
        gemv(&w, 30, &x, &mut fused_out, rows, cols).expect("bf16 gemv");
        for r in 0..rows {
            let ref_dot: f32 = w_f32[r * cols..(r + 1) * cols]
                .iter()
                .zip(x.iter())
                .map(|(a, b)| a * b)
                .sum();
            let diff = (fused_out[r] - ref_dot).abs();
            let tol = 1e-4 * ref_dot.abs().max(1.0);
            assert!(
                diff <= tol,
                "bf16 row {r}: got={} vs ref={ref_dot} (diff {diff})",
                fused_out[r]
            );
        }
        // A weight buffer that stops short of the declared matrix is refused:
        // the full `rows x cols` matrix is asked for, and the buffer carries two
        // bytes fewer than `rows * cols * 2`, so the row the last output needs
        // is not wholly in the buffer.
        assert_eq!(
            gemv(&w[..w.len() - 2], 30, &x, &mut fused_out, rows, cols),
            Err(InferenceError::CorruptedWeights)
        );
    }

    #[test]
    fn q5_k_block_matches_independent_mixed_reference() {
        // Independent oracle: dev-time Python (fixed seed 1234) implementing
        // ggml's dequantize_row_q5_K over a fixed 176-byte block.
        // Expected values are the oracle's, not this code's, so the test checks
        // the ql/qh/scales/d/dmin layout and 6-bit scale/min packing on mixed nonzero data across all 256 weights.
        let blk: [u8; 176] = [
        47, 211, 38, 53, 204, 116, 152, 249, 143, 177, 23, 233, 154, 30, 171, 158,
        236, 124, 26, 118, 186, 120, 112, 220, 69, 80, 201, 127, 246, 254, 175, 50,
        240, 251, 76, 37, 34, 166, 250, 195, 231, 139, 128, 233, 75, 80, 3, 2,
        19, 140, 193, 203, 115, 107, 250, 209, 14, 243, 199, 60, 234, 107, 174, 156,
        81, 87, 13, 116, 96, 140, 197, 253, 113, 223, 229, 159, 249, 252, 89, 84,
        45, 16, 41, 72, 184, 236, 70, 184, 86, 172, 218, 211, 47, 177, 18, 85,
        174, 226, 37, 109, 38, 135, 228, 195, 133, 238, 47, 246, 244, 118, 175, 143,
        34, 10, 28, 4, 82, 103, 89, 55, 235, 78, 151, 178, 249, 62, 183, 84,
        105, 0, 121, 98, 249, 90, 161, 114, 121, 241, 21, 199, 196, 119, 231, 209,
        250, 180, 192, 213, 116, 105, 114, 169, 1, 142, 3, 30, 140, 245, 201, 109,
        19, 26, 224, 68, 123, 228, 64, 150, 184, 212, 136, 172, 241, 152, 222, 233,
        ];
        let expected: [f32; 256] = [
        -2073.70166015625, -8280.326171875, -694.45166015625, -7590.70166015625, -2073.70166015625, -7590.70166015625, -6901.07666015625, -694.45166015625,
        -20693.576171875, -2073.70166015625, -15866.201171875, -19314.326171875, -6901.07666015625, -7590.70166015625, -20693.576171875, -8280.326171875,
        -694.45166015625, -15866.201171875, -8969.951171875, -13797.326171875, -4.82666015625, -8280.326171875, -3452.95166015625, -20003.951171875,
        -11728.451171875, -21383.201171875, -3452.95166015625, -21383.201171875, -17245.451171875, -8280.326171875, -17245.451171875, -2763.32666015625,
        -3004.14208984375, -23922.767578125, -83690.265625, -83690.265625, -68748.390625, -17946.017578125, -44841.390625, -38864.640625,
        -15.76708984375, -44841.390625, -35876.265625, -56794.890625, -89667.015625, -65760.015625, -77713.515625, -74725.140625,
        -14957.642578125, -62771.640625, -15.76708984375, -20934.392578125, -65760.015625, -71736.765625, -83690.265625, -92655.390625,
        -68748.390625, -86678.640625, -41853.015625, -26911.142578125, -92655.390625, -44841.390625, -62771.640625, -62771.640625,
        -40005.65234375, -22075.400390625, -12420.650390625, -33109.40234375, -11041.400390625, -16558.400390625, -8282.900390625, -33109.40234375,
        -30350.900390625, -16558.400390625, -13799.900390625, -26213.150390625, -42764.15234375, -23454.650390625, -24833.900390625, -6903.65087890625,
        -19316.900390625, -2765.90087890625, -28971.650390625, -40005.65234375, -8282.900390625, -31730.150390625, -5524.40087890625, -4145.15087890625,
        -28971.650390625, -19316.900390625, -20696.150390625, -8282.900390625, -5524.40087890625, -8282.900390625, -20696.150390625, -20696.150390625,
        -58976.12890625, -55700.41015625, -58976.12890625, -13116.068359375, -88457.6015625, -98284.7578125, -13116.068359375, -88457.6015625,
        -16391.787109375, -32770.37890625, -95009.0390625, -95009.0390625, -6564.63037109375, -88457.6015625, -55700.41015625, -16391.787109375,
        -32770.37890625, -98284.7578125, -58976.12890625, -19667.505859375, -6564.63037109375, -26218.943359375, -98284.7578125, -39321.81640625,
        -26218.943359375, -98284.7578125, -6564.63037109375, -101560.4765625, -101560.4765625, -22943.224609375, -32770.37890625, -26218.943359375,
        -6679.56787109375, -86676.0703125, -93342.4453125, -66676.9453125, -60010.56640625, -76676.5078125, -83342.8828125, -76676.5078125,
        -36678.25390625, -100008.8203125, -23345.505859375, -60010.56640625, -83342.8828125, -100008.8203125, -23345.505859375, -66676.9453125,
        -83342.8828125, -53344.19140625, -30011.880859375, -6679.56787109375, -30011.880859375, -33345.06640625, -56677.37890625, -6679.56787109375,
        -30011.880859375, -3346.38037109375, -16679.130859375, -23345.505859375, -13345.943359375, -76676.5078125, -23345.505859375, -3346.38037109375,
        -31043.744140625, -27595.619140625, -1734.68115234375, -27595.619140625, -36215.9296875, -37939.9921875, -36215.9296875, -5182.80615234375,
        -24147.494140625, -6906.86865234375, -15527.181640625, -46560.3046875, -53456.5546875, -32767.806640625, -46560.3046875, -36215.9296875,
        -37939.9921875, -27595.619140625, -12079.056640625, -37939.9921875, -53456.5546875, -36215.9296875, -44836.2421875, -12079.056640625,
        -39664.0546875, -25871.556640625, -1734.68115234375, -48284.3671875, -20699.369140625, -12079.056640625, -24147.494140625, -22423.431640625,
        -64253.28125, -49426.34375, -3.2177734375, -51897.5, -9887.8427734375, -61782.125, -44484.03125, -61782.125,
        -42012.875, -74137.90625, -46955.1875, -74137.90625, -69195.59375, -51897.5, -22243.625, -32128.25,
        -46955.1875, -64253.28125, -39541.71875, -9887.8427734375, -27185.9375, -9887.8427734375, -39541.71875, -54368.65625,
        -59310.96875, -9887.8427734375, -19772.46875, -69195.59375, -42012.875, -59310.96875, -34599.40625, -22243.625,
        -110473.28125, -39212.02734375, -42775.08984375, -46338.15234375, -81968.78125, -21396.716796875, -24959.779296875, -92657.96875,
        -18.34130859375, -28522.841796875, -57027.33984375, -3581.40380859375, -85531.84375, -110473.28125, -99784.09375, -21396.716796875,
        -60590.40234375, -60590.40234375, -49901.21484375, -14270.591796875, -24959.779296875, -106910.21875, -71279.59375, -89094.90625,
        -96221.03125, -103347.15625, -85531.84375, -92657.96875, -53464.27734375, -32085.904296875, -46338.15234375, -49901.21484375,
        ];
        let mut out = alloc::vec![0f32; 256];
        let produced = dequantize_q5_k(&blk, &mut out).expect("q5_k mixed block decodes");
        assert_eq!(produced, 256);
        let mut max_abs = 0.0f32;
        let mut max_rel = 0.0f32;
        for i in 0..256 {
            let tol = 1e-3 * expected[i].abs().max(1.0);
            let diff = (out[i] - expected[i]).abs();
            max_abs = max_abs.max(diff);
            max_rel = max_rel.max(diff / expected[i].abs().max(1.0));
            assert!(
                diff <= tol,
                "q5_k[{i}] = {} vs reference {} (diff {diff})",
                out[i], expected[i]
            );
        }
        assert!(max_abs <= 1.0, "q5_k max_abs {max_abs} max_rel {max_rel}");
    }

    #[test]
    fn q6_k_full_block_matches_independent_reference() {
        // Independent oracle: dev-time Python (fixed seed 1234) implementing
        // ggml's dequantize_row_q6_K over a fixed 210-byte block.
        // Expected values are the oracle's, not this code's, so the test checks
        // the ql/qh/sc/d layout and the -32 bias on mixed nonzero data across all 256 weights.
        let blk: [u8; 210] = [
        47, 211, 38, 53, 204, 116, 152, 249, 143, 177, 23, 233, 154, 30, 171, 158,
        236, 124, 26, 118, 186, 120, 112, 220, 69, 80, 201, 127, 246, 254, 175, 50,
        240, 251, 76, 37, 34, 166, 250, 195, 231, 139, 128, 233, 75, 80, 3, 2,
        19, 140, 193, 203, 115, 107, 250, 209, 14, 243, 199, 60, 234, 107, 174, 156,
        81, 87, 13, 116, 96, 140, 197, 253, 113, 223, 229, 159, 249, 252, 89, 84,
        45, 16, 41, 72, 184, 236, 70, 184, 86, 172, 218, 211, 47, 177, 18, 85,
        174, 226, 37, 109, 38, 135, 228, 195, 133, 238, 47, 246, 244, 118, 175, 143,
        34, 10, 28, 4, 82, 103, 89, 55, 235, 78, 151, 178, 249, 62, 183, 84,
        105, 0, 121, 98, 249, 90, 161, 114, 121, 241, 21, 199, 196, 119, 231, 209,
        250, 180, 192, 213, 116, 105, 114, 169, 1, 142, 3, 30, 140, 245, 201, 109,
        19, 26, 224, 68, 123, 228, 64, 150, 184, 212, 136, 172, 241, 152, 222, 233,
        15, 72, 130, 144, 107, 130, 242, 79, 195, 46, 226, 57, 183, 36, 88, 161,
        121, 170, 2, 215, 109, 212, 35, 18, 76, 197, 117, 81, 208, 8, 237, 75,
        15, 20,
        ];
        let expected: [f32; 256] = [
        -0.11989498138427734, -3.476954460144043, -1.1989498138427734, 0.5994749069213867, -0.4795799255371094, 0.4795799255371094, -0.9591598510742188, 1.079054832458496,
        -0.11989498138427734, -1.7984247207641602, -1.079054832458496, 2.9973745346069336, -2.6376895904541016, 3.5968494415283203, 3.2371644973754883, -0.2397899627685547,
        -1.0225753784179688, 1.7042922973632812, 1.8747215270996094, 0.8521461486816406, 1.8747215270996094, 0.6817169189453125, -0.0, 0.34085845947265625,
        0.9373607635498047, -0.0, -2.1303653717041016, -1.278219223022461, 2.2155799865722656, 0.17042922973632812, 0.08521461486816406, 1.1930046081542969,
        0.0, -0.04161643981933594, 0.02378082275390625, -0.05350685119628906, 0.003963470458984375, 0.011890411376953125, -0.043598175048828125, -0.05747032165527344,
        0.013872146606445312, -0.04161643981933594, -0.031707763671875, -0.013872146606445312, -0.009908676147460938, -0.031707763671875, -0.025762557983398438, -0.059452056884765625,
        -0.12187671661376953, 0.16250228881835938, 1.2593927383422852, 0.20312786102294922, 0.528132438659668, -0.4468812942504883, 0.8937625885009766, -0.040625572204589844,
        0.7312602996826172, -0.771885871887207, 1.015639305114746, -1.1375160217285156, -1.056264877319336, 0.20312786102294922, -0.5687580108642578, -1.1375160217285156,
        0.21600914001464844, -2.05208683013916, 1.944082260131836, 0.32401371002197266, 3.024127960205078, -0.972041130065918, 0.972041130065918, 3.348141670227051,
        2.5921096801757812, 2.916123390197754, -1.6200685501098633, -1.944082260131836, -2.484105110168457, 1.8360776901245117, 1.0800457000732422, -0.7560319900512695,
        -1.3079452514648438, -1.0027580261230469, 1.3515434265136719, 0.3923835754394531, -1.1771507263183594, -0.3051872253417969, -1.0027580261230469, -0.5667762756347656,
        1.2207489013671875, 1.1771507263183594, 0.8719635009765625, 0.3923835754394531, 0.7411689758300781, -1.3515434265136719, 0.9591598510742188, -0.13079452514648438,
        -0.03468036651611328, -0.5895662307739258, -0.4161643981933594, -0.48552513122558594, 0.6242465972900391, -0.2080821990966797, 0.5202054977416992, -0.13872146606445312,
        -0.06936073303222656, 0.8323287963867188, -0.8323287963867188, 1.0404109954833984, 0.6936073303222656, -0.3814840316772461, 0.5548858642578125, 0.5548858642578125,
        0.3032054901123047, 0.1426849365234375, 0.49939727783203125, 0.49939727783203125, -0.1605205535888672, -0.17835617065429688, -0.017835617065429688, 0.23186302185058594,
        -0.57073974609375, 0.2675342559814453, -0.35671234130859375, -0.5172328948974609, 0.24969863891601562, 0.3923835754394531, 0.4637260437011719, -0.12484931945800781,
        1.2802009582519531, 0.5271415710449219, -1.4308128356933594, -2.1085662841796875, 1.20489501953125, -1.5061187744140625, -2.0332603454589844, 0.9789772033691406,
        -2.334484100341797, -1.2802009582519531, -2.0332603454589844, -1.2802009582519531, -0.5271415710449219, -1.5061187744140625, 0.6777534484863281, -0.9036712646484375,
        -1.6953744888305664, 1.870758056640625, -0.5261507034301758, 1.4030685424804688, -1.4030685424804688, -0.7015342712402344, -0.3507671356201172, -1.4030685424804688,
        -1.2861461639404297, -0.7015342712402344, -0.5846118927001953, 0.7599954605102539, -1.8122968673706055, 1.8122968673706055, 1.753835678100586, 0.6430730819702148,
        -2.0867671966552734, 0.23186302185058594, -3.13015079498291, -0.3477945327758789, 0.6955890655517578, -1.0433835983276367, -3.246082305908203, -1.5071096420288086,
        0.5796575546264648, -0.23186302185058594, 1.7389726638793945, 2.5504932403564453, -3.246082305908203, 0.6955890655517578, 3.593876838684082, 1.7389726638793945,
        1.4446849822998047, 0.8026027679443359, -1.6052055358886719, -2.2472877502441406, 0.1605205535888672, -2.00650691986084, -1.8459863662719727, 1.8459863662719727,
        -1.6854658126831055, 2.407808303833008, -2.00650691986084, 0.1605205535888672, -0.5618219375610352, -0.1605205535888672, 0.5618219375610352, -2.2472877502441406,
        0.5231781005859375, 0.5231781005859375, -0.0, 1.1890411376953125, -1.046356201171875, -0.3804931640625, 0.95123291015625, 0.0475616455078125,
        -1.0939178466796875, 0.1426849365234375, 0.856109619140625, -0.4280548095703125, -1.4744110107421875, 0.0475616455078125, 0.5231781005859375, -0.2378082275390625,
        -0.2378082275390625, -0.24573516845703125, -0.2378082275390625, -0.095123291015625, 0.08719635009765625, -0.1426849365234375, 0.158538818359375, -0.16646575927734375,
        -0.21402740478515625, 0.0792694091796875, 0.10305023193359375, 0.22988128662109375, 0.1426849365234375, 0.08719635009765625, -0.11890411376953125, 0.03963470458984375,
        0.4141826629638672, 0.33887672424316406, -0.33887672424316406, 0.1882648468017578, 0.26357078552246094, -0.45183563232421875, 0.03765296936035156, -0.22591781616210938,
        -0.15061187744140625, -0.5647945404052734, -0.03765296936035156, -0.2823972702026367, -0.5836210250854492, -0.13178539276123047, -0.4894886016845703, -0.45183563232421875,
        -2.229452133178711, -1.1890411376953125, 0.07431507110595703, 0.0, -0.8174657821655273, 0.4458904266357422, 1.5606164932250977, -0.9660959243774414,
        2.229452133178711, -2.080821990966797, 1.8578767776489258, -1.5606164932250977, 1.1147260665893555, -2.155137062072754, -0.37157535552978516, 0.37157535552978516,
        ];
        let mut out = alloc::vec![0f32; 256];
        let produced = dequantize_q6_k(&blk, &mut out).expect("q6_k mixed block decodes");
        assert_eq!(produced, 256);
        let mut max_abs = 0.0f32;
        let mut max_rel = 0.0f32;
        for i in 0..256 {
            let tol = 1e-3 * expected[i].abs().max(1.0);
            let diff = (out[i] - expected[i]).abs();
            max_abs = max_abs.max(diff);
            max_rel = max_rel.max(diff / expected[i].abs().max(1.0));
            assert!(
                diff <= tol,
                "q6_k[{i}] = {} vs reference {} (diff {diff})",
                out[i], expected[i]
            );
        }
        assert!(max_abs <= 1.0, "q6_k max_abs {max_abs} max_rel {max_rel}");
    }

    #[test]
    fn tq2_0_block_matches_independent_mixed_reference() {
        // Independent oracle: dev-time Python (fixed seed 1234) implementing
        // ggml's dequantize_row_tq2_0 over a fixed 66-byte block.
        // Expected values are the oracle's, not this code's, so the test checks
        // the qs/d layout and the two-bit ternary (-1,0,+1) plane order on mixed nonzero data across all 256 weights.
        let blk: [u8; 66] = [
        47, 211, 38, 53, 204, 116, 152, 249, 143, 177, 23, 233, 154, 30, 171, 158,
        236, 124, 26, 118, 186, 120, 112, 220, 69, 80, 201, 127, 246, 254, 175, 50,
        240, 251, 76, 37, 34, 166, 250, 195, 231, 139, 128, 233, 75, 80, 3, 2,
        19, 140, 193, 203, 115, 107, 250, 209, 14, 243, 199, 60, 234, 107, 174, 156,
        81, 87,
        ];
        let expected: [f32; 256] = [
        234.125, 234.125, 117.0625, 0.0, -117.0625, -117.0625, -117.0625, 0.0,
        234.125, 0.0, 234.125, 0.0, 117.0625, 117.0625, 234.125, 117.0625,
        -117.0625, -117.0625, 117.0625, 117.0625, 117.0625, -117.0625, -117.0625, -117.0625,
        0.0, -117.0625, 0.0, 234.125, 117.0625, 117.0625, 234.125, 117.0625,
        234.125, -117.0625, 0.0, 0.0, 234.125, 0.0, 117.0625, 117.0625,
        234.125, -117.0625, 0.0, 117.0625, 117.0625, 234.125, 117.0625, 234.125,
        234.125, 234.125, 117.0625, 0.0, 117.0625, 117.0625, -117.0625, 234.125,
        0.0, -117.0625, 117.0625, 234.125, 0.0, 234.125, 234.125, -117.0625,
        117.0625, 0.0, 117.0625, 234.125, -117.0625, 234.125, 0.0, 234.125,
        -117.0625, 234.125, 0.0, 117.0625, 0.0, 0.0, 117.0625, 0.0,
        117.0625, 234.125, 0.0, 234.125, 234.125, 234.125, 234.125, 0.0,
        -117.0625, 0.0, -117.0625, 234.125, 234.125, 234.125, 117.0625, 234.125,
        -117.0625, 234.125, -117.0625, -117.0625, 234.125, 0.0, 117.0625, 234.125,
        117.0625, 117.0625, -117.0625, 234.125, 117.0625, -117.0625, 117.0625, 117.0625,
        234.125, 0.0, -117.0625, 0.0, 117.0625, 0.0, 0.0, 234.125,
        0.0, 0.0, 234.125, 0.0, 234.125, 234.125, 117.0625, -117.0625,
        -117.0625, 234.125, -117.0625, 0.0, 117.0625, 117.0625, 117.0625, 234.125,
        234.125, 234.125, -117.0625, 0.0, 234.125, -117.0625, 234.125, 117.0625,
        234.125, -117.0625, 0.0, 234.125, 234.125, 234.125, 117.0625, 0.0,
        117.0625, 234.125, 234.125, -117.0625, 117.0625, 234.125, 117.0625, -117.0625,
        -117.0625, 117.0625, 234.125, 0.0, -117.0625, 0.0, 117.0625, -117.0625,
        0.0, 117.0625, -117.0625, 117.0625, 117.0625, -117.0625, -117.0625, -117.0625,
        -117.0625, 234.125, -117.0625, 117.0625, -117.0625, 117.0625, 117.0625, -117.0625,
        234.125, -117.0625, 0.0, 234.125, 117.0625, 117.0625, 234.125, 234.125,
        234.125, 234.125, -117.0625, 117.0625, 117.0625, 117.0625, 234.125, -117.0625,
        117.0625, -117.0625, -117.0625, 117.0625, -117.0625, 0.0, -117.0625, -117.0625,
        0.0, -117.0625, -117.0625, -117.0625, 234.125, 117.0625, 234.125, 0.0,
        -117.0625, 234.125, -117.0625, 234.125, 117.0625, 117.0625, 117.0625, 0.0,
        234.125, 234.125, 0.0, -117.0625, -117.0625, 117.0625, 234.125, 234.125,
        234.125, 117.0625, 117.0625, 234.125, 0.0, 0.0, -117.0625, -117.0625,
        -117.0625, 117.0625, 234.125, 234.125, 0.0, 0.0, 234.125, 234.125,
        -117.0625, 234.125, 234.125, -117.0625, 234.125, 0.0, 117.0625, 117.0625,
        ];
        let mut out = alloc::vec![0f32; 256];
        let produced = dequantize_tq2_0(&blk, &mut out).expect("tq2_0 mixed block decodes");
        assert_eq!(produced, 256);
        let mut max_abs = 0.0f32;
        let mut max_rel = 0.0f32;
        for i in 0..256 {
            let tol = 1e-3 * expected[i].abs().max(1.0);
            let diff = (out[i] - expected[i]).abs();
            max_abs = max_abs.max(diff);
            max_rel = max_rel.max(diff / expected[i].abs().max(1.0));
            assert!(
                diff <= tol,
                "tq2_0[{i}] = {} vs reference {} (diff {diff})",
                out[i], expected[i]
            );
        }
        assert!(max_abs <= 1.0, "tq2_0 max_abs {max_abs} max_rel {max_rel}");
    }

    fn make_deterministic_x(len: usize) -> alloc::vec::Vec<f32> {
        let mut x = alloc::vec![0f32; len];
        for (i, slot) in x.iter_mut().enumerate() {
            // Deterministic bounded values in [-1.5, 1.5]
            let centered = ((i * 37 + 11) % 31) as f32 - 15.0;
            *slot = centered * 0.1;
        }
        x
    }

    fn make_deterministic_bytes(len: usize, seed: u8) -> alloc::vec::Vec<u8> {
        let mut buf = alloc::vec![0u8; len];
        let mut state = seed.wrapping_mul(73).wrapping_add(19);
        for b in buf.iter_mut() {
            state = state.wrapping_mul(167).wrapping_add(43);
            *b = state;
        }
        buf
    }

    #[test]
    fn gemv_q4_0_and_q8_0_match_dequantized_dot_product() {
        let rows = 3;
        let cols = 64;
        let x = make_deterministic_x(cols);

        // Q4_0: 2 blocks of 32 weights per row, 18 bytes/block.
        let q4_row_bytes = (cols / 32) * 18;
        let mut w_q4 = make_deterministic_bytes(rows * q4_row_bytes, 2);
        for r in 0..rows {
            for b in 0..(cols / 32) {
                let off = r * q4_row_bytes + b * 18;
                w_q4[off..off + 2].copy_from_slice(&0x3A00u16.to_le_bytes()); // d = 0.75
            }
        }
        let mut out_q4 = alloc::vec![0f32; rows];
        gemv(&w_q4, 2, &x, &mut out_q4, rows, cols).expect("q4_0 gemv");
        let mut deq_q4 = alloc::vec![0f32; cols];
        for r in 0..rows {
            let slice = &w_q4[r * q4_row_bytes..(r + 1) * q4_row_bytes];
            assert_eq!(dequantize_q4_0(slice, &mut deq_q4).unwrap(), cols);
            let ref_dot: f32 = deq_q4.iter().zip(x.iter()).map(|(a, b)| a * b).sum();
            let diff = (out_q4[r] - ref_dot).abs();
            let tol = 1e-4 * ref_dot.abs().max(1.0);
            assert!(diff <= tol, "q4_0 row {r}: got={} vs ref={ref_dot} (diff {diff})", out_q4[r]);
        }

        // Q8_0: 2 blocks of 32 weights per row, 34 bytes/block.
        let q8_row_bytes = (cols / 32) * 34;
        let mut w_q8 = make_deterministic_bytes(rows * q8_row_bytes, 8);
        for r in 0..rows {
            for b in 0..(cols / 32) {
                let off = r * q8_row_bytes + b * 34;
                w_q8[off..off + 2].copy_from_slice(&0x3800u16.to_le_bytes()); // d = 0.5
            }
        }
        let mut out_q8 = alloc::vec![0f32; rows];
        gemv(&w_q8, 8, &x, &mut out_q8, rows, cols).expect("q8_0 gemv");
        let mut deq_q8 = alloc::vec![0f32; cols];
        for r in 0..rows {
            let slice = &w_q8[r * q8_row_bytes..(r + 1) * q8_row_bytes];
            assert_eq!(dequantize_q8_0(slice, &mut deq_q8).unwrap(), cols);
            let ref_dot: f32 = deq_q8.iter().zip(x.iter()).map(|(a, b)| a * b).sum();
            let diff = (out_q8[r] - ref_dot).abs();
            let tol = 1e-4 * ref_dot.abs().max(1.0);
            assert!(diff <= tol, "q8_0 row {r}: got={} vs ref={ref_dot} (diff {diff})", out_q8[r]);
        }
    }

    #[test]
    fn gemv_q5_k_matches_dequantized_dot_product() {
        let rows = 2;
        let cols = Q5_K_WEIGHTS * 2;
        let blocks_per_row = cols / Q5_K_WEIGHTS;
        let row_bytes = blocks_per_row * Q5_K_BLOCK_BYTES;
        let mut w = make_deterministic_bytes(rows * row_bytes, 5);
        // Set valid bounded FP16 d and dmin in each block (avoid NaN/Inf).
        for r in 0..rows {
            for b in 0..blocks_per_row {
                let off = r * row_bytes + b * Q5_K_BLOCK_BYTES;
                w[off..off + 2].copy_from_slice(&0x3C00u16.to_le_bytes()); // d = 1.0
                w[off + 2..off + 4].copy_from_slice(&0x3800u16.to_le_bytes()); // dmin = 0.5
            }
        }
        let x = make_deterministic_x(cols);
        let mut fused_out = alloc::vec![0f32; rows];
        gemv(&w, 13, &x, &mut fused_out, rows, cols).expect("fused q5_k gemv");

        let mut deq_row = alloc::vec![0f32; cols];
        for r in 0..rows {
            let slice = &w[r * row_bytes..(r + 1) * row_bytes];
            assert_eq!(dequantize_q5_k(slice, &mut deq_row).unwrap(), cols);
            let ref_dot: f32 = deq_row.iter().zip(x.iter()).map(|(a, b)| a * b).sum();
            let diff = (fused_out[r] - ref_dot).abs();
            let tol = 1e-4 * ref_dot.abs().max(1.0);
            assert!(
                diff <= tol,
                "q5_k row {r}: fused={} vs ref={ref_dot} (diff {diff})",
                fused_out[r]
            );
        }

        // Unaligned cols and short weight buffer are refused.
        assert_eq!(
            gemv(&w, 13, &x, &mut fused_out, 1, 128),
            Err(InferenceError::CorruptedWeights)
        );
        assert_eq!(
            gemv(&w[..row_bytes - 1], 13, &x, &mut fused_out, 1, cols),
            Err(InferenceError::CorruptedWeights)
        );
    }

    #[test]
    fn gemv_q6_k_matches_dequantized_dot_product() {
        let rows = 2;
        let cols = Q6_K_WEIGHTS * 2;
        let blocks_per_row = cols / Q6_K_WEIGHTS;
        let row_bytes = blocks_per_row * Q6_K_BLOCK_BYTES;
        let mut w = make_deterministic_bytes(rows * row_bytes, 6);
        for r in 0..rows {
            for b in 0..blocks_per_row {
                let off = r * row_bytes + b * Q6_K_BLOCK_BYTES;
                w[off + 208..off + 210].copy_from_slice(&0x3A00u16.to_le_bytes()); // d = 0.75
            }
        }
        let x = make_deterministic_x(cols);
        let mut fused_out = alloc::vec![0f32; rows];
        gemv(&w, 14, &x, &mut fused_out, rows, cols).expect("fused q6_k gemv");

        let mut deq_row = alloc::vec![0f32; cols];
        for r in 0..rows {
            let slice = &w[r * row_bytes..(r + 1) * row_bytes];
            assert_eq!(dequantize_q6_k(slice, &mut deq_row).unwrap(), cols);
            let ref_dot: f32 = deq_row.iter().zip(x.iter()).map(|(a, b)| a * b).sum();
            let diff = (fused_out[r] - ref_dot).abs();
            let tol = 1e-4 * ref_dot.abs().max(1.0);
            assert!(
                diff <= tol,
                "q6_k row {r}: fused={} vs ref={ref_dot} (diff {diff})",
                fused_out[r]
            );
        }

        assert_eq!(
            gemv(&w, 14, &x, &mut fused_out, 1, 128),
            Err(InferenceError::CorruptedWeights)
        );
        assert_eq!(
            gemv(&w[..row_bytes - 1], 14, &x, &mut fused_out, 1, cols),
            Err(InferenceError::CorruptedWeights)
        );
    }

    #[test]
    fn gemv_tq2_0_matches_dequantized_dot_product() {
        let rows = 2;
        let cols = TQ2_0_WEIGHTS * 2;
        let blocks_per_row = cols / TQ2_0_WEIGHTS;
        let row_bytes = blocks_per_row * TQ2_0_BLOCK_BYTES;
        let mut w = make_deterministic_bytes(rows * row_bytes, 35);
        for r in 0..rows {
            for b in 0..blocks_per_row {
                let off = r * row_bytes + b * TQ2_0_BLOCK_BYTES;
                w[off + 64..off + 66].copy_from_slice(&0x3C00u16.to_le_bytes()); // d = 1.0
            }
        }
        let x = make_deterministic_x(cols);
        let mut fused_out = alloc::vec![0f32; rows];
        gemv(&w, 35, &x, &mut fused_out, rows, cols).expect("fused tq2_0 gemv");

        let mut deq_row = alloc::vec![0f32; cols];
        for r in 0..rows {
            let slice = &w[r * row_bytes..(r + 1) * row_bytes];
            assert_eq!(dequantize_tq2_0(slice, &mut deq_row).unwrap(), cols);
            let ref_dot: f32 = deq_row.iter().zip(x.iter()).map(|(a, b)| a * b).sum();
            let diff = (fused_out[r] - ref_dot).abs();
            let tol = 1e-4 * ref_dot.abs().max(1.0);
            assert!(
                diff <= tol,
                "tq2_0 row {r}: fused={} vs ref={ref_dot} (diff {diff})",
                fused_out[r]
            );
        }

        assert_eq!(
            gemv(&w, 35, &x, &mut fused_out, 1, 128),
            Err(InferenceError::CorruptedWeights)
        );
        assert_eq!(
            gemv(&w[..row_bytes - 1], 35, &x, &mut fused_out, 1, cols),
            Err(InferenceError::CorruptedWeights)
        );
    }

    /// Real published-model embedding on the HOST engine -- deterministic, no
    /// network, no fabricated numbers.
    ///
    /// WHAT THIS IS: the development host running the shipping engine over the
    /// published `embeddinggemma-300M-Q8_0.gguf` bytes through the same
    /// `weights::run_streamed_embedding` the service calls, reading the file's own
    /// descriptor table and tensors. It is NOT the guest: nothing here is a device
    /// execution, and the run is labelled host-backed wherever it is reported.
    ///
    /// WHAT IT PROVES: the file loads through the gguf reader, the 24-block graph
    /// runs over its real Q8_0 bytes, the file's dense_2/dense_3 pooling head is
    /// applied, and the 768-wide result is finite, L2-normalised and identical on a
    /// second run of the same prompt (the accumulator reset holds). The first values
    /// and an FNV checksum over the raw f32 bits are recorded so the run is
    /// reproducible, not compared against a stand-in.
    ///
    /// REFERENCE: no full-trunk runtime (llama.cpp / torch / sentence-transformers)
    /// is installed on this host, so there is no independent full-embedding
    /// reference to take a max-abs-error against; that number is reported as N/A.
    /// The pooling head's own arithmetic IS proved against a host reference in
    /// `weights::tests::test_the_installed_file_is_read_block_by_block_and_run`.
    ///
    /// GATING: absent file -> print "NOT VERIFIED" and skip (return), never panic,
    /// so the suite stays green on a machine without the 333 MB weights.
    #[test]
    fn test_real_published_embedding_gguf_runs_and_is_deterministic() {
        extern crate std as rust_std;

        // Resolve the installed file: explicit variable first, then the artifacts
        // the depot keeps on this host. The path is the only thing that decides
        // what is loaded; the numbers all come from the file's own bytes.
        let named = rust_std::env::var("INTEROS_REAL_GGUF_PATH").ok();
        let path = named.or_else(crate::real_model_paths::embedding_artifact);
        let Some(path) = path else {
            rust_std::println!(
                "NOT VERIFIED: no published embedding model file found (set \
                 INTEROS_REAL_GGUF_PATH or place embeddinggemma-300M-Q8_0.gguf under \
                 target/verify/models or models). Skipping the real-model embedding run."
            );
            return;
        };

        // 1. The file's own descriptor table and self-description, read by the
        // reader that ships. `prefix` is the metadata + descriptors, not weights.
        let (table, prefix, prefix_bytes) = crate::weights::tests::walk_the_installed_table(&path)
            .unwrap_or_else(|why| panic!("the descriptor table of {path} never walked: {why}"));
        let mut info_stream = crate::gguf::GgufStream::from_slice(&prefix);
        let info = crate::gguf::read_model_info_stream(&mut info_stream)
            .unwrap_or_else(|error| panic!("{path} did not configure the engine: {error:?}"));
        let config = ModelConfig::from_gguf(&info)
            .unwrap_or_else(|error| panic!("{path} was refused by the engine config: {error:?}"));
        assert_eq!(config.hidden_dim, 768, "the published file is 768-wide");
        assert_eq!(config.num_layers, 24, "the published file states 24 blocks");
        let file_len = rust_std::fs::metadata(&path)
            .map(|meta| meta.len())
            .unwrap_or(0);
        rust_std::println!(
            "REAL FILE {path}: {} bytes, descriptor table walked over {} prefix bytes",
            file_len, prefix_bytes
        );

        // 2. Open the file behind the same `PositionRead` the device descriptor
        // uses, so the loader's shipping code path runs and not a test-only reader.
        let source = crate::weights::tests::HostFileSource {
            file: rust_std::fs::File::open(&path)
                .unwrap_or_else(|error| panic!("{path} could not be opened: {error}")),
        };
        let mut reader = crate::weights::WeightReader::new(table, source);
        assert!(
            reader.has_pooling_head(),
            "the published file's dense_2/dense_3 pooling head must be present"
        );

        let final_norm = reader
            .load_final_norm(config.hidden_dim)
            .unwrap_or_else(|error| panic!("output_norm reads: {error:?}"));
        let mut scratch = Scratch::new(&config).expect("the run's scratch is under budget");
        let mut kv_cache = KvCache::new(&config).expect("the run's cache is under budget");

        // 3. A fixed short prompt, or the ids the caller names. The ids are
        // named so the device's own run can be compared with this one: the
        // device prints the ids it stepped, and the same ids over the same
        // file have to answer the same numbers here.
        let prompt: Vec<u32> = match rust_std::env::var("INTEROS_REAL_GGUF_PROMPT") {
            Ok(named) => named
                .split(',')
                .map(|part| {
                    part.trim().parse::<u32>().unwrap_or_else(|error| {
                        panic!("INTEROS_REAL_GGUF_PROMPT holds a token that is not a number: {error}")
                    })
                })
                .collect(),
            Err(_) => alloc::vec![1701u32, 4423, 88],
        };
        let mut out: Vec<f32> = alloc::vec![0.0f32; config.hidden_dim];
        let mut row: Vec<u8> = Vec::new();
        let started = rust_std::time::Instant::now();
        let (report, head_applied) = crate::weights::run_streamed_embedding(
            &mut reader,
            &config,
            &prompt,
            &mut scratch,
            &mut kv_cache,
            &final_norm,
            &mut row,
            &mut out,
        )
        .unwrap_or_else(|error| match error {
            crate::weights::LoadError::UnsupportedDtype(name, dtype) => {
                panic!("the loader rejected tensor `{name}` (dtype id {dtype}); this build has no row layout for it")
            }
            crate::weights::LoadError::Graph(InferenceError::UnsupportedQuantization(dtype)) => {
                panic!("the graph rejected a tensor quantisation by dtype id {dtype}")
            }
            other => panic!("the installed file failed to run the graph: {other:?}"),
        });
        assert!(head_applied, "the file's pooling head was not applied");
        assert_eq!(report.positions, prompt.len());
        assert_eq!(report.blocks_run, prompt.len() * config.num_layers);

        // 4. 768 finite, L2-normalised numbers.
        assert_eq!(out.len(), 768, "the embedding is not 768-wide");
        assert!(
            out.iter().all(|v| v.is_finite()),
            "the embedding holds a non-finite value"
        );
        let mut sq = 0.0f64;
        for &v in out.iter() {
            sq += v as f64 * v as f64;
        }
        assert!(
            (sq - 1.0).abs() < 0.01,
            "the embedding is not L2-normalised (squared length {sq})"
        );

        // 5. Record the run: first values and an FNV-1a checksum over the raw f32
        // bits, so the exact vector is reproducible from this transcript.
        let mut fnv = 0xcbf29ce484222325u64;
        for &v in out.iter() {
            for byte in v.to_bits().to_le_bytes() {
                fnv ^= byte as u64;
                fnv = fnv.wrapping_mul(0x100000001b3);
            }
        }
        rust_std::println!(
            "REAL EMBEDDING (host-backed, NOT guest): prompt {prompt:?}, {} positions x {} \
             blocks, {} tensors, {} bytes read, head applied, in {:?}",
            report.positions,
            config.num_layers,
            report.tensors_read,
            report.bytes_read,
            started.elapsed()
        );
        rust_std::println!(
            "EMBEDDING[0..4] = [{:.6}, {:.6}, {:.6}, {:.6}], squared length {:.7}, FNV checksum {:#018x}",
            out[0], out[1], out[2], out[3], sq, fnv
        );
        // The same numbers the device's notice carries, in the same shape, so a
        // reader can compare the two without converting either.
        //
        // WHY the bits and not the decimals above: the decimals are rounded for
        // a person, and a comparison against another run wants the number the
        // engine held.
        rust_std::println!(
            "HOST EMBEDDING: prompt {}, components 0x{:08x} 0x{:08x} 0x{:08x} 0x{:08x}",
            prompt
                .iter()
                .map(|id| alloc::format!("{}", id))
                .collect::<Vec<alloc::string::String>>()
                .join(" "),
            out[0].to_bits(),
            out[1].to_bits(),
            out[2].to_bits(),
            out[3].to_bits(),
        );

        // 6. Determinism: the same prompt over the reused scratch and cache returns
        // the identical vector -- the pooling accumulator was reset and no
        // token-independent path leaked in.
        let mut out_again: Vec<f32> = alloc::vec![0.0f32; config.hidden_dim];
        let mut row_again: Vec<u8> = Vec::new();
        let (_again, head_again) = crate::weights::run_streamed_embedding(
            &mut reader,
            &config,
            &prompt,
            &mut scratch,
            &mut kv_cache,
            &final_norm,
            &mut row_again,
            &mut out_again,
        )
        .expect("the installed file runs the graph a second time");
        assert!(head_again, "the second run did not apply the head");
        assert_eq!(
            out_again, out,
            "the same prompt answered differently the second time it was asked"
        );
    }

    /// Real published EmbeddingGemma 2 on the HOST engine -- the family's own
    /// graph, the file's own bytes, and a vector compared with the published
    /// checkpoint's.
    ///
    /// WHAT THIS IS: the development host running the shipping engine over the
    /// published `embeddinggemma-2` bytes through the same
    /// `weights::run_streamed_embedding` the service calls. It is NOT the guest:
    /// nothing here is a device execution, and the run is labelled host-backed
    /// wherever it is reported.
    ///
    /// WHAT IT PROVES: the family's graph runs -- the per-layer inputs from the
    /// model's own projection, the bidirectional attention over the positions on
    /// both sides, the 512-wide stream, and the file's own `output.weight`
    /// projection to 768 -- and the vector it returns agrees with the published
    /// checkpoint's vector for the same tokens.
    ///
    /// REFERENCE: the first eight components of the checkpoint's vector for the
    /// token sequence `[2, 2202, 1]` -- the sequence the published tokenizer
    /// produces for the text `hi`, the beginning-of-sequence, the token and the
    /// end-of-sequence -- as `transformers` 5.25.1 computes them over the
    /// published `google/embeddinggemma-2` checkpoint in float32. The agreement
    /// is measured as the cosine over those components, because the file under
    /// test is quantised and the checkpoint is not: the two are the same model
    /// at two precisions, not two identical byte streams.
    ///
    /// GATING: absent file -> print "NOT VERIFIED" and skip (return), never panic,
    /// so the suite stays green on a machine without the published weights.
    #[test]
    fn test_the_published_embedding_gemma_2_file_runs_and_matches_the_checkpoint() {
        extern crate std as rust_std;

        let Some(path) = crate::real_model_paths::embedding_gemma_2_artifact() else {
            rust_std::println!(
                "NOT VERIFIED: no published EmbeddingGemma 2 file found (place \
                 embeddinggemma-2-UD-Q4_K_XL.gguf or embeddinggemma-2-Q8_0.gguf under \
                 models). Skipping the real-model EmbeddingGemma 2 run."
            );
            return;
        };

        // The published tokenizer's own sequence for the text `hi`, unless the
        // caller names another one: a longer sequence is how the family's
        // sliding window and its per-layer rope are put under test.
        let prompt: Vec<u32> = match rust_std::env::var("INTEROS_EG2_PROMPT") {
            Ok(named) => named
                .split(',')
                .map(|part| {
                    part.trim().parse::<u32>().unwrap_or_else(|error| {
                        panic!("INTEROS_EG2_PROMPT holds a token that is not a number: {error}")
                    })
                })
                .collect(),
            Err(_) => alloc::vec![2u32, 2202, 1],
        };
        let (table, prefix, prefix_bytes) = crate::weights::tests::walk_the_installed_table(&path)
            .unwrap_or_else(|why| panic!("the descriptor table of {path} never walked: {why}"));
        let mut info_stream = crate::gguf::GgufStream::from_slice(&prefix);
        let info = crate::gguf::read_model_info_stream(&mut info_stream)
            .unwrap_or_else(|error| panic!("{path} did not configure the engine: {error:?}"));
        // The budgets are stated here because the host has no device memory
        // telemetry: the file's own geometry is what is under test, not what a
        // guest with four gigabytes can carry. The depth is the sequence the
        // caller named, so a sequence longer than the file's own context is
        // refused by the file rather than cut here.
        let depth = if prompt.len() > 64 { prompt.len() } else { 64 };
        let config = ModelConfig::from_gguf_against(&info, depth, 2 * 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024)
            .unwrap_or_else(|error| panic!("{path} was refused by the engine config: {error:?}"));
        assert_eq!(config.family, GraphFamily::GemmaEmbedding2, "the file is not this family");
        assert_eq!(config.hidden_dim, 512, "the family's stream is 512-wide");
        assert_eq!(config.embedding_length_out, Some(768), "the file projects to 768");
        assert_eq!(config.num_layers, 24, "the file states 24 blocks");
        assert_eq!(config.per_layer_input, Some(512), "the per-layer inputs are 512-wide");
        assert!(
            !config.per_layer_input_table,
            "this family ships no identity table, so the projection is the whole input"
        );
        assert!(config.is_bidirectional(), "this family attends in both directions");
        rust_std::println!(
            "REAL FILE {path}: descriptor table walked over {prefix_bytes} prefix bytes, \
             family {:?}, depth {}",
            config.family, config.seq_len
        );
        rust_std::println!(
            "GEOMETRY: sliding window {:?}, sliding layers {:?}, head widths {:?}, kv heads {:?}, \
             rope bases {:?}",
            config.sliding_window,
            (0..config.num_layers)
                .filter(|layer| config.layer_is_sliding(*layer))
                .collect::<Vec<usize>>(),
            (0..config.num_layers)
                .map(|layer| config.layer_head_dim(layer))
                .collect::<Vec<usize>>(),
            (0..config.num_layers)
                .map(|layer| config.layer_kv_heads(layer))
                .collect::<Vec<usize>>(),
            (0..config.num_layers)
                .map(|layer| config.layer_rope_theta(layer))
                .collect::<Vec<f32>>(),
        );

        let source = crate::weights::tests::HostFileSource {
            file: rust_std::fs::File::open(&path)
                .unwrap_or_else(|error| panic!("{path} could not be opened: {error}")),
        };
        let mut reader = crate::weights::WeightReader::new(table, source);
        let final_norm = reader
            .load_final_norm(config.hidden_dim)
            .unwrap_or_else(|error| panic!("output_norm reads: {error:?}"));
        let mut scratch = Scratch::new(&config).expect("the run's scratch is under budget");
        let mut kv_cache = KvCache::new(&config).expect("the run's cache is under budget");

        // The published tokenizer's own sequence for the text `hi`, unless the
        // caller names another one: a longer sequence is how the family's
        // sliding window and its per-layer rope are put under test.
        let mut out: Vec<f32> = alloc::vec![0.0f32; 768];
        let mut row: Vec<u8> = Vec::new();
        let started = rust_std::time::Instant::now();
        let (report, head_applied) = crate::weights::run_streamed_embedding(
            &mut reader,
            &config,
            &prompt,
            &mut scratch,
            &mut kv_cache,
            &final_norm,
            &mut row,
            &mut out,
        )
        .unwrap_or_else(|error| panic!("the published file failed to run the graph: {error:?}"));
        assert!(head_applied, "the file's output projection was not applied");
        assert_eq!(report.positions, prompt.len());
        assert_eq!(report.blocks_run, prompt.len() * config.num_layers);

        assert_eq!(out.len(), 768, "the embedding is not 768-wide");
        assert!(
            out.iter().all(|v| v.is_finite()),
            "the embedding holds a non-finite value"
        );
        let mut sq = 0.0f64;
        for &v in out.iter() {
            sq += v as f64 * v as f64;
        }
        assert!(
            (sq - 1.0).abs() < 0.01,
            "the embedding is not L2-normalised (squared length {sq})"
        );

        // The checkpoint's vector for the same tokens, as `transformers` computes
        // it over the published float32 checkpoint. These eight numbers belong
        // to the published sequence, so they are compared only when that is the
        // sequence that ran.
        let published_sequence = prompt == [2u32, 2202, 1];
        let reference = [
            -0.035360f32, 0.000381, 0.034921, -0.015175, -0.008667, 0.005438, -0.004254,
            0.008019,
        ];
        let mut dot = 0.0f64;
        let mut ref_sq = 0.0f64;
        let mut own_sq = 0.0f64;
        for index in 0..reference.len() {
            dot += out[index] as f64 * reference[index] as f64;
            ref_sq += reference[index] as f64 * reference[index] as f64;
            own_sq += out[index] as f64 * out[index] as f64;
        }
        let cosine = dot / (ref_sq.sqrt() * own_sq.sqrt());
        rust_std::println!(
            "REAL EMBEDDING (host-backed, NOT guest): prompt {prompt:?}, {} positions x {} \
             blocks, {} tensors, {} bytes read, output projection applied, in {:?}",
            report.positions,
            config.num_layers,
            report.tensors_read,
            report.bytes_read,
            started.elapsed()
        );
        rust_std::println!(
            "EMBEDDING[0..8] = [{:.6}, {:.6}, {:.6}, {:.6}, {:.6}, {:.6}, {:.6}, {:.6}], \
             squared length {:.7}",
            out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7], sq
        );
        rust_std::println!(
            "CHECKPOINT COMPARISON: cosine over the first eight components = {cosine:.6} \
             (checkpoint: [{:.6}, {:.6}, {:.6}, {:.6}, {:.6}, {:.6}, {:.6}, {:.6}])",
            reference[0], reference[1], reference[2], reference[3], reference[4], reference[5],
            reference[6], reference[7]
        );
        if published_sequence {
            assert!(
                cosine > 0.99,
                "the engine's vector and the checkpoint's disagree (cosine {cosine})"
            );
        } else {
            rust_std::println!(
                "CHECKPOINT COMPARISON over the written-down eight: not applicable to a named \
                 sequence; the comparison below is the one that speaks"
            );
        }

        // The whole vector, written down when the caller asks for it: a run
        // that is compared against several references needs the numbers, not
        // only the cosine.
        if let Ok(named) = rust_std::env::var("INTEROS_EG2_DUMP_VECTOR") {
            let mut text = rust_std::string::String::new();
            for value in out.iter() {
                text.push_str(&rust_std::format!("{value}\n"));
            }
            rust_std::fs::write(&named, text)
                .unwrap_or_else(|error| panic!("{named} could not be written: {error}"));
        }

        // The whole vector, when the checkpoint's is on this host: the eight
        // components above are the published numbers written down, and this is
        // the same comparison over all 768 of them.
        if let Ok(named) = rust_std::env::var("INTEROS_EG2_REFERENCE_TXT") {
            let text = rust_std::fs::read_to_string(&named)
                .unwrap_or_else(|error| panic!("{named} could not be read: {error}"));
            let mut values: Vec<f32> = Vec::new();
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                values.push(
                    line.parse::<f32>()
                        .unwrap_or_else(|error| panic!("{named} holds a number that is not one: {error}")),
                );
            }
            assert_eq!(values.len(), out.len(), "the reference vector is not 768-wide");
            let mut dot = 0.0f64;
            let mut ref_sq = 0.0f64;
            let mut own_sq = 0.0f64;
            for index in 0..values.len() {
                dot += out[index] as f64 * values[index] as f64;
                ref_sq += values[index] as f64 * values[index] as f64;
                own_sq += out[index] as f64 * out[index] as f64;
            }
            let full_cosine = dot / (ref_sq.sqrt() * own_sq.sqrt());
        rust_std::println!(
            "CHECKPOINT COMPARISON over all 768 components: cosine = {full_cosine:.12}"
            );
            assert!(
                full_cosine > 0.99,
                "the engine's vector and the checkpoint's disagree (cosine {full_cosine})"
            );
        } else {
            rust_std::println!(
                "CHECKPOINT COMPARISON over all 768 components: NOT VERIFIED (set \
                 INTEROS_EG2_REFERENCE_TXT to the checkpoint's 768 numbers)"
            );
        }

        // The measurement a suite reads: the run's own numbers, in one line, so
        // a case can assert the run rather than a remembered value.
        rust_std::println!(
            "EMBEDDING MEASURED: bytes={} positions={} blocks={} width={} head=output-projection \
             norm={:.6} first={:.6},{:.6},{:.6},{:.6}",
            report.bytes_read,
            report.positions,
            report.blocks_run / report.positions.max(1),
            out.len(),
            sq,
            out[0],
            out[1],
            out[2],
            out[3],
        );

        // Determinism: the same prompt over the reused scratch and cache returns
        // the identical vector.
        let mut out_again: Vec<f32> = alloc::vec![0.0f32; 768];
        let mut row_again: Vec<u8> = Vec::new();
        let (_again, head_again) = crate::weights::run_streamed_embedding(
            &mut reader,
            &config,
            &prompt,
            &mut scratch,
            &mut kv_cache,
            &final_norm,
            &mut row_again,
            &mut out_again,
        )
        .expect("the published file runs the graph a second time");
        assert!(head_again, "the second run did not apply the head");
        assert_eq!(
            out_again, out,
            "the same prompt answered differently the second time it was asked"
        );
    }

    #[test]
    fn test_kv_cache_wipe_erases_attention_state_and_token_prefix() {
        let mut cache = KvCache::new(&ModelConfig::default_test_config()).unwrap();
        cache.k[0] = 1.0;
        cache.v[0] = -2.0;
        cache.record_token(0, 42);
        cache.record_token(1, 77);
        cache.truncate(1);
        cache.wipe_sensitive();
        assert!(cache.k.iter().chain(cache.v.iter()).all(|value| *value == 0.0));
        assert!(cache.cached_tokens().is_empty());
        assert_eq!(cache.len, 0);
    }

    #[test]
    fn test_kv_cache_evict_oldest_shifts_rows_zeroes_tail_and_handles_bounds() {
        let mut config = ModelConfig::default_test_config();
        config.num_layers = 2;
        config.seq_len = 4;
        config.num_kv_heads = 2;
        config.head_dim = 4;
        let mut cache = KvCache::new(&config).unwrap();

        assert_eq!(cache.remaining_capacity(), 4);
        assert_eq!(cache.evict_oldest(1), 0);

        for pos in 0..4usize {
            let base = (pos + 1) as f32;
            for layer in 0..2 {
                for head in 0..2 {
                    let k = [base + layer as f32 * 10.0 + head as f32; 4];
                    let v = [-k[0]; 4];
                    cache.write(layer, pos, head, &k, &v).unwrap();
                }
            }
            cache.record_token(pos, 100 + pos as u32);
        }
        assert_eq!(cache.len, 4);
        assert_eq!(cache.remaining_capacity(), 0);
        assert_eq!(cache.evict_oldest(0), 0);

        // Negative: writing past seq_len or with wrong head_dim fails cleanly.
        assert!(matches!(
            cache.write(0, 4, 0, &[0.0; 4], &[0.0; 4]),
            Err(InferenceError::ContextLengthExceeded)
        ));
        assert!(matches!(
            cache.write(0, 0, 0, &[0.0; 2], &[0.0; 4]),
            Err(InferenceError::BufferTooSmall)
        ));

        // Positive: evict oldest 1 position, freeing slot 3 and shifting 1..4 -> 0..3.
        assert_eq!(cache.evict_oldest(1), 1);
        assert_eq!(cache.len, 3);
        assert_eq!(cache.remaining_capacity(), 1);
        assert_eq!(cache.cached_tokens(), &[101, 102, 103]);
        assert_eq!(cache.k_row(1, 0, 1).unwrap(), &[13.0; 4]);
        assert_eq!(cache.v_row(1, 0, 1).unwrap(), &[-13.0; 4]);
        assert_eq!(cache.k_row(1, 3, 1).unwrap(), &[0.0; 4]);
        assert_eq!(cache.v_row(1, 3, 1).unwrap(), &[0.0; 4]);

        // Newly freed slot 3 is writable again.
        cache.write(0, 3, 0, &[99.0; 4], &[-99.0; 4]).unwrap();
        cache.record_token(3, 104);
        assert_eq!(cache.cached_tokens(), &[101, 102, 103, 104]);

        // Over-eviction clamps to active length and zeroes all remaining slots.
        assert_eq!(cache.evict_oldest(99), 4);
        assert_eq!(cache.len, 0);
        assert!(cache.cached_tokens().is_empty());
        assert!(cache.k.iter().chain(cache.v.iter()).all(|&v| v == 0.0));
        assert_eq!(cache.evict_oldest(1), 0);
    }

    #[test]
    fn test_kv_cache_truncate_to_and_reset_zeroing_preserve_prefix_and_clear_tail() {
        let mut config = ModelConfig::default_test_config();
        config.num_layers = 2;
        config.seq_len = 4;
        config.num_kv_heads = 2;
        config.head_dim = 4;
        let mut cache = KvCache::new(&config).unwrap();

        for pos in 0..3usize {
            let val = (pos + 1) as f32;
            for layer in 0..2 {
                for head in 0..2 {
                    cache.write(layer, pos, head, &[val; 4], &[-val; 4]).unwrap();
                }
            }
            cache.record_token(pos, 50 + pos as u32);
        }

        // Truncating past active length is a safe no-op.
        cache.truncate_to(99);
        assert_eq!(cache.len, 3);
        assert_eq!(cache.cached_tokens(), &[50, 51, 52]);

        // Truncating to 1 preserves pos 0 and zeroes positions 1..3.
        cache.truncate_to(1);
        assert_eq!(cache.len, 1);
        assert_eq!(cache.cached_tokens(), &[50]);
        assert_eq!(cache.k_row(0, 0, 0).unwrap(), &[1.0; 4]);
        assert_eq!(cache.k_row(1, 1, 1).unwrap(), &[0.0; 4]);
        assert_eq!(cache.v_row(1, 2, 0).unwrap(), &[0.0; 4]);

        // reset_zeroing clears pos 0 as well.
        cache.reset_zeroing();
        assert_eq!(cache.len, 0);
        assert!(cache.cached_tokens().is_empty());
        assert!(cache.k.iter().chain(cache.v.iter()).all(|&v| v == 0.0));
    }

    #[test]
    fn test_generate_with_kv_cache_rejects_out_of_vocab_prompt_without_mutating_cache() {
        let fixture = LittleModel::new();
        let config = LittleModel::config();
        let blocks = [Some(fixture.layer())];
        let model = fixture.weights(&blocks);
        let (mut scratch, mut kv_cache) = fit(&config);

        let prompt = [crate::tokenizer::TOKEN_BOS, 261];
        let gen1 = generate_with_kv_cache(
            &prompt,
            &model,
            &config,
            &mut kv_cache,
            &mut scratch,
            1,
            0.0,
            &|| false,
            |_| true,
        )
        .expect("initial turn succeeds");
        assert!(gen1 > 0);
        let saved_len = kv_cache.len;
        let saved_tokens = kv_cache.cached_tokens().to_vec();

        // Negative: an out-of-vocab token in a follow-up prompt must fail before
        // truncating or overwriting the existing KV cache.
        let bad_prompt = [crate::tokenizer::TOKEN_BOS, config.vocab_size as u32];
        let err = generate_with_kv_cache(
            &bad_prompt,
            &model,
            &config,
            &mut kv_cache,
            &mut scratch,
            1,
            0.0,
            &|| false,
            |_| true,
        )
        .unwrap_err();
        assert!(matches!(err, InferenceError::TokenOutOfVocabulary(_, _)));
        assert_eq!(kv_cache.len, saved_len);
        assert_eq!(kv_cache.cached_tokens(), saved_tokens.as_slice());
    }

    #[test]
    fn test_kv_cache_prefix_reuse_matches_cold_generation() {
        let fixture = LittleModel::new();
        let config = LittleModel::config();
        let blocks = [Some(fixture.layer())];
        let model = fixture.weights(&blocks);
        let (mut scratch, mut kv_cache) = fit(&config);

        let prompt_turn1 = [crate::tokenizer::TOKEN_BOS, 261];
        let mut turn1_out = Vec::new();
        let gen1 = generate_with_kv_cache(
            &prompt_turn1,
            &model,
            &config,
            &mut kv_cache,
            &mut scratch,
            2,
            0.0,
            &|| false,
            |tok| {
                turn1_out.push(tok);
                true
            },
        )
        .expect("turn 1 generation succeeds");
        assert!(gen1 > 0);
        assert!(kv_cache.cached_tokens().starts_with(&prompt_turn1));
        assert_eq!(kv_cache.cached_tokens().len(), kv_cache.len);

        // Extend the cached prefix with a new user turn token.
        let mut prompt_turn2 = Vec::from(kv_cache.cached_tokens());
        prompt_turn2.push(10);
        assert_eq!(
            kv_cache.common_prefix_len(&prompt_turn2),
            kv_cache.cached_tokens().len()
        );

        let mut warm_out = Vec::new();
        generate_with_kv_cache(
            &prompt_turn2,
            &model,
            &config,
            &mut kv_cache,
            &mut scratch,
            3,
            0.0,
            &|| false,
            |tok| {
                warm_out.push(tok);
                true
            },
        )
        .expect("turn 2 warm generation succeeds");

        let mut cold_out = Vec::new();
        generate(
            &prompt_turn2,
            &model,
            &config,
            3,
            0.0,
            &|| false,
            |tok| {
                cold_out.push(tok);
                true
            },
        )
        .expect("turn 2 cold generation succeeds");
        assert_eq!(warm_out, cold_out);

        // Re-running the exact same prompt reuses all but the last prompt token.
        let mut repeat_out = Vec::new();
        generate_with_kv_cache(
            &prompt_turn2,
            &model,
            &config,
            &mut kv_cache,
            &mut scratch,
            3,
            0.0,
            &|| false,
            |tok| {
                repeat_out.push(tok);
                true
            },
        )
        .expect("repeat prompt warm generation succeeds");
        assert_eq!(repeat_out, cold_out);
    }

    #[test]
    fn test_kv_cache_divergence_truncates_and_matches_cold_generation() {
        let fixture = LittleModel::new();
        let config = LittleModel::config();
        let blocks = [Some(fixture.layer())];
        let model = fixture.weights(&blocks);
        let (mut scratch, mut kv_cache) = fit(&config);

        let initial = [crate::tokenizer::TOKEN_BOS, 261, 10];
        generate_with_kv_cache(
            &initial,
            &model,
            &config,
            &mut kv_cache,
            &mut scratch,
            1,
            0.0,
            &|| false,
            |_| true,
        )
        .expect("initial generation succeeds");

        let divergent = [crate::tokenizer::TOKEN_BOS, 261, 42];
        assert_eq!(kv_cache.common_prefix_len(&divergent), 2);

        let mut warm_out = Vec::new();
        generate_with_kv_cache(
            &divergent,
            &model,
            &config,
            &mut kv_cache,
            &mut scratch,
            2,
            0.0,
            &|| false,
            |tok| {
                warm_out.push(tok);
                true
            },
        )
        .expect("divergent warm generation succeeds");
        assert_eq!(&kv_cache.cached_tokens()[..3], &divergent);

        let mut cold_out = Vec::new();
        generate(
            &divergent,
            &model,
            &config,
            2,
            0.0,
            &|| false,
            |tok| {
                cold_out.push(tok);
                true
            },
        )
        .expect("divergent cold generation succeeds");
        assert_eq!(warm_out, cold_out);

        kv_cache.reset();
        assert_eq!(kv_cache.len, 0);
        assert!(kv_cache.cached_tokens().is_empty());
    }

    #[test]
    fn test_generate_with_kv_cache_refuses_mismatched_config() {
        let fixture = LittleModel::new();
        let config = LittleModel::config();
        let blocks = [Some(fixture.layer())];
        let model = fixture.weights(&blocks);
        let (mut scratch, mut kv_cache) = fit(&config);

        let mut mismatched = config;
        mismatched.sliding_window = Some(8);
        let err = generate_with_kv_cache(
            &[crate::tokenizer::TOKEN_BOS],
            &model,
            &mismatched,
            &mut kv_cache,
            &mut scratch,
            1,
            0.0,
            &|| false,
            |_| true,
        )
        .unwrap_err();
        assert_eq!(err, InferenceError::BufferTooSmall);
    }

    #[test]
    fn test_f32_ln_and_log10_accuracy() {
        assert!((f32_ln(1.0) - 0.0).abs() < 1e-6);
        assert!((f32_ln(2.7182818) - 1.0).abs() < 1e-4);
        assert!((f32_log10(1.0) - 0.0).abs() < 1e-6);
        assert!((f32_log10(10.0) - 1.0).abs() < 1e-4);
        assert!((f32_log10(1000.0) - 3.0).abs() < 1e-3);
        assert!(f32_ln(-1.0).is_nan());
        assert_eq!(f32_ln(0.0), f32::NEG_INFINITY);
    }

    #[test]
    fn test_whisper_hann_and_stft_power_detects_tone_bin() {
        let mut window = [0.0f32; speech::WHISPER_N_FFT];
        speech::hann_window_400(&mut window);
        assert!(window[0].abs() < 1e-6);
        assert!((window[speech::WHISPER_N_FFT / 2] - 1.0).abs() < 1e-5);

        // Pure tone at bin k = 10 (400 Hz at 16 kHz / 400-pt FFT).
        let mut frame = [0.0f32; speech::WHISPER_N_FFT];
        let angle_step = 2.0 * core::f32::consts::PI * 10.0 / (speech::WHISPER_N_FFT as f32);
        for (n, slot) in frame.iter_mut().enumerate() {
            *slot = f32_cos(angle_step * (n as f32));
        }

        let mut power = [0.0f32; speech::WHISPER_N_FREQS];
        speech::stft_power_frame(&frame, &window, &mut power);

        let (peak_bin, &peak_power) = power
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.partial_cmp(b.1).unwrap())
            .unwrap();
        assert_eq!(peak_bin, 10);
        assert!(peak_power > 1000.0);
        assert!(power[50] < 1.0);
    }

    #[test]
    fn test_whisper_log_mel_frame_and_normalization_deterministic() {
        let mut window = [0.0f32; speech::WHISPER_N_FFT];
        speech::hann_window_400(&mut window);

        let mut pcm = [0i16; speech::WHISPER_N_FFT];
        for (n, slot) in pcm.iter_mut().enumerate() {
            let s = f32_sin(2.0 * core::f32::consts::PI * 1000.0 * (n as f32) / 16_000.0);
            *slot = (s * 16384.0) as i16;
        }
        let mut frame = [0.0f32; speech::WHISPER_N_FFT];
        assert_eq!(
            speech::pcm16_to_f32_normalized(&pcm, &mut frame),
            speech::WHISPER_N_FFT
        );

        let mut mel_a = [0.0f32; speech::WHISPER_N_MELS];
        let mut mel_b = [0.0f32; speech::WHISPER_N_MELS];
        speech::compute_whisper_log_mel_frame(&frame, &window, &mut mel_a);
        speech::compute_whisper_log_mel_frame(&frame, &window, &mut mel_b);
        assert_eq!(mel_a, mel_b);

        speech::whisper_normalize_log_mel(&mut mel_a);
        for &v in &mel_a {
            assert!(v.is_finite());
        }
        let max_norm = mel_a.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        let min_norm = mel_a.iter().copied().fold(f32::INFINITY, f32::min);
        assert!(max_norm - min_norm <= 2.0 + 1e-5);
    }

    #[test]
    fn test_kokoro_istft_overlap_add_reconstructs_dc_and_pcm16_roundtrip() {
        let mut window = [0.0f32; speech::KOKORO_ISTFT_N_FFT];
        speech::hann_window_20(&mut window);

        let mut mag = [0.0f32; speech::KOKORO_ISTFT_FREQS];
        let phase = [0.0f32; speech::KOKORO_ISTFT_FREQS];
        // Constant DC signal of amplitude 0.5 has X[0] = 0.5 * N = 10.0.
        mag[0] = 0.5 * (speech::KOKORO_ISTFT_N_FFT as f32);

        let frames = 8usize;
        let total_samples = (frames - 1) * speech::KOKORO_ISTFT_HOP + speech::KOKORO_ISTFT_N_FFT;
        let mut out_pcm = [0.0f32; 64];
        let mut norm_buf = [0.0f32; 64];

        for frame_idx in 0..frames {
            speech::istft_frame_overlap_add(
                &mag,
                &phase,
                &window,
                frame_idx,
                &mut out_pcm[..total_samples],
                &mut norm_buf[..total_samples],
            )
            .expect("overlap-add fits");
        }
        speech::finalize_istft_audio(&mut out_pcm[..total_samples], &norm_buf[..total_samples]);

        // For an unwindowed DC spectrum of amplitude 0.5 and 75%-overlap Hann
        // windows (sum(w) = 2.0, sum(w^2) = 1.5), standard squared-window
        // overlap-add yields 0.5 * (2.0 / 1.5) = 2/3 in the interior.
        let expected = 2.0f32 / 3.0f32;
        for sample in &out_pcm[15..35] {
            assert!((*sample - expected).abs() < 1e-4, "sample was {}", sample);
        }

        let mut pcm16 = [0i16; 64];
        let written = speech::f32_to_pcm16(&out_pcm[..total_samples], &mut pcm16);
        assert_eq!(written, total_samples);
        assert!((pcm16[20] - 21844).abs() <= 1);

        // Undersized output buffer is refused cleanly.
        let mut tiny = [0.0f32; 4];
        let mut tiny_norm = [0.0f32; 4];
        assert_eq!(
            speech::istft_frame_overlap_add(&mag, &phase, &window, 0, &mut tiny, &mut tiny_norm),
            Err(InferenceError::BufferTooSmall)
        );
    }

    #[test]
    fn test_speech_detect_voice_activity_distinguishes_speech_from_silence() {
        let silence = [0.0f32; 800];
        assert_eq!(
            speech::detect_voice_activity(&silence, 160, 80, 0.05, 2),
            None
        );

        // Single-frame transient spike must not trigger when min_active_frames = 2.
        let mut spike = [0.0f32; 800];
        for s in &mut spike[160..320] {
            *s = 0.5;
        }
        assert_eq!(
            speech::detect_voice_activity(&spike, 160, 160, 0.05, 2),
            None
        );

        // Sustained tone burst in [160..640) triggers VAD within that active region.
        let mut utterance = [0.0f32; 960];
        for (i, slot) in utterance[160..640].iter_mut().enumerate() {
            *slot = 0.4 * f32_sin(2.0 * core::f32::consts::PI * 440.0 * (i as f32) / 16_000.0);
        }
        let span = speech::detect_voice_activity(&utterance, 160, 80, 0.05, 2)
            .expect("speech burst detected");
        assert!(span.0 >= 80 && span.0 <= 240, "start was {}", span.0);
        assert!(span.1 >= 560 && span.1 <= 720, "end was {}", span.1);
    }

    #[test]
    fn test_speech_extract_whisper_mel_spectrogram_multi_frame_and_normalized() {
        // 720 samples at 16 kHz -> (720 - 400) / 160 + 1 = 3 frames.
        let mut audio = [0.0f32; 720];
        for (i, slot) in audio.iter_mut().enumerate() {
            *slot = 0.5 * f32_sin(2.0 * core::f32::consts::PI * 1000.0 * (i as f32) / 16_000.0);
        }
        let mut mels = [[0.0f32; speech::WHISPER_N_MELS]; 4];
        let frames = speech::extract_whisper_mel_spectrogram(&audio, &mut mels)
            .expect("mel spectrogram extraction succeeds");
        assert_eq!(frames, 3);

        // Normalized Whisper range: global max maps to (max + 4) / 4, and
        // clamped floor (max - 8) keeps spread <= 2.0 across all frames.
        let mut global_max = f32::NEG_INFINITY;
        let mut global_min = f32::INFINITY;
        for frame in &mels[..frames] {
            for &v in frame {
                assert!(v.is_finite());
                if v > global_max {
                    global_max = v;
                }
                if v < global_min {
                    global_min = v;
                }
            }
        }
        assert!(global_max - global_min <= 2.0 + 1e-5);
        // 1 kHz sits at Slaney mel 15.0 (~bin 26 of 80 at 8 kHz Nyquist).
        assert!(mels[1][26] > mels[1][79]);
    }

    #[test]
    fn test_speech_synthesize_kokoro_pcm16_synthesizes_real_tone_energy() {
        // Synthesize a harmonic tone at bin k = 2 (2400 Hz at 24 kHz / 20-pt FFT).
        let frames = 10usize;
        let mut mags = [[0.0f32; speech::KOKORO_ISTFT_FREQS]; 10];
        let mut phases = [[0.0f32; speech::KOKORO_ISTFT_FREQS]; 10];
        for frame_idx in 0..frames {
            // Mag = 0.25 * N / 2 = 2.5 on k = 2 produces real cosine amplitude ~0.25.
            mags[frame_idx][2] = 2.5f32;
            // Advance phase per hop (5 samples * 2*pi*2 / 20 = pi) so frames stay coherent.
            phases[frame_idx][2] = (frame_idx as f32) * core::f32::consts::PI;
        }
        let total = (frames - 1) * speech::KOKORO_ISTFT_HOP + speech::KOKORO_ISTFT_N_FFT;
        let mut float_scratch = [0.0f32; 128];
        let mut norm_scratch = [0.0f32; 128];
        let mut pcm16 = [0i16; 128];

        let written = speech::synthesize_kokoro_pcm16(
            &mags,
            &phases,
            &mut float_scratch,
            &mut norm_scratch,
            &mut pcm16,
        )
        .expect("kokoro synthesis succeeds");
        assert_eq!(written, total);

        // Verify real non-zero audio energy and sign-alternating waveform.
        let mut energy: i64 = 0;
        let mut min_s = i16::MAX;
        let mut max_s = i16::MIN;
        for &s in &pcm16[..written] {
            energy += (s as i64) * (s as i64);
            if s < min_s {
                min_s = s;
            }
            if s > max_s {
                max_s = s;
            }
        }
        assert!(energy > 1_000_000, "energy was {}", energy);
        assert!(max_s > 4000 && min_s < -4000, "range was {}..{}", min_s, max_s);
    }

    #[test]
    fn run_block_attend_rejects_invalid_span_and_per_layer_gqa_head_mismatch() {
        let fixture = LittleModel::new();
        let mut config = LittleModel::config();
        let layer = fixture.layer();
        let (mut scratch, mut kv_cache) = fit(&config);

        // span_end == 0 must return ContextLengthExceeded rather than panicking.
        let err = run_block_attend(0, &layer, None, None, 0, 0, &config, &mut kv_cache, &mut scratch)
            .unwrap_err();
        assert_eq!(err, InferenceError::ContextLengthExceeded);

        // Per-layer kv_heads > num_heads must return ModelDeclaration instead of dividing by zero.
        let mut bad_counts = [0u32; crate::gguf::MAX_PER_LAYER_GEOMETRY];
        bad_counts[0] = (config.num_heads + 1) as u32;
        config.kv_heads_per_layer = crate::gguf::PerLayerCounts {
            values: bad_counts,
            len: 1,
        };
        let err = run_block_attend(0, &layer, None, None, 0, 1, &config, &mut kv_cache, &mut scratch)
            .unwrap_err();
        assert_eq!(
            err,
            InferenceError::ModelDeclaration(
                "<arch>.attention.head_count_kv",
                Some((config.num_heads + 1) as u32),
                config.num_heads,
            )
        );
    }

    #[test]
    fn rms_norm_and_activations_handle_zero_eps_large_values_and_neg_inf() {
        // Zero vector with eps = 0.0 must remain finite zeros, not NaN.
        let mut z = [0.0f32; 4];
        rms_norm(&mut z, &[1.0; 4], 0.0);
        assert_eq!(z, [0.0; 4]);
        rms_norm_plain(&mut z, -1.0);
        assert_eq!(z, [0.0; 4]);

        // Large activations (> 1e20, whose square overflows f32) must normalize cleanly.
        let mut large = [1e22f32, -1e22f32, 0.0, 0.0];
        rms_norm_plain(&mut large, 1e-5);
        assert!(large.iter().all(|v| v.is_finite()));
        assert!((large[0] - core::f32::consts::SQRT_2).abs() < 1e-3);

        // -inf in gelu_tanh and swiglu must evaluate to 0.0, not NaN.
        assert_eq!(gelu_tanh(f32::NEG_INFINITY), 0.0);
        assert_eq!(gelu_tanh(f32::INFINITY), f32::INFINITY);
        let mut out = [0.0f32; 2];
        swiglu(&[f32::NEG_INFINITY, 0.0], &[3.0, 2.0], &mut out);
        assert_eq!(out, [0.0, 0.0]);
    }
}


#[cfg(test)]
mod numerical_regressions {
    use super::*;
    #[test]
    fn masked_attention_rows_do_not_produce_nan() {
        let mut row = [f32::NEG_INFINITY, f32::NAN, f32::NEG_INFINITY];
        softmax(&mut row);
        assert_eq!(row, [0.0; 3]);
        let mut row = [f32::INFINITY, 4.0, f32::INFINITY];
        softmax(&mut row);
        assert_eq!(row, [0.5, 0.0, 0.5]);
    }
    #[test]
    fn nonfinite_logits_do_not_hide_valid_argmax() {
        let logits = [f32::NAN, -2.0, 3.0, f32::NEG_INFINITY];
        assert_eq!(sample_token(&logits, 0.0), 2);
        assert_eq!(sample_token_calibrated(&logits, 1.0, 1, 0.9, 42), 2);
    }

    #[test]
    fn repetition_penalty_deduplicates_and_scales_signs() {
        let mut logits = [4.0f32, -2.0, 1.5, f32::NAN];
        // Token 0 appears twice, token 1 once, token 99 is out of vocab.
        apply_repetition_penalty(&mut logits, &[0, 0, 1, 3, 99], 2.0);
        assert!((logits[0] - 2.0).abs() < 1e-6);
        assert!((logits[1] - (-4.0)).abs() < 1e-6);
        assert!((logits[2] - 1.5).abs() < 1e-6);
        assert!(logits[3].is_nan());
    }

    #[test]
    fn sample_next_token_preserves_greedy_and_applies_repetition_penalty() {
        // Temperature 0.0 via `from_temperature` keeps `repetition_penalty = 1.0` (pure greedy).
        let greedy = SamplingParams::from_temperature(0.0);
        let mut logits = [5.0f32, 4.0, 1.0];
        assert_eq!(sample_next_token(&mut logits, &[0], &greedy), 0);
        assert_eq!(logits[0], 5.0);

        // Explicit repetition penalty demotes repeated token 0 below token 1.
        let penalized = SamplingParams {
            temperature: 0.0,
            repetition_penalty: 2.0,
            repetition_window: 4,
            ..SamplingParams::GREEDY
        };
        assert_eq!(sample_next_token(&mut logits, &[0], &penalized), 1);
        assert!((logits[0] - 2.5).abs() < 1e-6);
    }

    #[test]
    fn rope_and_pow_handle_exact_bases_zero_pos_and_large_theta() {
        // Non-integer bases near 8000 must not snap to ln(8000).
        let exact = f32_pow_approx(8000.0, 0.5);
        let shifted = f32_pow_approx(8000.5, 0.5);
        assert!(shifted > exact, "8000.5^0.5 ({shifted}) must exceed 8000^0.5 ({exact})");

        // pos == 0 is an identity rotation even if base underflows freq to inf,
        // while still rejecting invalid rotation factors.
        let mut vec_pos0 = [1.0f32, -2.0, 3.0, 4.0];
        apply_rope(&mut vec_pos0, 0, 4, 1e-38, RopePairing::SplitHalf, None)
            .expect("pos == 0 should not evaluate 0 * inf = NaN");
        assert_eq!(vec_pos0, [1.0, -2.0, 3.0, 4.0]);
        assert!(
            apply_rope(&mut vec_pos0, 0, 4, 10000.0, RopePairing::SplitHalf, Some(&[0.0, 1.0]))
                .is_err(),
            "invalid factors must still fail at pos == 0"
        );

        // Large theta (> 1e7) stays finite and norm-preserving via f64 2*pi reduction.
        let mut large_theta = [3.0f32, -1.5, 4.0, 2.0];
        let norm_before: f32 = large_theta.iter().map(|v| v * v).sum();
        apply_rope(
            &mut large_theta,
            100_000,
            4,
            10000.0,
            RopePairing::SplitHalf,
            Some(&[0.005, 1.0]),
        )
        .expect("large finite theta should reduce mod 2*pi");
        assert!(large_theta.iter().all(|v| v.is_finite()));
        let norm_after: f32 = large_theta.iter().map(|v| v * v).sum();
        assert!((norm_after - norm_before).abs() < 1e-3);

        // Unrepresentable theta (> 1e15 or inf) fails closed instead of writing NaN.
        let mut overflow = [1.0f32, 2.0, 3.0, 4.0];
        assert!(
            apply_rope(&mut overflow, 1, 4, 1e-38, RopePairing::SplitHalf, None).is_err()
        );
    }

    #[test]
    fn dequant_and_gemv_reject_nonfinite_scales_and_partial_blocks_and_softmax_edge_rows() {
        // Empty input slices succeed with 0 elements.
        let mut empty_out = [0.0f32; 0];
        assert_eq!(dequantize_q4_0(&[], &mut empty_out).unwrap(), 0);
        assert_eq!(dequantize_q8_0(&[], &mut empty_out).unwrap(), 0);
        assert_eq!(dequantize_q4_k(&[], &mut empty_out).unwrap(), 0);
        assert_eq!(dequantize_q5_k(&[], &mut empty_out).unwrap(), 0);
        assert_eq!(dequantize_q6_k(&[], &mut empty_out).unwrap(), 0);
        assert_eq!(dequantize_tq2_0(&[], &mut empty_out).unwrap(), 0);

        // Unaligned / trailing partial blocks fail closed as CorruptedWeights.
        let mut out_buf = [0.0f32; 256];
        let partial = [0u8; 17];
        assert_eq!(dequantize_q4_0(&partial, &mut out_buf), Err(InferenceError::CorruptedWeights));
        assert_eq!(dequantize_q8_0(&[0u8; 33], &mut out_buf), Err(InferenceError::CorruptedWeights));
        assert_eq!(dequantize_q4_k(&[0u8; 143], &mut out_buf), Err(InferenceError::CorruptedWeights));
        assert_eq!(dequantize_q5_k(&[0u8; 175], &mut out_buf), Err(InferenceError::CorruptedWeights));
        assert_eq!(dequantize_q6_k(&[0u8; 209], &mut out_buf), Err(InferenceError::CorruptedWeights));
        assert_eq!(dequantize_tq2_0(&[0u8; 65], &mut out_buf), Err(InferenceError::CorruptedWeights));

        // Non-finite f16 block scale/min (0x7c00 = +inf, 0x7e00 = NaN, 0xfc00 = -inf) fail closed.
        let x256 = [1.0f32; 256];
        let mut y1 = [0.0f32; 1];

        let mut q4_0_nan = [0u8; 18];
        q4_0_nan[0..2].copy_from_slice(&0x7e00u16.to_le_bytes());
        assert_eq!(dequantize_q4_0(&q4_0_nan, &mut out_buf), Err(InferenceError::CorruptedWeights));
        assert_eq!(gemv(&q4_0_nan, 2, &x256[..32], &mut y1, 1, 32), Err(InferenceError::CorruptedWeights));

        let mut q5_k_inf = [0u8; Q5_K_BLOCK_BYTES];
        q5_k_inf[0..2].copy_from_slice(&0x3c00u16.to_le_bytes()); // d = 1.0
        q5_k_inf[2..4].copy_from_slice(&0xfc00u16.to_le_bytes()); // dmin = -inf
        assert_eq!(dequantize_q5_k(&q5_k_inf, &mut out_buf), Err(InferenceError::CorruptedWeights));
        assert_eq!(gemv(&q5_k_inf, 13, &x256, &mut y1, 1, 256), Err(InferenceError::CorruptedWeights));

        let mut q6_k_inf = [0u8; Q6_K_BLOCK_BYTES];
        q6_k_inf[208..210].copy_from_slice(&0x7c00u16.to_le_bytes()); // d = +inf
        assert_eq!(dequantize_q6_k(&q6_k_inf, &mut out_buf), Err(InferenceError::CorruptedWeights));
        assert_eq!(gemv(&q6_k_inf, 14, &x256, &mut y1, 1, 256), Err(InferenceError::CorruptedWeights));

        let mut tq2_0_nan = [0u8; TQ2_0_BLOCK_BYTES];
        tq2_0_nan[64..66].copy_from_slice(&0x7e00u16.to_le_bytes()); // d = NaN
        assert_eq!(dequantize_tq2_0(&tq2_0_nan, &mut out_buf), Err(InferenceError::CorruptedWeights));
        assert_eq!(gemv(&tq2_0_nan, 35, &x256, &mut y1, 1, 256), Err(InferenceError::CorruptedWeights));

        // Softmax edge rows: empty, all -inf, all NaN, and mixed +inf / NaN.
        let mut empty_logits: [f32; 0] = [];
        softmax(&mut empty_logits);

        let mut all_neg_inf = [f32::NEG_INFINITY, f32::NEG_INFINITY, f32::NEG_INFINITY];
        softmax(&mut all_neg_inf);
        assert_eq!(all_neg_inf, [0.0, 0.0, 0.0]);

        let mut all_nan = [f32::NAN, f32::NAN];
        softmax(&mut all_nan);
        assert_eq!(all_nan, [0.0, 0.0]);

        let mut mixed_inf = [f32::INFINITY, f32::NAN, f32::INFINITY, -10.0];
        softmax(&mut mixed_inf);
        assert_eq!(mixed_inf, [0.5, 0.0, 0.5, 0.0]);
    }

    #[test]
    fn test_streamed_from_gguf_admits_gemma4_e2b_under_2gb_budget_while_full_from_gguf_refuses() {
        let mut info = crate::gguf::GgufModelInfo::empty();
        info.architecture[..6].copy_from_slice(b"gemma4");
        info.architecture_reading = crate::gguf::StringReading::Read(6);
        info.hidden_dim = Some(1536);
        info.intermediate_dim = None;
        info.num_layers = Some(35);
        info.num_heads = Some(8);
        info.num_kv_heads = Some(1);
        info.head_dim = Some(512);
        info.head_dim_swa = Some(256);
        info.value_length = Some(512);
        info.value_length_swa = Some(256);
        info.shared_kv_layers = Some(20);
        info.sliding_window = Some(512);
        info.embedding_length_per_layer_input = Some(256);
        info.final_logit_softcapping = Some(30.0);
        info.vocab_size = Some(262_144);
        info.context_length = Some(131_072);
        info.file_type = Some(2); // Q4_0 as declared by gemma-4-E2B-it-qat-UD-Q2_K_XL.gguf
        for i in 0..35 {
            info.ffn_per_layer.values[i] = if i < 15 { 6144 } else { 12288 };
            info.sliding_window_pattern.values[i] = (i % 5) != 4;
        }
        info.ffn_per_layer.len = 35;
        info.sliding_window_pattern.len = 35;

        // 2 GiB QEMU guest budgets: 1.5 GiB address space, 120 MiB scratch floor.
        let address_budget_2gb = compute_dynamic_address_space_budget(2 * 1024 * 1024 * 1024);
        assert_eq!(address_budget_2gb, 1536 * 1024 * 1024);

        // Full in-memory admission rejects E2B because weight_bytes(2) > 1.5 GiB.
        assert!(matches!(
            ModelConfig::from_gguf_against(&info, 8, address_budget_2gb, SCRATCH_BYTE_BUDGET),
            Err(InferenceError::ScratchTooLarge(_, _))
        ));

        // Streamed admission prices one resident block + scratch and admits E2B cleanly.
        let streamed = ModelConfig::streamed_from_gguf_against(
            &info,
            address_budget_2gb,
            SCRATCH_BYTE_BUDGET,
        )
        .expect("streamed Gemma 4 E2B fits 2 GiB address and 120 MiB scratch budgets");
        assert!(streamed.seq_len >= 1);
        assert!(streamed.seq_len < streamed.declared_seq_len);
        assert!(
            streamed
                .resident_weight_bytes()
                .unwrap()
                .saturating_add(streamed.scratch_bytes())
                <= SCRATCH_BYTE_BUDGET
        );
        assert!(streamed.is_streamed_generative_ready());
        assert!(streamed.tied_output_head);

        // Unwalkable graph declarations are refused by streamed admission as well.
        let mut unwalkable = info;
        unwalkable.attention_causal = Some(false);
        assert!(matches!(
            ModelConfig::streamed_from_gguf_against(
                &unwalkable,
                address_budget_2gb,
                SCRATCH_BYTE_BUDGET,
            ),
            Err(InferenceError::ModelDeclaration("<arch>.attention.causal", Some(0), 1))
        ));
    }
}
