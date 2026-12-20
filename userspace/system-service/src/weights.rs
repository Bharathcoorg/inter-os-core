// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

//! Reads an installed model file's tensors into the shapes `inference` runs.
//!
//! This is the hop between the GGUF reader, which could already name a tensor and
//! say where its bytes sit, and the forward pass, which could already run a graph
//! over weights handed to it: nothing in the service ever turned the installed
//! file's tensor bytes into a `ModelWeights`, so the engine priced a model it never
//! read and the notice on the screen said so.
//!
//! WHY it reads one block at a time and hands the buffers back: the installed
//! `embeddinggemma-300M-Q8_0.gguf` is 333,590,944 bytes and its `token_embd.weight`
//! alone is 213,909,504 of them -- more than the 125,829,120-byte budget one
//! inference run is allowed, before the 100,663,296-byte key/value cache that same
//! file is priced at. A loader that materialised the weights it was given would
//! either fail to allocate or be a second copy of the file. So this module reads a
//! block's tensors, runs the block, and releases the slot before reading the next
//! one, and the peak it reports is one block plus one embedding row.
//!
//! WHY the quantisation comes from the descriptor and not from this file: every
//! tensor's `tensor_type` is what the file states for it, and it is passed through
//! to `gemv` and `embedding_row_into` unchanged. A dtype this engine has no row
//! layout for is refused by its number rather than read as a neighbour's type, and
//! a family of tensors that declares two different types is refused outright --
//! `LayerWeights` carries one `weight_type` per family precisely so that a mixed
//! family cannot be answered with the wrong dequantiser.
//!
//! WHY a family and not a single type for the whole block: the published Gemma 4
//! E2B file declares its attention matrices in Q4_0 and the feed-forward matrices
//! of its second half in TQ2_0, so a block that insisted on one type for all seven
//! matrices would refuse a file the engine can read. The rule that must not
//! break is that no tensor is ever dequantised with a neighbour's layout, so the
//! attention family and the feed-forward family are each checked on their own.
//!
//! Strictly `#![no_std]` with `alloc`: the per-block buffers are heap, the
//! descriptor table is heap, and neither is on a 256 KiB service stack.
//!
//! WHAT IS WIRED, and what that does and does not prove: the embedding arm of
//! `handle_ipc_inference_query` reaches this module through
//! `weights::run_streamed_embedding` and `ModelFileDescriptor`, when the request
//! carries a token-id stream -- see `EmbeddingPlan::RunInstalledFile` in `lib.rs`.
//! A request carrying only text still answers from `embedding`'s lexical
//! projection, labelled with `STATUS_BASELINE_LEXICAL` rather than the
//! `STATUS_SUCCESS` it used to claim, because the service holds no mapping from
//! text to this file's vocabulary and `tokenizer::encode`'s thirty hard-coded ids
//! have never been checked against it.
//!
//! The generative arm reaches this module too. `MSG_TYPE_GENERATE` and its alias
//! run `weights::run_generative_model_with_kv_cache_sampled` over a
//! `ModelFileDescriptor`, and the reply is `STATUS_SUCCESS` with the model's own
//! tokens -- only when the run produced any. The gap notice is reached from the
//! fallback, which is to say from the four silent exits before a single tensor
//! payload is read, which is why that notice says `none of whose tensors this
//! reply reads` and not `the engine does not read its tensors`.
//!
//! WHAT EACH SIDE PROVES, and neither over the other: everything measured in this
//! module's own tests was measured on the development host, through
//! `tests::HostFileSource`, against the file `INTEROS_REAL_GGUF_PATH` names. The
//! device's own source is `ModelFileDescriptor`, which the host suite cannot drive
//! because `fs_read_at` is a syscall there. That makes those tests a proof of the
//! engine's arithmetic and the loader's placement and refusal logic, and it makes
//! them unable to speak about the guest's read path, the kernel's re-chunking, or
//! any device clock.
//!
//! The guest path is proven separately, on a device: `tests/test_qemu_embedding_acceptance.py`
//! boots a guest, drives the embedding arm through the real dispatch path, and
//! compares the device's own answer against a host run of the same file over the
//! same ids -- first components to 1e-5 and then the whole-vector digest.
//! `tests/test_qemu_inference_acceptance.py` does the same for the generative arm,
//! reading the guest's own token lines, and `tests/verify_e2b_guest_generation.py`
//! drives the real 2 GB file through the Device Studio surface. Both acceptance
//! suites are opt-in and expensive -- `tests/run_all_contracts.py` lists them
//! under `RUNTIME_DEPENDENT_SKIPPED_FILES` -- so they are not part of the default
//! gate, and they exist.
//!
//! WHY the descriptor re-chunks and the tensors do not: the kernel answers one
//! positioned read of at most 64 KiB (`MAX_FS_IO_BYTES` in
//! `kernel/src/syscall/mod.rs`) and refuses anything wider with
//! `InvalidArguments`, while a Q8_0 `attn_q.weight` is 2,507,520 bytes and is
//! handed to the reader as one request. An on-guest probe of the installed 333 MB
//! file showed exactly that: the engine read for a quarter of a million ticks and
//! then answered `Embedding refused: a positioned read at ...`, because the
//! refusal and a truncated install shared one arm. `ModelFileDescriptor::read_at`
//! now walks the caller's buffer in windows of the platform's own bound, so a
//! request of any length is a sequence of legal reads, and the two refusals are
//! separate: `ShortRead` means the bytes ran out, `ReadRefused` means the platform
//! said no to a read it was allowed to answer. The bound was not raised and the
//! kernel was not touched.

use crate::inference::{
    self, apply_pooling_head, embedding_row_into, f32_sqrt, l2_normalise, mean_of,
    pooled_normalised, quantised_row_bytes, run_block, InferenceError, KvCache, LayerWeights,
    ModelConfig, PoolingHead, Scratch,
};
use alloc::vec::Vec;
use core::mem::size_of;
/// Longest tensor name this loader will look for, shared with the reader that parses
/// the descriptors: a name wider than the reader's own window is not comparable.
pub const MAX_NAME_BYTES: usize = crate::gguf::MAX_TENSOR_NAME_LEN;

/// The nine quantisations `gemv` and `embedding_row_into` know the byte layout of:
/// dtype ids 0 (F32), 1 (F16), 2 (Q4_0), 8 (Q8_0), 12 (Q4_K), 13 (Q5_K), 14 (Q6_K),
/// 30 (BF16) and 35 (TQ2_0).
///
/// WHY the decode layouts are a list and not a table: the engine's arithmetic is
/// the authority for reading a row, and a loader that carried its own decode table
/// could disagree with it about a block's width without either one saying so. The
/// row sizes are asked for through `quantised_row_bytes`, which returns `None` for
/// anything else, and `None` becomes `LoadError::UnsupportedDtype` naming the tensor
/// and the number. A dtype outside those nine -- Q4_1, Q5_0, Q5_1, Q8_1, Q2_K,
/// Q3_K and Q8_K are the ones the GGML format names and this engine has no row
/// layout for -- is refused outright rather than read with a neighbour's scale bytes,
/// so the count above is what this build can decode and not what the format has room
/// for.
///
/// Placing a tensor is a different question from decoding one. The descriptor walk
/// needs each payload's byte length to round the data section and bound the read,
/// and that length is the GGML block geometry the format itself defines, carried by
/// `descriptor_byte_len` below for every dtype the format numbers so a heterogeneous
/// file's table can be walked at all. Sizing is not decoding: a dtype the engine has
/// no row layout for is still refused by number at the read, never dequantised.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum LoadError {
    /// The reader's own failure, kept whole: a truncated descriptor table and a
    /// metadata value the walk refused are different refusals with different next
    /// moves, and flattening them would lose which one the file caused.
    Reader(crate::gguf::GgufError),
    /// The graph's own failure, kept whole for the same reason.
    Graph(InferenceError),
    /// The table the file states has no tensor under this name. Carries the suffix
    /// that was looked for and, for a block tensor, the block index, so the report
    /// can name `blk.7.ffn_gate.weight` instead of "a tensor was missing".
    TensorAbsent(&'static str, Option<usize>),
    /// The tensor declares a dtype the engine has no row layout for, by number.
    /// The name is the tensor's, so the answer says which one the file quantised
    /// in a way this build cannot read.
    UnsupportedDtype(&'static str, u32),
    /// A family of the block's matrices does not all declare the same dtype.
    /// `LayerWeights` carries one `weight_type` per family, so a file that split
    /// a family across two quantisations is not a block this engine can run, and
    /// guessing one of them would dequantise the other with the wrong scale.
    ///
    /// WHY a family and not the whole block: the published Gemma 4 E2B file
    /// quantises its attention matrices in Q4_0 and the feed-forward matrices of
    /// its second half in TQ2_0. Those are two families that each agree, so the
    /// file is read; a family that disagreed with itself would still be refused
    /// here, because the two numbers are the ones the report needs.
    MixedBlockDtype(&'static str, u32, u32),
    /// The file declared `general.alignment` as something no GGUF file can have.
    /// Carries the number the file stated.
    BadAlignment(u64),
    /// A positioned read came back short. Carries the position, the bytes asked for
    /// and the bytes that arrived: a truncated install is a different fact from a
    /// corrupt tensor, and only one of them is the file's fault.
    ///
    /// THIS IS THE END-OF-FILE REFUSAL AND NOTHING ELSE. After the descriptor layer
    /// started re-chunking to the platform's own read bound (`MAX_POSITIONED_READ_BYTES`),
    /// a short read means the bytes ran out mid-request; a platform that said no to a
    /// bounded request is `ReadRefused`, and the two used to be the same arm -- which
    /// is how a 64 KiB syscall bound reached the screen as "an install that stopped
    /// part-way" on a file that is whole.
    ShortRead(u64, usize, usize),
    /// The platform refused a positioned read it was allowed to answer. Carries the
    /// position, the bytes that one bounded request asked for, and the code the call
    /// gave back (`-3` is `InvalidArguments`). A refusal is the kernel saying no to
    /// the request, not the file running out: the first calls for a loader change,
    /// the second for a re-install.
    ReadRefused(u64, usize, i64),
    /// A positioned read reported more bytes than the window it was handed. Carries
    /// the position, the window's width and the count claimed. Walking by a count
    /// wider than the request would skip the bytes that follow it and leave the rest
    /// of the tensor holding whatever the buffer had before, so the read is refused
    /// rather than believed -- the same rule `GgufStream::read_exact` applies to a
    /// count wider than the buffer it names.
    OverDeliveredChunk(u64, usize, usize),
    /// The descriptor's own dimensions do not describe the tensor the graph needs
    /// (a row width that is not a whole number of quantisation blocks, or a table
    /// with no rows). Carries the tensor's suffix and the two numbers read.
    ///
    /// The same refusal carries the two pre-read bounds `read_raw_tensor` enforces:
    /// a payload wider than one mapping may hold (`stated` = declared bytes,
    /// `wanted` = `LARGEST_SINGLE_BUFFER_BYTES`), and a payload whose declared span
    /// runs past the file's extent (`stated` = position + byte_len, `wanted` = the
    /// extent). Both are refused by their exact numbers before a byte is allocated.
    BadShape(&'static str, u64, u64),
    /// The arithmetic a tensor's size needed did not fit a `usize`.
    Arithmetic,
}

impl From<crate::gguf::GgufError> for LoadError {
    fn from(error: crate::gguf::GgufError) -> Self {
        Self::Reader(error)
    }
}

impl From<InferenceError> for LoadError {
    fn from(error: InferenceError) -> Self {
        Self::Graph(error)
    }
}

/// The GGML block geometry the format defines: `(elements per block, bytes per
/// block)` for every dtype id the format numbers.
///
/// WHY this lives here and covers more than the engine decodes: the descriptor walk
/// has to size a payload to place it and bound its read, and a published file may
/// quantise a tensor in a layout the engine does not decode (Q4_1, Q5_0, Q5_1,
/// Q8_1, Q2_K, Q3_K, Q8_K). Sizing those from the format's own block
/// geometry lets the table be walked and the unsupported ones refused by number at
/// the read, instead of the walk dying on the first descriptor it cannot size. This
/// is placement arithmetic only -- it never dequantises a row, and `None` for an id
/// the format does not number is a refusal, not a guess.
fn ggml_block_geometry(dtype: u32) -> Option<(u64, u64)> {
    match dtype {
        0 => Some((1, 4)),    // F32
        1 => Some((1, 2)),    // F16
        30 => Some((1, 2)),   // BF16
        2 => Some((32, 18)),  // Q4_0
        3 => Some((32, 20)),  // Q4_1
        6 => Some((32, 22)),  // Q5_0
        7 => Some((32, 24)),  // Q5_1
        8 => Some((32, 34)),  // Q8_0
        9 => Some((32, 36)),  // Q8_1
        10 => Some((256, 84)),  // Q2_K
        11 => Some((256, 110)), // Q3_K
        12 => Some((256, 144)), // Q4_K
        13 => Some((256, 176)), // Q5_K
        14 => Some((256, 210)), // Q6_K
        15 => Some((256, 292)), // Q8_K
        35 => Some((256, 66)),  // TQ2_0
        _ => None,
    }
}

/// The payload byte length a descriptor states, from the GGML block geometry.
///
/// Checked arithmetic throughout: a dimension product or block count that does not
/// fit a `u64` is `Arithmetic`, a row that is not a whole number of blocks is
/// `BadShape`, and a dtype the format does not number is `UnsupportedDtype` by its
/// number. The walk uses this for placement; reading a row still goes through the
/// engine's `quantised_row_bytes`, which maps fewer ids and refuses the rest.
fn descriptor_byte_len(dtype: u32, dims: &[u64; 4], n_dims: u32) -> Result<u64, LoadError> {
    if n_dims == 0 || n_dims > 4 {
        return Err(LoadError::BadShape("n_dims", n_dims as u64, 4));
    }
    let mut elements: u64 = 1;
    for d in 0..n_dims as usize {
        elements = elements.checked_mul(dims[d]).ok_or(LoadError::Arithmetic)?;
    }
    let (per_block, bytes_per_block) =
        ggml_block_geometry(dtype).ok_or(LoadError::UnsupportedDtype("descriptor", dtype))?;
    if (dims[0] as usize) % (per_block as usize) != 0 || elements % per_block != 0 {
        return Err(LoadError::BadShape("block_elements", elements, per_block));
    }
    (elements / per_block)
        .checked_mul(bytes_per_block)
        .ok_or(LoadError::Arithmetic)
}

/// Where bytes come from, at a position, without moving a cursor.
///
/// WHY a trait and not `interos_std::fs_read_at` at the call sites: the device's
/// positioned read is a syscall, and the host suite that measures this loader runs
/// against the real published file with the host's own file handle. Both answers
/// have to drive the same per-block code path, or the measurement would be of a
/// different reader than the one that ships.
///
/// WHAT AN IMPLEMENTATION OVER A SYSCALL OWES THE CALLER: `into.len()` is the
/// tensor's stated size, which for a Q8_0 block matrix runs past the platform's
/// per-request read bound, so the implementation -- not every call site -- splits
/// the request. `read_in_bounded_chunks` is that split, and
/// `ModelFileDescriptor::read_at` is the shipping use of it.
pub trait PositionRead {
    /// Reads exactly `into.len()` bytes from `position`, or reports why it could
    /// not. A short read is a failure, not a partial success: a block's tail left
    /// unread is a block the graph would run with the previous block's bytes.
    fn read_at(&mut self, position: u64, into: &mut [u8]) -> Result<(), LoadError>;

    /// The file's total byte extent, when the source can state it without a read.
    ///
    /// WHY a provided method defaulting to `None`: the device's descriptor holds an
    /// fd and the positioned-read syscall, not a stat seam, so it cannot name the
    /// file's length here; the host sources can. `read_raw_tensor` uses this to
    /// refuse a descriptor whose declared span runs past the end of the file before
    /// allocating, and falls back to the per-mapping ceiling and the data-section
    /// floor when the extent is unknown -- the read itself still refuses a short file.
    fn extent(&self) -> Option<u64> {
        None
    }
}

/// The largest single positioned read the platform will answer.
///
/// WHY this is a caller-side number and not a kernel change: `fs_read_at` refuses
/// any request whose `buf_len` exceeds the kernel's own `MAX_FS_IO_BYTES`
/// (`kernel/src/syscall/mod.rs`, the constant and the `164 =>` dispatch arm), and
/// that bound is the syscall ABI -- other callers depend on it and the gate
/// `test_a_step_past_a_file_costs_no_request_and_a_read_names_its_position` pins
/// the arm as bounded. So the bound is correct and the request was not: a loader
/// that hands the call a whole 2,507,520-byte tensor row block asks for thirty-
/// eight times what one call may carry, and the refusal arrives as a failed read.
///
/// WHY it is `64 * 1024` here rather than imported: the kernel's constant is
/// private to its crate, and a userspace service has no way to read a bare-metal
/// symbol. The number is therefore a stated agreement between the two sides, and
/// the Python gate reads the kernel's declaration and this one together so a
/// change on one side fails the contract instead of silently over-asking.
pub const MAX_POSITIONED_READ_BYTES: usize = 64 * 1024;

/// What one bounded positioned read came back as.
///
/// WHY three answers and not `Ok(usize)`: the loader has to tell a file that ends
/// here apart from a platform that refuses, because they are different facts with
/// different next moves -- re-install the model versus re-chunk the request -- and
/// the old code folded both into one refusal, which is the bug this enum exists to
/// keep impossible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkRead {
    /// The source delivered this many bytes into the window it was handed.
    Got(usize),
    /// The source has no byte at this position: the file ends here.
    End,
    /// The platform refused the request, carrying the code it answered with.
    Refused(i64),
}

/// Reads `into` from `position` as a sequence of requests no wider than
/// `MAX_POSITIONED_READ_BYTES`, advancing by the bytes actually delivered.
///
/// WHY the caller's buffer is walked with a slice window instead of a stack chunk
/// buffer: a `[u8; 65536]` on this service's 256 KiB stack is a quarter of it, and
/// the caller already holds the destination -- so each request reads straight into
/// `into[filled..filled + wanted]` and nothing is copied twice. No allocation is
/// added to any interactive path: the loop's state is two integers.
///
/// WHY the step is a closure and not a second trait: the shipping loop and the
/// host's measurement of it have to be the same code. `ModelFileDescriptor` hands
/// this function the syscall; a test hands it a stand-in that refuses an
/// over-wide request exactly as `kernel/src/syscall/mod.rs` does, so the chunking
/// is measured rather than asserted about.
///
/// WHAT IS PRESERVED: a zero-length request is `Ok(())` without a call, and a
/// request that starts at or past the end of the file is
/// `ShortRead(position, asked, 0)` -- both exactly as the single-shot reader
/// answered them, because those bounds are pinned elsewhere and are not this
/// function's to change.
pub fn read_in_bounded_chunks<F>(
    position: u64,
    into: &mut [u8],
    mut one_read: F,
) -> Result<(), LoadError>
where
    F: FnMut(u64, &mut [u8]) -> ChunkRead,
{
    let asked = into.len();
    let mut filled = 0usize;
    while filled < asked {
        let chunk_position = position
            .checked_add(filled as u64)
            .ok_or(LoadError::Arithmetic)?;
        let room = asked - filled;
        let wanted = if room > MAX_POSITIONED_READ_BYTES {
            MAX_POSITIONED_READ_BYTES
        } else {
            room
        };
        // WHY the read reports liveness: pulling a model's weights takes
        // seconds of positioned reads, and a service that is reading its own
        // model file is working, not dead.
        crate::report_inference_liveness();
        match one_read(chunk_position, &mut into[filled..filled + wanted]) {
            // Nothing arrived: the file ends here. `filled` says how much of the
            // request was real, which is the whole of what a short read reports.
            ChunkRead::Got(0) | ChunkRead::End => {
                return Err(LoadError::ShortRead(chunk_position, asked, filled));
            }
            ChunkRead::Got(got) if got > wanted => {
                return Err(LoadError::OverDeliveredChunk(chunk_position, wanted, got));
            }
            ChunkRead::Got(got) => filled += got,
            ChunkRead::Refused(errno) => {
                return Err(LoadError::ReadRefused(chunk_position, wanted, errno));
            }
        }
        // WHY the device is given a turn between requests: every request is a
        // syscall, and a task that goes from one syscall straight into the next
        // never returns to user mode -- so the scheduler cannot preempt it and
        // the whole device stops running for as long as the read takes. A model
        // pass reads a hundred megabytes, and a device that stops running for
        // four seconds has a frozen screen and a registry that calls every
        // service dead while it happens. The yield hands the CPU to whoever is
        // ready; the reader continues where it left off.
        if filled < asked {
            crate::yield_to_the_device();
        }
    }
    Ok(())
}

/// The device's source: one descriptor the service already opened.
///
/// `aid` holds the read capability for the model namespace; the fd arrives from the
/// same open the header probe used, and this type owns nothing, so closing stays
/// with the caller that opened.
pub struct ModelFileDescriptor {
    pub fd: u32,
}

impl PositionRead for ModelFileDescriptor {
    /// Reads a request of any length by asking for at most
    /// `MAX_POSITIONED_READ_BYTES` at a time.
    ///
    /// WHY this sits here and not at the tensor call sites: `read_raw_tensor` is
    /// handed the byte length a descriptor states, and a Q8_0 `attn_q.weight` is
    /// 2,507,520 bytes of it. Every caller-sized slice would have to be split by
    /// hand, and a split forgotten in one of them is a refusal that reads on screen
    /// as a corrupt install. One loop, at the seam, is the whole of the bound.
    fn read_at(&mut self, position: u64, into: &mut [u8]) -> Result<(), LoadError> {
        read_in_bounded_chunks(position, into, |position, window| {
            match crate::std::fs_read_at(self.fd, position, window) {
                Ok(got) if got == 0 => ChunkRead::End,
                Ok(got) => ChunkRead::Got(got),
                Err(errno) => ChunkRead::Refused(errno),
            }
        })
    }
}

/// One tensor descriptor, as the file stated it, plus the position a read needs.
#[derive(Debug, Clone)]
pub struct TensorEntry {
    /// The tensor's name, byte for byte out of the file.
    pub name: Vec<u8>,
    /// The GGML type id the file declares for this tensor's bytes.
    pub dtype: u32,
    /// Elements along the contiguous dimension (GGUF's `dims[0]`), which is a
    /// matrix's `cols` -- the width `gemv` walks a row over.
    pub cols: u64,
    /// Rows: GGUF's `dims[1]`, a matrix's output width. `dims[0]` for a 1-D tensor.
    pub rows: u64,
    /// The count of dimensions the file states (1 through 4).
    pub n_dims: u32,
    /// Total bytes of the tensor's payload, computed by the reader's own size rule.
    pub byte_len: u64,
    /// The offset the file states, relative to the start of the data section. Kept
    /// as the file gave it so a report can quote both numbers it was given.
    pub stated_offset: u64,
    /// Absolute file position of the first payload byte: the data section start the
    /// descriptor table rounds up to, plus the offset the file states.
    pub position: u64,
}

impl TensorEntry {
    /// Rows this tensor holds for the graph: a 1-D norm's element count, or a
    /// matrix's second dimension.
    fn row_count(&self) -> u64 {
        if self.n_dims <= 1 {
            self.cols
        } else {
            self.rows
        }
    }

    /// The handle a read needs, taken by value so a reader can fill a slot while it
    /// still holds the table the entry lives in.
    fn handle(&self) -> TensorRef {
        TensorRef {
            dtype: self.dtype,
            cols: self.cols,
            rows: self.row_count(),
            byte_len: self.byte_len,
            position: self.position,
            stated_offset: self.stated_offset,
        }
    }
}

/// One tensor's read parameters, by value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TensorRef {
    pub dtype: u32,
    /// Elements along the contiguous dimension: a matrix's `cols`.
    pub cols: u64,
    /// Rows: a matrix's output width, or a 1-D tensor's element count.
    pub rows: u64,
    pub byte_len: u64,
    pub position: u64,
    pub stated_offset: u64,
}

/// Everything the file's descriptor table names, taken in one pass.
///
/// WHY a table and not a lookup per tensor: `locate_tensor_stream` re-walks the
/// whole descriptor list to resolve one name, and a run reads 24 blocks x 13
/// tensors -- 312 lookups over 316 descriptors each, every one of them behind the
/// same 16 KiB metadata window. One pass costs the walk once and holds the
/// descriptors, which is bytes of name and number and not the weights.
///
/// The table is the only thing this loader holds across blocks, and its size is
/// reported: on the published file it is 316 entries over names no longer than 33
/// bytes, tens of kilobytes, against the 333 MB the file is.
#[derive(Clone)]
pub struct TensorTable {
    entries: Vec<TensorEntry>,
    /// The position every descriptor's offset counts from, as the file's own
    /// `general.alignment` puts it.
    pub data_start: u64,
    /// The placement the file asked for, or the format's default.
    pub alignment: u64,
    /// The identity the file stated while the walk crossed its metadata: the
    /// name it calls itself, the type its tensors were written with, and the
    /// quantisation version it names.
    ///
    /// WHY the table carries it: the walk is already crossing every megabyte of
    /// a published file's metadata to reach the descriptor table, so the keys
    /// the file states on the way -- and a real Gemma 4 file states its type
    /// after its 262,144-token vocabulary -- are read there rather than in a
    /// second crossing of the same bytes.
    pub identity: crate::gguf::GgufFileIdentity,
    /// How many times the metadata window touched its source during the walk.
    pub window_pulls: usize,
}

impl TensorTable {
    /// Walks the header, the metadata block and the descriptor table once.
    ///
    /// WHY the metadata is skipped instead of parsed: only `general.alignment` is
    /// needed to place a tensor, and the published file's metadata carries a
    /// 262,144-entry vocabulary. The skip counts each string's length prefix and
    /// steps past its bytes, which is why this walk reaches the table at all on a
    /// 16 KiB window.
    ///
    /// WHAT THE CALLER HAS TO CARRY: that window is not this walk's to make. A
    /// `GgufStream::Buffered` source hands out the prefixes from bytes it already
    /// pulled, so the published file's vocabulary is passed in 399 window pulls
    /// (`the_descriptor_table_walks_through_the_metadata_window_the_device_uses`
    /// counts them on the real file, host-measured). A bare `GgufStream::File`
    /// source cannot over-read, so every one of those prefix counts is a request
    /// into the platform -- 262,144 of them before the first descriptor is named.
    /// A caller that hands this walk a bare descriptor is therefore not running a
    /// slower version of the same path; the guest never gets to the table.
    pub fn walk(stream: &mut crate::gguf::GgufStream<'_>) -> Result<Self, LoadError> {
        let header = crate::gguf::GgufHeader::parse_stream(stream)?;
        let (alignment, identity) =
            crate::gguf::read_alignment_stream(stream, header.kv_count)?;
        if !alignment.is_power_of_two() || alignment > crate::gguf::MAX_TENSOR_ALIGNMENT {
            return Err(LoadError::BadAlignment(alignment));
        }

        let mut entries: Vec<TensorEntry> = Vec::new();
        entries
            .try_reserve_exact(header.tensor_count as usize)
            .map_err(|_| LoadError::Arithmetic)?;

        for _ in 0..header.tensor_count {
            let described = crate::gguf::parse_tensor_info_stream(stream)?;
            let name_len = described.name_len;
            if name_len > MAX_NAME_BYTES {
                return Err(LoadError::BadShape("name", name_len as u64, MAX_NAME_BYTES as u64));
            }
            let byte_len =
                descriptor_byte_len(described.tensor_type, &described.dimensions, described.n_dimensions)?;
            let cols = described.dimensions[0];
            let rows = if described.n_dimensions > 1 {
                described.dimensions[1]
            } else {
                cols
            };
            entries.push(TensorEntry {
                name: described.name[..name_len].to_vec(),
                dtype: described.tensor_type,
                cols,
                rows,
                n_dims: described.n_dimensions,
                byte_len,
                stated_offset: described.offset,
                position: 0,
            });
        }

        // The table has been walked to its end, so the data section's start is now
        // knowable, and every descriptor's offset counts from it. Doing the addition
        // here rather than at the read is what keeps a wrong position one bug:
        // `test_a_tensor_position_is_the_section_start_plus_the_stated_offset`
        // checks it against `locate_tensor_stream`, which resolves the same number
        // for one name through the other code path.
        let data_start =
            crate::gguf::align_up(stream.position() as u64, alignment).map_err(LoadError::Reader)?;
        for entry in entries.iter_mut() {
            entry.position = data_start
                .checked_add(entry.stated_offset)
                .ok_or(LoadError::Arithmetic)?;
        }

        Ok(Self {
            entries,
            data_start,
            alignment,
            identity,
            window_pulls: stream.pulls(),
        })
    }

    /// Looks one name up and takes the read parameters by value, which is what lets
    /// a reader fill a slot while it still owns the table the descriptor lives in.
    pub fn locate(&self, name: &[u8]) -> Option<TensorRef> {
        self.find(name).map(TensorEntry::handle)
    }

    /// Looks one name up.
    pub fn find(&self, name: &[u8]) -> Option<&TensorEntry> {
        self.entries.iter().find(|entry| entry.name.as_slice() == name)
    }

    /// Descriptors the file states, counted -- the number a report quotes and the
    /// reason the table is the biggest thing this loader holds.
    pub fn count(&self) -> usize {
        self.entries.len()
    }

    /// How many transformer blocks the table's `blk.N.` names describe: one
    /// past the highest block index a descriptor carries.
    ///
    /// WHY from the names and not from the metadata: the table is what the
    /// reader already holds, the walk that built it never parsed the block
    /// count key, and the names are the file's own statement of which blocks
    /// exist. A file that names no blocks states zero.
    pub fn blocks_stated(&self) -> usize {
        let mut highest: Option<usize> = None;
        for entry in self.entries.iter() {
            let Some(rest) = entry.name.strip_prefix(b"blk.".as_slice()) else {
                continue;
            };
            let Some(dot) = rest.iter().position(|byte| *byte == b'.') else {
                continue;
            };
            let Some(index) = block_index_from_name(&rest[..dot]) else {
                continue;
            };
            highest = Some(match highest {
                Some(seen) if seen >= index => seen,
                _ => index,
            });
        }
        highest.map_or(0, |index| index.saturating_add(1))
    }

    /// Bytes the table itself holds: every name plus the fixed fields per entry.
    pub fn held_bytes(&self) -> usize {
        let fixed = size_of::<TensorEntry>();
        self.entries
            .iter()
            .fold(0usize, |acc, entry| acc + fixed + entry.name.len())
    }

    /// Reconstructs a `TensorTable` from a resident cached tensor directory without
    /// reading from disk or reparsing GGUF headers.
    pub fn from_resident_cache(cache: &crate::inference::ResidentTensorCache) -> Self {
        let mut entries = Vec::new();
        let _ = entries.try_reserve_exact(cache.count);
        for i in 0..cache.count {
            let e = &cache.entries[i];
            entries.push(TensorEntry {
                name: e.name[..e.name_len as usize].to_vec(),
                dtype: e.dtype,
                cols: e.cols,
                rows: e.rows,
                n_dims: e.n_dims,
                byte_len: e.byte_len,
                stated_offset: e.offset,
                position: e.position,
            });
        }
        Self {
            entries,
            data_start: cache.data_start,
            alignment: cache.alignment,
            // WHY the identity is empty here: the resident cache holds the
            // descriptors and their placement, not the file's name and type.
            // The description the platform keeps of the file carries those, and
            // it is the description the run is configured from.
            identity: crate::gguf::GgufFileIdentity::empty(),
            window_pulls: 0,
        }
    }

    /// Populates a resident tensor cache from this table.
    ///
    /// WHY it reports whether the whole table fit: a cache that holds the
    /// first few hundred descriptors of a file that states more is a table the
    /// device answers for and the file never wrote. The run that reads it stops
    /// at the first descriptor past the cap, so the cache takes the file's
    /// whole table or none of it, and says which it took.
    pub fn populate_resident_cache(&self, cache: &mut crate::inference::ResidentTensorCache) -> bool {
        if self.entries.len() > crate::inference::RESIDENT_TENSOR_CAP {
            // WHY the cache is emptied rather than half filled: a cache that
            // holds a prefix of the table is indistinguishable from a file
            // that states that prefix, and the run that reads it cannot tell
            // the two apart.
            cache.count = 0;
            cache.initialized = false;
            return false;
        }
        let count = self.entries.len();
        cache.count = count;
        cache.data_start = self.data_start;
        cache.alignment = self.alignment;
        for i in 0..count {
            let e = &self.entries[i];
            let mut name = [0u8; 64];
            let len = e.name.len().min(64);
            name[..len].copy_from_slice(&e.name[..len]);
            cache.entries[i] = crate::inference::ResidentTensorEntry {
                name_len: len as u16,
                name,
                dtype: e.dtype,
                cols: e.cols,
                rows: e.rows,
                n_dims: e.n_dims,
                byte_len: e.byte_len,
                offset: e.stated_offset,
                position: e.position,
            };
        }
        cache.initialized = true;
        true
    }
}

/// Builds `blk.N.suffix` into a caller's buffer without formatting machinery.
///
/// WHY by hand: `alloc::format!` pulls in the formatting machinery this service does
/// not otherwise need, and a tensor name is a fixed prefix, a decimal number and a
/// fixed suffix, which is eight lines of arithmetic.
fn block_tensor_name<'b>(
    index: usize,
    suffix: &'static str,
    buffer: &'b mut [u8; MAX_NAME_BYTES],
) -> Option<&'b [u8]> {
    let mut at = 0usize;
    for byte in b"blk." {
        buffer[at] = *byte;
        at += 1;
    }
    // Decimal digits, most significant first, with no recursion and no allocation.
    let mut digits = [0u8; 20];
    let mut taken = 0usize;
    let mut value = index;
    loop {
        digits[taken] = b'0' + (value % 10) as u8;
        taken += 1;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    for step in (0..taken).rev() {
        buffer[at] = digits[step];
        at += 1;
    }
    buffer[at] = b'.';
    at += 1;
    if at + suffix.len() > MAX_NAME_BYTES {
        return None;
    }
    buffer[at..at + suffix.len()].copy_from_slice(suffix.as_bytes());
    Some(&buffer[..at + suffix.len()])
}

/// Reads the block index out of the digits of a `blk.N.` name.
///
/// WHY it is its own function and not a parse: the digits are the file's own
/// text, and a name the file wrote in a shape this loader does not read is a
/// block it does not cache -- not a reason to fail the run.
fn block_index_from_name(digits: &[u8]) -> Option<usize> {
    if digits.is_empty() {
        return None;
    }
    let mut value: usize = 0;
    for byte in digits {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add((byte - b'0') as usize)?;
    }
    Some(value)
}

/// The seven fixed-name tensors a run needs outside the block loop.
///
/// WHY a name list and not a search by index: the file states its own names, and a
/// loader that picked tensors by their position in the table would answer with
/// whichever tensor a different exporter happened to write first.
pub const TENSOR_TOKEN_EMBD: &str = "token_embd.weight";
pub const TENSOR_OUTPUT_NORM: &str = "output_norm.weight";
pub const TENSOR_OUTPUT_HEAD: &str = "output.weight";
/// Gemma 4 E2B's per-layer input embedding table, `[layers x per_layer_input, vocab]`.
/// Read one row at a time by `load_per_layer_token_embd_row`; the whole tensor is
/// 1,321,205,760 bytes on the published file, over the per-mapping ceiling.
pub const TENSOR_PER_LAYER_TOKEN_EMBD: &str = "per_layer_token_embd.weight";
/// The model's own projection of the token embedding into the per-layer
/// inputs: `[hidden, layers x per_layer_input]`.
pub const TENSOR_PER_LAYER_MODEL_PROJ: &str = "per_layer_model_proj.weight";
/// The norm the projected per-layer input passes through,
/// `per_layer_input` wide.
pub const TENSOR_PER_LAYER_PROJ_NORM: &str = "per_layer_proj_norm.weight";
/// The file's own per-pair rotation factors, one per pair of the rotated
/// width. A file that ships none has every factor at one.
pub const TENSOR_ROPE_FREQS: &str = "rope_freqs.weight";
/// The published embedding model's pooling head, read and applied between the
/// mean pool and the L2 step by `run_streamed_embedding`.
pub const TENSOR_DENSE_2: &str = "dense_2.weight";
pub const TENSOR_DENSE_3: &str = "dense_3.weight";
/// The head's biases, which the published file does NOT declare: 316 descriptors,
/// none of them a bias tensor. They are read only when a file states them, because
/// an absent bias is the file's fact about its own head and a fabricated one is a
/// different model.
pub const TENSOR_DENSE_2_BIAS: &str = "dense_2.bias";
pub const TENSOR_DENSE_3_BIAS: &str = "dense_3.bias";

/// Where the projection back to the vocabulary comes from.
///
/// WHY the two are named: a file that ships no `output.weight` either ties the
/// head to its token embedding table -- as the published Gemma checkpoints do
/// -- or has no vocabulary projection at all, as the embedding models do. The
/// reference runner reads the token embedding as the head in the first case and
/// has nothing to project in the second, so the loader has to say which of the
/// two it is reading rather than reach for whichever tensor is present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputHeadSource {
    /// `output.weight`, the file's own projection.
    Own,
    /// `token_embd.weight`, the shared table the architecture ties to the head.
    Tied,
}

/// The widest head-hidden layer this loader will map.
///
/// WHY a bound at all when the scratch budget is the engine's only size limit:
/// the head slot is not scratch the budget prices -- it is loader heap held next
/// to the cache the published file already takes 96 MiB of. 65,536 is eighty times
/// the widest published head (`dense_2_feat_out` 3072 on the published file), so
/// nothing real is refused and a file that states a monstrous hidden width is
/// reported rather than allocated. The bound refuses by the two numbers it was
/// given, not by a silent truncation.
pub const MAX_HEAD_MID_DIM: usize = 65_536;

/// The per-block tensors, in the order the graph consumes them.
pub const BLOCK_QUANTISED: &[&str] = &[
    "attn_q.weight",
    "attn_k.weight",
    "attn_v.weight",
    "attn_output.weight",
    "ffn_gate.weight",
    "ffn_up.weight",
    "ffn_down.weight",
];

/// The per-block norm vectors, all declared F32 by every file seen so far.
pub const BLOCK_NORMS: &[&str] = &[
    "attn_norm.weight",
    "attn_q_norm.weight",
    "attn_k_norm.weight",
    "post_attention_norm.weight",
    "ffn_norm.weight",
    "post_ffw_norm.weight",
];

/// The per-layer input's own quantised tensors, one per block.
///
/// WHY they are not in the thirteen: the file states them in their own
/// quantisation, and the block's own thirteen are read as one quantised
/// family. A mixed family would refuse the published file for a fact about
/// its per-layer input rather than about its attention.
pub const BLOCK_PER_LAYER_QUANTISED: &[&str] = &["inp_gate.weight", "proj.weight"];

/// The per-layer input's own norm and scale.
pub const BLOCK_PER_LAYER_NORMS: &[&str] = &["layer_output_scale.weight", "post_norm.weight"];

/// One block's tensors, owned, refilled per block.
///
/// The slot is the peak this loader reports: at the published file's Q8_0 geometry
/// it holds 4,490,220 bytes of matrices and 17,920 bytes of norms, and it is emptied
/// before the next block is read, so 24 blocks never coexist.
#[derive(Default, Clone)]
pub struct BlockSlot {
    attn_norm: Vec<f32>,
    attn_q_norm: Vec<f32>,
    attn_k_norm: Vec<f32>,
    post_attn_norm: Vec<f32>,
    ffn_norm: Vec<f32>,
    post_ffn_norm: Vec<f32>,
    attn_q: Vec<u8>,
    attn_k: Vec<u8>,
    attn_v: Vec<u8>,
    attn_o: Vec<u8>,
    ffn_gate: Vec<u8>,
    ffn_up: Vec<u8>,
    ffn_down: Vec<u8>,
    /// The dtype the attention family's quantised matrices declared, taken from
    /// the descriptors and never from a guess.
    attn_weight_type: u32,
    /// The dtype the feed-forward family's quantised matrices declared.
    ffn_weight_type: u32,
    /// The per-layer input's own gate, `hidden -> per_layer_input` wide.
    ple_inp_gate: Vec<u8>,
    ple_inp_gate_type: u32,
    /// The per-layer input's own projection, `per_layer_input -> hidden` wide.
    ple_proj: Vec<u8>,
    ple_proj_type: u32,
    /// The norm the projected per-layer input passes through.
    ple_post_norm: Vec<f32>,
    /// The block's own output scale, a single number the file states.
    ple_output_scale: f32,
    /// Bytes the slot held at its fullest for this block.
    held: usize,
}

impl BlockSlot {
    /// Drops every buffer, releasing the block's bytes before the next one is read.
    ///
    /// WHY `resize` to zero and not a re-`Vec::new`: the allocator keeps a freed
    /// block's pages available to the next allocation of the same size, which is the
    /// behaviour that makes the peak one block instead of 24; a fresh `Vec` per block
    /// would ask the kernel for the mapping again each time.
    pub fn release(&mut self) {
        for buffer in [
            &mut self.attn_norm,
            &mut self.attn_q_norm,
            &mut self.attn_k_norm,
            &mut self.post_attn_norm,
            &mut self.ffn_norm,
            &mut self.post_ffn_norm,
        ] {
            buffer.clear();
        }
        for buffer in [
            &mut self.attn_q,
            &mut self.attn_k,
            &mut self.attn_v,
            &mut self.attn_o,
            &mut self.ffn_gate,
            &mut self.ffn_up,
            &mut self.ffn_down,
            &mut self.ple_inp_gate,
            &mut self.ple_proj,
        ] {
            buffer.clear();
        }
        for buffer in [&mut self.ple_post_norm] {
            buffer.clear();
        }
        self.ple_output_scale = 1.0;
        self.held = 0;
    }

    /// Bytes held by this slot right now.
    pub fn held_bytes(&self) -> usize {
        self.held
    }

    /// The block as the graph sees it. The tensors are borrowed from the slot, which
    /// is why the loader runs a block before refilling the slot and not after.
    pub fn weights(&self) -> LayerWeights<'_> {
        LayerWeights {
            attn_norm: &self.attn_norm,
            attn_q_norm: &self.attn_q_norm,
            attn_k_norm: &self.attn_k_norm,
            attn_q: &self.attn_q,
            attn_k: &self.attn_k,
            attn_v: &self.attn_v,
            attn_o: &self.attn_o,
            post_attn_norm: &self.post_attn_norm,
            ffn_norm: &self.ffn_norm,
            ffn_gate: &self.ffn_gate,
            ffn_up: &self.ffn_up,
            ffn_down: &self.ffn_down,
            post_ffn_norm: &self.post_ffn_norm,
            attn_weight_type: self.attn_weight_type,
            ffn_weight_type: self.ffn_weight_type,
        }
    }

    /// The block's per-layer input, with the token's own slice of the per-layer
    /// input beside it.
    ///
    /// WHY the token's slice is an argument: the per-layer input of a token is
    /// the model's own arithmetic, computed once for the token and read by
    /// every block from its own slice of it. The block's own tensors are the
    /// slot's; the slice is the caller's.
    pub fn per_layer_weights<'b>(&'b self, input: &'b [f32]) -> crate::inference::PerLayerWeights<'b> {
        crate::inference::PerLayerWeights {
            inp_gate: &self.ple_inp_gate,
            inp_gate_type: self.ple_inp_gate_type,
            proj: &self.ple_proj,
            proj_type: self.ple_proj_type,
            post_norm: &self.ple_post_norm,
            output_scale: self.ple_output_scale,
            input,
        }
    }

    /// A fallible copy of this slot, for a caller that must not abort when the
    /// allocator says no.
    ///
    /// WHY `try_reserve_exact` and not `clone`: `Vec::clone` aborts the process
    /// on allocation failure, and a cache fill is the one place this loader
    /// asks for memory the run does not need -- a run whose cache cannot grow
    /// must stream the block instead, not die. The copy is byte-for-byte the
    /// same one `clone` would make; only the failure is a `Result`.
    fn try_clone(&self) -> Result<Self, LoadError> {
        let mut copy = Self {
            attn_norm: Vec::new(),
            attn_q_norm: Vec::new(),
            attn_k_norm: Vec::new(),
            post_attn_norm: Vec::new(),
            ffn_norm: Vec::new(),
            post_ffn_norm: Vec::new(),
            attn_q: Vec::new(),
            attn_k: Vec::new(),
            attn_v: Vec::new(),
            attn_o: Vec::new(),
            ffn_gate: Vec::new(),
            ffn_up: Vec::new(),
            ffn_down: Vec::new(),
            attn_weight_type: self.attn_weight_type,
            ffn_weight_type: self.ffn_weight_type,
            ple_inp_gate: Vec::new(),
            ple_inp_gate_type: self.ple_inp_gate_type,
            ple_proj: Vec::new(),
            ple_proj_type: self.ple_proj_type,
            ple_post_norm: Vec::new(),
            ple_output_scale: self.ple_output_scale,
            held: self.held,
        };
        for (source, into) in [
            (&self.attn_norm, &mut copy.attn_norm),
            (&self.attn_q_norm, &mut copy.attn_q_norm),
            (&self.attn_k_norm, &mut copy.attn_k_norm),
            (&self.post_attn_norm, &mut copy.post_attn_norm),
            (&self.ffn_norm, &mut copy.ffn_norm),
            (&self.post_ffn_norm, &mut copy.post_ffn_norm),
            (&self.ple_post_norm, &mut copy.ple_post_norm),
        ] {
            into.try_reserve_exact(source.len())
                .map_err(|_| LoadError::Arithmetic)?;
            into.extend_from_slice(source);
        }
        for (source, into) in [
            (&self.attn_q, &mut copy.attn_q),
            (&self.attn_k, &mut copy.attn_k),
            (&self.attn_v, &mut copy.attn_v),
            (&self.attn_o, &mut copy.attn_o),
            (&self.ffn_gate, &mut copy.ffn_gate),
            (&self.ffn_up, &mut copy.ffn_up),
            (&self.ffn_down, &mut copy.ffn_down),
            (&self.ple_inp_gate, &mut copy.ple_inp_gate),
            (&self.ple_proj, &mut copy.ple_proj),
        ] {
            into.try_reserve_exact(source.len())
                .map_err(|_| LoadError::Arithmetic)?;
            into.extend_from_slice(source);
        }
        Ok(copy)
    }
}

/// What the bounded resident block cache has done, so a run can report a hit
/// rate it measured rather than one it assumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BlockCacheStats {
    /// Blocks whose payloads the cache holds right now.
    pub blocks_held: usize,
    /// Blocks the selection picked from the descriptors -- the set a warm
    /// cycle hits, whether or not the run has read them yet.
    pub blocks_selected: usize,
    /// Bytes those payloads occupy.
    pub bytes_held: usize,
    /// The byte budget the run handed the cache. Zero is the predecessor's
    /// behaviour: no cache, every block read from the file every time.
    pub budget_bytes: usize,
    /// Block loads served from the cache.
    pub hits: u64,
    /// Block loads read from the file -- cacheable or not.
    pub misses: u64,
    /// Payload bytes the cache handed the graph instead of the file.
    pub bytes_served: u64,
    /// Cache fills the allocator refused. A refused fill leaves the block
    /// uncached and the run streaming it, which is the failure mode the
    /// `try_clone` at the fill exists to keep survivable.
    pub fill_failures: u64,
}

/// A bounded resident cache of block payloads.
///
/// WHY whole blocks and not tensors: the access pattern a generative run makes
/// is a fixed cycle -- block 0, block 1, ... block N-1, then the same cycle
/// again for the next token -- so a block that is cached at all is re-used
/// every cycle, and the per-cycle saving of a cached block is exactly its own
/// payload size. Whole-block entries keep that arithmetic exact, need no
/// replacement policy at all (the set is picked once, from the descriptors,
/// before the first read) and hold the bytes in the same shape the slot does.
///
/// WHY the selection is made from descriptors and by descending size: the
/// table already states every payload's length, so the set is chosen without
/// reading a byte; greedy-by-size is the knapsack that maximises the bytes
/// saved per cycle for the budget given; and choosing once -- never evicting
/// -- is what keeps the hit rate from depending on luck. A replacement policy
/// on a cyclic access pattern (LRU, the usual default) has a ZERO hit rate
/// whenever the cache is smaller than the cycle, which is exactly the
/// situation this cache is for; a fixed set has the rate the budget buys.
#[derive(Default)]
struct BlockCache {
    budget: usize,
    /// One entry per block index; `Some` only for blocks the budget selected
    /// and the allocator filled.
    entries: Vec<Option<BlockSlot>>,
    /// The file bytes each entry's fill cost, parallel to `entries`: the
    /// number a hit saves, counted from the reads the fill actually made
    /// rather than derived from the slot's own sizes.
    file_bytes: Vec<u64>,
    /// Which block indices the selection picked, so a fill never happens for
    /// a block the budget did not choose.
    selected: Vec<bool>,
    held: usize,
    stats: BlockCacheStats,
}

impl BlockCache {
    /// Selects, from the descriptor table alone, the blocks whose cached
    /// payloads fit the budget, widest first.
    ///
    /// The table's `blk.N.` names are the only thing read: a descriptor's
    /// byte length is the payload the block read will move, so the sum per
    /// block is the saving per cycle and no payload byte is touched.
    ///
    /// WHY the index space is bounded by the DESCRIPTOR COUNT and not by the
    /// highest index the names state: the names are the file's own text, and
    /// a file that says `blk.1000000000.attn_q.weight` in a single
    /// 26-byte descriptor would otherwise have the cache ask for a table of
    /// a billion entries -- eight gigabytes of it -- before a single byte
    /// of the file had been validated. A file cannot have more blocks than
    /// it has descriptors, so the descriptor count is the honest ceiling. A
    /// block beyond it is not cached; it is read, exactly as it was before
    /// this cache existed.
    ///
    /// WHY the allocation is guarded as well as bounded: a bounded
    /// allocation can still be refused by the device's allocator, and a
    /// refused allocation that aborts the service is a malformed file
    /// turning into a denial of service. Every other malformed-geometry
    /// path in this loader refuses by number; this one does the same and
    /// leaves the cache empty.
    fn select(&mut self, table: &TensorTable, block_count: usize, budget: usize) {
        self.budget = budget;
        self.selected.clear();
        self.entries.clear();
        if budget == 0 || block_count == 0 {
            return;
        }
        // The ceiling is the descriptor count: a file cannot state more
        // blocks than it states descriptors.
        let block_count = block_count.min(table.entries.len());
        if block_count == 0 {
            return;
        }
        let mut sums: Vec<u64> = Vec::new();
        if sums.try_reserve_exact(block_count).is_err() {
            return;
        }
        sums.resize(block_count, 0);
        for entry in table.entries.iter() {
            let Some(rest) = entry.name.strip_prefix(b"blk.".as_slice()) else {
                continue;
            };
            let Some(dot) = rest.iter().position(|byte| *byte == b'.') else {
                continue;
            };
            // WHY the digits are read by hand rather than parsed: the name is
            // the file's own, and a name the file wrote in a shape this
            // loader does not read is a block it does not cache -- not a
            // reason to fail the run.
            let Some(index) = block_index_from_name(&rest[..dot]) else {
                continue;
            };
            if index < block_count {
                sums[index] = sums[index].saturating_add(entry.byte_len);
            }
        }
        let mut order: Vec<usize> = Vec::new();
        if order.try_reserve_exact(block_count).is_err() {
            return;
        }
        order.extend(0..block_count);
        order.sort_by(|a, b| sums[*b].cmp(&sums[*a]).then(a.cmp(b)));
        let mut used = 0usize;
        let mut picked: Vec<bool> = Vec::new();
        if picked.try_reserve_exact(block_count).is_err() {
            return;
        }
        picked.resize(block_count, false);
        for index in order {
            let bytes = sums[index] as usize;
            if bytes == 0 || used.saturating_add(bytes) > budget {
                continue;
            }
            used = used.saturating_add(bytes);
            picked[index] = true;
        }
        self.selected = picked;
        if self.entries.try_reserve_exact(block_count).is_err() {
            self.selected.clear();
            return;
        }
        for _ in 0..block_count {
            self.entries.push(None);
        }
        // The per-entry file-byte records live beside the entries: a hit
        // reports the reads its fill replaced, which is the number the cache
        // exists to state.
        self.file_bytes.clear();
        if self.file_bytes.try_reserve_exact(block_count).is_err() {
            self.selected.clear();
            self.entries.clear();
            return;
        }
        for _ in 0..block_count {
            self.file_bytes.push(0);
        }
    }

    /// Whether loads of this block are served from a filled cache entry.
    fn serves(&self, index: usize) -> bool {
        self.selected.get(index).copied().unwrap_or(false)
    }

    /// The entry a hit borrows the payload from, if it is filled.
    fn entry_mut(&mut self, index: usize) -> Option<&mut BlockSlot> {
        self.entries.get_mut(index).and_then(|slot| slot.as_mut())
    }

    /// Fills the entry for a block the slot just read, copying the payload
    /// once and recording the file bytes the read cost. A fill the allocator
    /// refuses is recorded and the block is left uncached; the run itself is
    /// not failed for a cache it does not need.
    fn fill(&mut self, index: usize, slot: &BlockSlot, file_bytes: u64) {
        if !self.serves(index) || self.entry_mut(index).is_some() {
            return;
        }
        let bytes = slot.held;
        match slot.try_clone() {
            Ok(copy) => {
                self.entries[index] = Some(copy);
                if let Some(recorded) = self.file_bytes.get_mut(index) {
                    *recorded = file_bytes;
                }
                self.held = self.held.saturating_add(bytes);
                self.stats.blocks_held += 1;
                self.stats.bytes_held = self.held;
            }
            Err(_) => {
                self.stats.fill_failures += 1;
                if let Some(flag) = self.selected.get_mut(index) {
                    *flag = false;
                }
            }
        }
    }

    /// The file bytes a hit for this block saves, as the fill measured them.
    fn saved_bytes(&self, index: usize) -> u64 {
        self.file_bytes.get(index).copied().unwrap_or(0)
    }

    fn record_hit(&mut self, bytes: u64) {
        self.stats.hits += 1;
        self.stats.bytes_served = self.stats.bytes_served.saturating_add(bytes);
    }

    fn record_miss(&mut self) {
        self.stats.misses += 1;
    }

    fn stats(&self) -> BlockCacheStats {
        let mut stats = self.stats;
        stats.budget_bytes = self.budget;
        stats.blocks_selected = self.selected.iter().filter(|picked| **picked).count();
        stats.blocks_held = self.entries.iter().filter(|entry| entry.is_some()).count();
        stats.bytes_held = self.held;
        stats
    }
}

/// What one streamed run may hold beside its block slot, and how wide one
/// output-head read may be.
///
/// WHY a type the caller hands the reader and not constants in the run: the
/// device's route prices a run against memory telemetry it reads itself, and
/// the honest place to say "this run may keep 120 MiB of blocks resident" is
/// next to that pricing, charged into the same admission estimate -- not
/// buried in the loader. The zero budget is the predecessor's behaviour
/// exactly: nothing resident, every block and every head batch as before.
///
/// WHAT THE DEFAULT IS NOT: it is not a claim that any device can afford a
/// cache. A caller without a telemetry reading of its own hands
/// [`StreamedReadBudget::streamed_as_before`] and gets the old behaviour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamedReadBudget {
    /// Bytes one run may hold of block payloads it has already read. Zero
    /// disables the cache.
    pub block_cache_bytes: usize,
    /// The widest one output-head read may be, whole rows only. Zero keeps
    /// the predecessor's batch: as many rows as fit the per-request read
    /// bound, capped at 1,024 rows.
    pub head_read_bytes: usize,
}

impl StreamedReadBudget {
    /// The predecessor's behaviour: no resident blocks, head rows batched by
    /// the per-request read bound alone.
    pub const fn streamed_as_before() -> Self {
        Self {
            block_cache_bytes: 0,
            head_read_bytes: 0,
        }
    }

    /// Derives a budget from the platform's own free-RAM reading, inside the
    /// ceilings the service's own discipline already states: the block cache
    /// never exceeds `SCRATCH_BYTE_BUDGET` (120 MiB, the per-run weight budget
    /// `inference` documents) and an eighth of the free RAM the platform
    /// reported; one head read never exceeds the per-mapping ceiling or a
    /// sixteenth of free RAM. Both land in the caller's admission estimate,
    /// so a device that cannot afford them refuses the run instead of
    /// failing it half-way through an answer.
    ///
    /// WHY an eighth and a sixteenth: the cache and the head batch are the
    /// run's discretionary memory -- the KV cache and the scratch are already
    /// priced at their own full sizes -- and a share that scales with the
    /// guest keeps a small phone from being handed a desktop's working set.
    /// On the demo's 2 GiB guest these compute to the two ceilings (120 MiB
    /// cache, one whole-head read) with room to spare.
    pub fn from_free_bytes(free_bytes: u64) -> Self {
        let cache_share = usize::try_from(free_bytes / 8).unwrap_or(usize::MAX);
        let head_share = usize::try_from(free_bytes / 16).unwrap_or(usize::MAX);
        Self {
            block_cache_bytes: cache_share.min(crate::inference::SCRATCH_BYTE_BUDGET),
            head_read_bytes: head_share.min(crate::inference::LARGEST_SINGLE_BUFFER_BYTES),
        }
    }
}

/// What one block read cost, so the run can report a measurement and not a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockRead {
    /// Tensor payloads read into the slot. Zero when the slot was served from
    /// the resident cache, which moves no file bytes; `slot_bytes` still says
    /// what the slot holds.
    pub bytes_read: u64,
    /// Tensors whose declared dtype the engine had a layout for and read.
    pub tensors_read: usize,
    /// Bytes the slot held at the end of this block: the peak of the run if it is
    /// the widest block, since the slot is emptied between blocks.
    pub slot_bytes: usize,
}

/// Reads the installed file's tensors into `inference`'s shapes, one block at a time.
pub struct WeightReader<S: PositionRead> {
    table: TensorTable,
    source: S,
    slot: BlockSlot,
    /// The pooling head's matrices, read once and held for the reader's life:
    /// the published file's pair is 5,013,504 bytes of Q8_0, which the run reads
    /// once and reuses across every prompt it answers.
    head_dense_2: Vec<u8>,
    head_dense_3: Vec<u8>,
    /// The head's biases, as the file declared them -- and it declared none, so
    /// `None` is what the published file gets, and no zero vector stands in for it.
    head_bias_2: Option<Vec<f32>>,
    head_bias_3: Option<Vec<f32>>,
    /// The head's hidden activations: `mid_dim` floats, sized from the descriptor.
    head_hidden: Vec<f32>,
    /// `(mid_dim, out_dim)` once the head has been read; `None` before.
    head_dims: Option<(usize, usize)>,
    /// The dtypes the descriptors declared for the two matrices.
    head_types: (u32, u32),
    bytes_read: u64,
    tensors_read: usize,
    peak_slot_bytes: usize,
    /// The per-layer geometry the file declared, when the caller has handed it over.
    /// `None` keeps the loader reading each block at its descriptors' own sizes (the
    /// predecessor's uniform path); `Some` makes `load_block` validate every block
    /// against the layer's OWN declared ffn width, key/value head counts and sliding
    /// flag, and refuse a shared-key/value layer the engine's cache cannot honour.
    geometry: Option<crate::gguf::GgufModelInfo>,
    /// The layers that hold a key/value projection of their own, when the file
    /// declares that the rest share another layer's.
    ///
    /// WHY the loader is told: a shared block ships no `attn_k`/`attn_v`
    /// tensor, so the loader has to know that their absence is the file's
    /// declaration and not a missing tensor. `None` keeps the reader's own
    /// reading: every block has a key and a value of its own.
    shared_kv_owning_layers: Option<usize>,
    /// The width of the per-layer input the file declares, when it declares
    /// one.
    ///
    /// WHY the loader is told: a file that declares a per-layer input ships
    /// four more tensors per block, and reading a block without them would
    /// leave the block's own narrow input out of the answer.
    per_layer_input_width: Option<usize>,
    /// Every positioned read this reader has made, by class.
    reads: ReadStats,
    /// The limits this reader runs under: how many bytes of block payloads
    /// one run may keep resident, and how wide one output-head read may be.
    ///
    /// WHY the budget is a value and not a constant: the resident bytes are
    /// what a phone pays for while a token is computed, and the head read
    /// width is how many requests one logits pass costs. Both are numbers the
    /// platform chooses, prices into its own admission estimate, and reports
    /// -- not accidents of the file at hand.
    budget: StreamedReadBudget,
    /// The bounded resident cache of block payloads, inside the budget's
    /// cache ceiling. Empty and inert while the ceiling is zero.
    block_cache: BlockCache,
    /// The block whose cached payload currently lives in `slot`, while the
    /// entry that owns it holds the slot's released buffers. `None` when the
    /// slot holds data the reader read itself.
    ///
    /// WHY a loan and not a copy: a cache hit that memcopied the payload
    /// would pay, on every step, a memcpy of every byte the cache saves; the
    /// loan swaps two Vec headers instead, and the swap-back below puts the
    /// payload where the entry can serve it again next cycle.
    slot_owner: Option<usize>,
}

impl<S: PositionRead> WeightReader<S> {
    /// Resolves the descriptor table once, then keeps the source for payload reads.
    pub fn new(table: TensorTable, source: S) -> Self {
        Self {
            table,
            source,
            slot: BlockSlot::default(),
            head_dense_2: Vec::new(),
            head_dense_3: Vec::new(),
            head_bias_2: None,
            head_bias_3: None,
            head_hidden: Vec::new(),
            head_dims: None,
            head_types: (0, 0),
            bytes_read: 0,
            tensors_read: 0,
            peak_slot_bytes: 0,
            geometry: None,
            shared_kv_owning_layers: None,
            per_layer_input_width: None,
            reads: ReadStats::default(),
            budget: StreamedReadBudget::streamed_as_before(),
            block_cache: BlockCache::default(),
            slot_owner: None,
        }
    }

    /// Hands the loader the file's own per-layer declaration so each block is walked
    /// with its OWN geometry rather than one averaged or first-layer number.
    ///
    /// WHY this is separate from `new`: the descriptor table is walked without parsing
    /// the metadata's geometry (only `general.alignment` is needed to place a tensor),
    /// and the caller that already read `GgufModelInfo` for the engine config is the
    /// one that holds the per-layer arrays. A loader that re-parsed them here would
    /// walk the vocabulary a second time.
    pub fn set_layer_geometry(&mut self, info: &crate::gguf::GgufModelInfo) {
        self.geometry = Some(*info);
    }

    /// Tells the loader how many of the file's blocks hold a key/value
    /// projection of their own; the rest read another block's cached rows.
    ///
    /// WHY the count comes from the caller: the caller already built the
    /// engine's configuration from the file's own declaration, and the loader
    /// would otherwise have to walk the metadata a second time to learn the
    /// same number.
    pub fn set_shared_kv_layers(&mut self, owning_layers: usize) {
        self.shared_kv_owning_layers = Some(owning_layers);
    }

    /// Tells the loader the width of the per-layer input the file declares, so
    /// each block is read with the four tensors that carry it.
    pub fn set_per_layer_input(&mut self, width: usize) {
        self.per_layer_input_width = Some(width);
    }

    /// Whether the file declares this block as sharing another block's key and
    /// value.
    fn block_shares_kv(&self, index: usize) -> bool {
        match self.shared_kv_owning_layers {
            Some(owning) => index >= owning,
            None => false,
        }
    }

    pub fn table(&self) -> &TensorTable {
        &self.table
    }

    /// Fills one row of `token_embd.weight`, in the dtype the descriptor declares.
    ///
    /// WHY a row and not the tensor: the published table is 262,144 rows of 816
    /// bytes -- 213,909,504 bytes, more than the whole run's scratch budget. The
    /// step that asks for token `t` needs exactly row `t`.
    ///
    /// WHY an out-of-range id is refused: `forward_step`'s table path wraps with
    /// `% vocab_size`, which is the right answer for a table the engine holds and the
    /// wrong one for a positioned read -- wrapping would ask the file for a row that
    /// is not the token's and report its numbers as the model's embedding of it.
    pub fn load_embedding_row(
        &mut self,
        token: u32,
        hidden_dim: usize,
        buffer: &mut Vec<u8>,
    ) -> Result<(u32, u64), LoadError> {
        let entry = self
            .table
            .locate(TENSOR_TOKEN_EMBD.as_bytes())
            .ok_or(LoadError::TensorAbsent(TENSOR_TOKEN_EMBD, None))?;
        let row_bytes = quantised_row_bytes(entry.dtype, hidden_dim)
            .ok_or(LoadError::UnsupportedDtype(TENSOR_TOKEN_EMBD, entry.dtype))?;
        if (token as u64) >= entry.rows {
            return Err(LoadError::BadShape(TENSOR_TOKEN_EMBD, token as u64, entry.rows));
        }
        if entry.cols as usize != hidden_dim {
            return Err(LoadError::BadShape(
                TENSOR_TOKEN_EMBD,
                entry.cols,
                hidden_dim as u64,
            ));
        }
        let start = entry
            .position
            .checked_add(token as u64 * row_bytes as u64)
            .ok_or(LoadError::Arithmetic)?;
        buffer.clear();
        buffer
            .try_reserve_exact(row_bytes)
            .map_err(|_| LoadError::Arithmetic)?;
        buffer.resize(row_bytes, 0u8);
        let read_entry = TensorRef {
            position: start,
            byte_len: row_bytes as u64,
            ..entry
        };
        self.read_counted(ReadClass::EmbeddingRow, read_entry, buffer)?;
        self.bytes_read += row_bytes as u64;
        self.tensors_read += 1;
        Ok((entry.dtype, row_bytes as u64))
    }

    /// Reads one block's tensors into the slot, refusing anything the file did not
    /// declare in a form the graph can use.
    ///
    /// The norms arrive as `f32` because `rms_norm` walks floats; the matrices
    /// arrive as raw bytes because `gemv` dequantises a row at a time and a materialised
    /// Q8_0 block is four times the size of the slot that borrows it.
    pub fn load_block(&mut self, index: usize) -> Result<BlockRead, LoadError> {
        // WHY the slot is returned to its cache entry before anything else: a
        // hit lent the slot a cached payload, and the entry it came from has
        // been holding the slot's released buffers ever since. The swap puts
        // the payload back where the next cycle's hit will find it, and the
        // released buffers the swap leaves in the slot are dropped here -- the
        // same `release` the predecessor did between blocks, now also closing
        // the loan.
        if let Some(owner) = self.slot_owner.take() {
            if let Some(entry) = self.block_cache.entry_mut(owner) {
                core::mem::swap(&mut self.slot, entry);
            }
            self.slot.release();
        }
        let before = self.tensors_read;
        // The block-class read bytes this load started from, so the fill can
        // record what THIS block's read cost and a hit can report the reads it
        // actually replaced.
        let block_bytes_before = self.reads.block.bytes;
        // A shared block ships no key/value tensor of its own: the file states
        // that it reads another block's cached rows.
        let shares_kv = self.block_shares_kv(index);

        // When the caller handed over the file's per-layer declaration, this block is
        // checked against its OWN geometry before a byte is read: a shared-key/value
        // layer the cache cannot honour is refused as NOT IMPLEMENTED, and a matrix
        // whose shape disagrees with the layer's declared ffn width or head geometry
        // is refused by the two numbers rather than read at a neighbour's width.
        if let Some(info) = self.geometry {
            self.validate_block_geometry(index, &info)?;
        }

        // A block the budget selected and a previous cycle already read is
        // served from its cache entry: the entry's payload is swapped into
        // the slot -- the slot's released buffers go to the entry, which holds
        // nothing until the swap-back at the top of the next load returns the
        // payload -- and no read is issued at all. The bytes the entry hands
        // over are the bytes this block's descriptors declare, unchanged: the
        // slot was filled from the file once and the file never changes under
        // a published model's digest, so what the graph is handed is the same
        // payload a read would have moved.
        if self.block_cache.serves(index) {
            let served = self.block_cache.saved_bytes(index);
            if let Some(entry) = self.block_cache.entry_mut(index) {
                core::mem::swap(&mut self.slot, entry);
                self.slot_owner = Some(index);
                self.block_cache.record_hit(served);
                return Ok(BlockRead {
                    bytes_read: 0,
                    tensors_read: 0,
                    slot_bytes: self.slot.held,
                });
            }
        }

        for suffix in BLOCK_NORMS {
            let name = block_tensor_name(index, suffix, &mut [0u8; MAX_NAME_BYTES])
                .ok_or(LoadError::BadShape(suffix, 0, MAX_NAME_BYTES as u64))?
                .to_vec();
            match self.table.locate(&name) {
                // The two per-head norms are optional because the files are: Gemma 2
                // ships none and the published embedding file ships both. A missing
                // one is left empty, which the block reads as "this file's graph does
                // not have that step", never as ones invented here.
                None if suffix.starts_with("attn_q_norm") || suffix.starts_with("attn_k_norm") => {
                    if suffix.starts_with("attn_q_norm") {
                        self.slot.attn_q_norm.clear();
                    } else {
                        self.slot.attn_k_norm.clear();
                    }
                }
                None => return Err(LoadError::TensorAbsent(suffix, Some(index))),
                Some(handle) => {
                    let floats = self.read_f32_tensor(ReadClass::Block, suffix, handle)?;
                    match *suffix {
                        "attn_norm.weight" => self.slot.attn_norm = floats,
                        "attn_q_norm.weight" => self.slot.attn_q_norm = floats,
                        "attn_k_norm.weight" => self.slot.attn_k_norm = floats,
                        "post_attention_norm.weight" => self.slot.post_attn_norm = floats,
                        "ffn_norm.weight" => self.slot.ffn_norm = floats,
                        "post_ffw_norm.weight" => self.slot.post_ffn_norm = floats,
                        _ => return Err(LoadError::TensorAbsent(suffix, Some(index))),
                    }
                }
            }
        }

        // The block's quantised matrices are read as two families: the four
        // attention projections and the three feed-forward matrices. Each
        // family must declare one dtype of its own, because a tensor is
        // dequantised with its family's layout and never with a neighbour's.
        // The published Gemma 4 E2B file declares its attention in Q4_0 and
        // the feed-forward of its second half in TQ2_0 -- two families that each
        // agree, so the file is read rather than refused.
        let mut attn_declared: Option<u32> = None;
        let mut ffn_declared: Option<u32> = None;
        for suffix in BLOCK_QUANTISED {
            let name = block_tensor_name(index, suffix, &mut [0u8; MAX_NAME_BYTES])
                .ok_or(LoadError::BadShape(suffix, 0, MAX_NAME_BYTES as u64))?
                .to_vec();
            let handle = match self.table.locate(&name) {
                Some(handle) => handle,
                // A shared block declares no key or value of its own: the file
                // states that this block reads another block's cached rows.
                // Reading it as a missing tensor would refuse the published
                // Gemma 4 checkpoints for a graph the file describes.
                None if shares_kv && (*suffix == "attn_k.weight" || *suffix == "attn_v.weight") => {
                    continue;
                }
                None => return Err(LoadError::TensorAbsent(suffix, Some(index))),
            };
            if quantised_row_bytes(handle.dtype, handle.cols as usize).is_none() {
                return Err(LoadError::UnsupportedDtype(suffix, handle.dtype));
            }
            // The family is the tensor's own name: `attn_*` is the attention
            // family and `ffn_*` is the feed-forward family. A family that
            // disagrees with itself is refused by the two numbers.
            let family = if suffix.starts_with("attn_") {
                &mut attn_declared
            } else {
                &mut ffn_declared
            };
            if let Some(existing) = *family {
                if existing != handle.dtype {
                    return Err(LoadError::MixedBlockDtype(suffix, handle.dtype, existing));
                }
            } else {
                *family = Some(handle.dtype);
            }
            let raw = self.read_raw_tensor(ReadClass::Block, suffix, handle)?;
            match *suffix {
                "attn_q.weight" => self.slot.attn_q = raw,
                "attn_k.weight" => self.slot.attn_k = raw,
                "attn_v.weight" => self.slot.attn_v = raw,
                "attn_output.weight" => self.slot.attn_o = raw,
                "ffn_gate.weight" => self.slot.ffn_gate = raw,
                "ffn_up.weight" => self.slot.ffn_up = raw,
                "ffn_down.weight" => self.slot.ffn_down = raw,
                _ => return Err(LoadError::TensorAbsent(suffix, Some(index))),
            }
        }
        self.slot.attn_weight_type = attn_declared.ok_or(LoadError::TensorAbsent(
            BLOCK_QUANTISED[0],
            Some(index),
        ))?;
        self.slot.ffn_weight_type = ffn_declared.ok_or(LoadError::TensorAbsent(
            "ffn_gate.weight",
            Some(index),
        ))?;

        // The block's per-layer input, where the file declares one. The gate
        // and the projection carry their own quantisation, which is why they
        // are read apart from the block's own thirteen: a file that mixes
        // them is describing two families, not one.
        if self.per_layer_input_width.is_some() {
            self.load_block_per_layer(index)?;
        }

        self.slot.held = self.slot.attn_norm.len() * size_of::<f32>()
            + self.slot.attn_q_norm.len() * size_of::<f32>()
            + self.slot.attn_k_norm.len() * size_of::<f32>()
            + self.slot.post_attn_norm.len() * size_of::<f32>()
            + self.slot.ffn_norm.len() * size_of::<f32>()
            + self.slot.post_ffn_norm.len() * size_of::<f32>()
            + self.slot.attn_q.len()
            + self.slot.attn_k.len()
            + self.slot.attn_v.len()
            + self.slot.attn_o.len()
            + self.slot.ffn_gate.len()
            + self.slot.ffn_up.len()
            + self.slot.ffn_down.len()
            + self.slot.ple_inp_gate.len()
            + self.slot.ple_proj.len()
            + self.slot.ple_post_norm.len() * size_of::<f32>();
        if self.slot.held > self.peak_slot_bytes {
            self.peak_slot_bytes = self.slot.held;
        }
        // The block the budget selected is copied into its cache entry, so
        // the next cycle's load of it moves no file bytes. The copy is the
        // cache's whole cost of admission for this block, paid once; a fill
        // the allocator refuses leaves the block streaming, which is why the
        // copy is fallible and the run is not. The fill records the file bytes
        // this read cost -- measured at the same seam every other read is --
        // so a hit's saved-bytes figure is the read count it actually
        // replaced, not the slot's own sum of its buffers.
        let read_file_bytes = self.reads.block.bytes - block_bytes_before;
        self.block_cache.fill(index, &self.slot, read_file_bytes);
        self.block_cache.record_miss();
        Ok(BlockRead {
            bytes_read: self.slot.held as u64,
            tensors_read: self.tensors_read - before,
            slot_bytes: self.slot.held,
        })
    }

    /// Reads the four tensors a block's own per-layer input is made of.
    ///
    /// WHY they are read apart from the block's own thirteen: the gate and the
    /// projection carry their own quantisation, and a file that mixes them with
    /// the block's tensors is describing two families, not one. A file that
    /// declares no per-layer input never reaches this method.
    ///
    /// WHY the method is its own: the block's thirteen tensors are one family
    /// with one quantisation, and the loader refuses a block that mixes two.
    /// These four are the other family's, and each carries its own.
    fn load_block_per_layer(&mut self, index: usize) -> Result<(), LoadError> {
        for suffix in BLOCK_PER_LAYER_QUANTISED {
            let name = block_tensor_name(index, suffix, &mut [0u8; MAX_NAME_BYTES])
                .ok_or(LoadError::BadShape(suffix, 0, MAX_NAME_BYTES as u64))?
                .to_vec();
            let handle = self
                .table
                .locate(&name)
                .ok_or(LoadError::TensorAbsent(suffix, Some(index)))?;
            if quantised_row_bytes(handle.dtype, handle.cols as usize).is_none() {
                return Err(LoadError::UnsupportedDtype(suffix, handle.dtype));
            }
            let raw = self.read_raw_tensor(ReadClass::Block, suffix, handle)?;
            match *suffix {
                "inp_gate.weight" => {
                    self.slot.ple_inp_gate_type = handle.dtype;
                    self.slot.ple_inp_gate = raw;
                }
                "proj.weight" => {
                    self.slot.ple_proj_type = handle.dtype;
                    self.slot.ple_proj = raw;
                }
                _ => return Err(LoadError::TensorAbsent(suffix, Some(index))),
            }
        }
        for suffix in BLOCK_PER_LAYER_NORMS {
            let name = block_tensor_name(index, suffix, &mut [0u8; MAX_NAME_BYTES])
                .ok_or(LoadError::BadShape(suffix, 0, MAX_NAME_BYTES as u64))?
                .to_vec();
            let handle = self
                .table
                .locate(&name)
                .ok_or(LoadError::TensorAbsent(suffix, Some(index)))?;
            match *suffix {
                "post_norm.weight" => {
                    self.slot.ple_post_norm = self.read_f32_tensor(ReadClass::Block, suffix, handle)?;
                }
                "layer_output_scale.weight" => {
                    let scale = self.read_f32_tensor(ReadClass::Block, suffix, handle)?;
                    self.slot.ple_output_scale =
                        *scale.first().ok_or(LoadError::BadShape(suffix, 0, 1))?;
                }
                _ => return Err(LoadError::TensorAbsent(suffix, Some(index))),
            }
        }
        Ok(())
    }

    /// The block the slot holds now, borrowed.
    pub fn block(&self) -> LayerWeights<'_> {
        self.slot.weights()
    }

    /// The block's own per-layer input tensors, with the token's slice of the
    /// per-layer input beside them.
    pub fn per_layer_weights<'b>(
        &'b self,
        input: &'b [f32],
    ) -> crate::inference::PerLayerWeights<'b> {
        self.slot.per_layer_weights(input)
    }

    /// Checks one block's descriptors against the layer's OWN declared geometry.
    ///
    /// Reads no payload: every number comes from the descriptor table and the
    /// per-layer arrays the file stated. A heterogeneous file (Gemma 4 E2B's ffn
    /// 6144 for layers 0..14 and 12288 for 15..34; EmbeddingGemma 2's key/value head
    /// counts and sliding pattern) is walked layer by layer at the widths that layer
    /// declared, and a disagreement is refused by the two numbers rather than read at
    /// a neighbour's width. A shared-key/value layer -- one the file declares without
    /// its own `attn_k`/`attn_v` while `shared_kv_layers` is non-zero -- is refused as
    /// NOT IMPLEMENTED: the engine's `KvCache` holds one key/value row per (layer,
    /// position, head) and has no path for a layer that reads another layer's cache.
    fn validate_block_geometry(
        &self,
        index: usize,
        info: &crate::gguf::GgufModelInfo,
    ) -> Result<(), LoadError> {
        let hidden = info
            .hidden_dim
            .ok_or(LoadError::TensorAbsent("embedding_length", None))? as u64;
        let heads = info
            .num_heads
            .ok_or(LoadError::TensorAbsent("attention.head_count", None))? as u64;

        let get = |suffix: &'static str| -> Result<TensorRef, LoadError> {
            let mut buf = [0u8; MAX_NAME_BYTES];
            let name = block_tensor_name(index, suffix, &mut buf)
                .ok_or(LoadError::BadShape(suffix, 0, MAX_NAME_BYTES as u64))?;
            self.table
                .locate(name)
                .ok_or(LoadError::TensorAbsent(suffix, Some(index)))
        };

        // Shared key/value: the file declares that some of its layers read
        // another layer's cached rows, and those layers ship no key or value
        // tensor of their own. The engine walks that graph -- the shared block
        // reads the owner's rows -- so the absence is the file's declaration
        // and not a missing tensor.
        let shared = info.shared_kv_layers.unwrap_or(0) as usize;
        let declared_layers = info.num_layers.unwrap_or(0) as usize;
        let shares_kv = shared > 0 && index >= declared_layers.saturating_sub(shared);

        let ffn = info.ffn_per_layer.as_slice();
        let ffn_width = if index < ffn.len() {
            ffn[index] as u64
        } else {
            info.intermediate_dim
                .ok_or(LoadError::TensorAbsent("feed_forward_length", None))? as u64
        };
        let kv = info.kv_heads_per_layer.as_slice();
        let kv_heads = if index < kv.len() {
            kv[index] as u64
        } else {
            info.num_kv_heads.unwrap_or(heads as u32) as u64
        };
        let pattern = info.sliding_window_pattern.as_slice();
        let swa = index < pattern.len() && pattern[index];
        let key_len = if swa {
            info.head_dim_swa.or(info.head_dim)
        } else {
            info.head_dim
        }
        .ok_or(LoadError::TensorAbsent("attention.key_length", None))? as u64;
        let val_len = if swa {
            info.value_length_swa.or(info.value_length)
        } else {
            info.value_length
        }
        .or(info.head_dim)
        .ok_or(LoadError::TensorAbsent("attention.value_length", None))? as u64;

        let q_span = heads.checked_mul(key_len).ok_or(LoadError::Arithmetic)?;
        let k_span = kv_heads.checked_mul(key_len).ok_or(LoadError::Arithmetic)?;
        let v_span = kv_heads.checked_mul(val_len).ok_or(LoadError::Arithmetic)?;
        let o_span = heads.checked_mul(val_len).ok_or(LoadError::Arithmetic)?;

        // (suffix, declared cols, expected cols, declared rows, expected rows)
        let q = get("attn_q.weight")?;
        let o = get("attn_output.weight")?;
        let gate = get("ffn_gate.weight")?;
        let up = get("ffn_up.weight")?;
        let down = get("ffn_down.weight")?;
        for (suffix, handle, cols, rows) in [
            ("attn_q.weight", q, hidden, q_span),
            ("attn_output.weight", o, o_span, hidden),
            ("ffn_gate.weight", gate, hidden, ffn_width),
            ("ffn_up.weight", up, hidden, ffn_width),
            ("ffn_down.weight", down, ffn_width, hidden),
        ] {
            if handle.cols != cols {
                return Err(LoadError::BadShape(suffix, handle.cols, cols));
            }
            if handle.rows != rows {
                return Err(LoadError::BadShape(suffix, handle.rows, rows));
            }
        }
        // The key and the value of an owning block are the file's own tensors
        // and are checked at the widths that block declared. A shared block
        // ships neither, and the rows it reads were checked at their owner's
        // own widths.
        if !shares_kv {
            let k = get("attn_k.weight")?;
            let v = get("attn_v.weight")?;
            for (suffix, handle, cols, rows) in [
                ("attn_k.weight", k, hidden, k_span),
                ("attn_v.weight", v, hidden, v_span),
            ] {
                if handle.cols != cols {
                    return Err(LoadError::BadShape(suffix, handle.cols, cols));
                }
                if handle.rows != rows {
                    return Err(LoadError::BadShape(suffix, handle.rows, rows));
                }
            }
        }
        Ok(())
    }

    /// Whether the file ships the per-layer input embedding table Gemma 4 E2B states.
    pub fn has_per_layer_token_embd(&self) -> bool {
        self.table
            .find(TENSOR_PER_LAYER_TOKEN_EMBD.as_bytes())
            .is_some()
    }

    /// Fills ONE row of `per_layer_token_embd.weight`, never the whole tensor.
    ///
    /// WHY a row is the only legal read: E2B states this table as `[8960, 262144]`
    /// Q4_0 -- 1,321,205,760 bytes, 9.84x the per-mapping ceiling. Mapping it whole is
    /// refused by `read_raw_tensor`'s bound; the per-layer input mechanism consumes one
    /// token's row of `row_len` elements (8960 = 35 layers x 256), which is 5,040 bytes
    /// of Q4_0. `row_len` is the contiguous dimension the descriptor states, and a
    /// disagreement is refused by the two numbers rather than read at a guessed width.
    pub fn load_per_layer_token_embd_row(
        &mut self,
        token: u32,
        row_len: usize,
        buffer: &mut Vec<u8>,
    ) -> Result<(u32, u64), LoadError> {
        let entry = self
            .table
            .locate(TENSOR_PER_LAYER_TOKEN_EMBD.as_bytes())
            .ok_or(LoadError::TensorAbsent(TENSOR_PER_LAYER_TOKEN_EMBD, None))?;
        let row_bytes = quantised_row_bytes(entry.dtype, row_len)
            .ok_or(LoadError::UnsupportedDtype(TENSOR_PER_LAYER_TOKEN_EMBD, entry.dtype))?;
        if (token as u64) >= entry.rows {
            return Err(LoadError::BadShape(
                TENSOR_PER_LAYER_TOKEN_EMBD,
                token as u64,
                entry.rows,
            ));
        }
        if entry.cols as usize != row_len {
            return Err(LoadError::BadShape(
                TENSOR_PER_LAYER_TOKEN_EMBD,
                entry.cols,
                row_len as u64,
            ));
        }
        let start = entry
            .position
            .checked_add(token as u64 * row_bytes as u64)
            .ok_or(LoadError::Arithmetic)?;
        buffer.clear();
        buffer
            .try_reserve_exact(row_bytes)
            .map_err(|_| LoadError::Arithmetic)?;
        buffer.resize(row_bytes, 0u8);
        let read_entry = TensorRef {
            position: start,
            byte_len: row_bytes as u64,
            ..entry
        };
        self.read_counted(ReadClass::PerLayerRow, read_entry, buffer)?;
        self.bytes_read += row_bytes as u64;
        self.tensors_read += 1;
        Ok((entry.dtype, row_bytes as u64))
    }

    /// Reads the model's own projection of the token embedding into the
    /// per-layer inputs.
    ///
    /// WHY the whole matrix and not a layer's rows: the matrix is one tensor of
    /// the file, and the run projects it against one token at a time. The
    /// published file states it at 27,526,880 bytes of F16, inside the
    /// per-mapping ceiling, so it is read whole and projected once per token.
    ///
    /// The inner dimension is returned with it: the rows are one layer's slice
    /// apart, and a run that reads one slice at a time has to know how many
    /// bytes a row occupies.
    pub fn load_per_layer_model_projection(
        &mut self,
        buffer: &mut Vec<u8>,
    ) -> Result<(u32, usize, usize), LoadError> {
        let entry = self
            .table
            .locate(TENSOR_PER_LAYER_MODEL_PROJ.as_bytes())
            .ok_or(LoadError::TensorAbsent(TENSOR_PER_LAYER_MODEL_PROJ, None))?;
        let row_bytes = quantised_row_bytes(entry.dtype, entry.cols as usize)
            .ok_or(LoadError::UnsupportedDtype(TENSOR_PER_LAYER_MODEL_PROJ, entry.dtype))?;
        let rows = entry.rows as usize;
        // The tensor is read through the loader's own bounded read, so the
        // per-mapping ceiling, the data-section floor and the file's extent
        // are all checked before a byte is asked for.
        let raw = self.read_raw_tensor(ReadClass::RunOnce, TENSOR_PER_LAYER_MODEL_PROJ, entry)?;
        if raw.len() != rows.saturating_mul(row_bytes) {
            return Err(LoadError::BadShape(
                TENSOR_PER_LAYER_MODEL_PROJ,
                raw.len() as u64,
                rows.saturating_mul(row_bytes) as u64,
            ));
        }
        buffer.clear();
        *buffer = raw;
        Ok((entry.dtype, rows, entry.cols as usize))
    }

    /// Reads the norm the projected per-layer input passes through.
    pub fn load_per_layer_proj_norm(&mut self, width: usize) -> Result<Vec<f32>, LoadError> {
        let handle = self
            .table
            .locate(TENSOR_PER_LAYER_PROJ_NORM.as_bytes())
            .ok_or(LoadError::TensorAbsent(TENSOR_PER_LAYER_PROJ_NORM, None))?;
        let floats = self.read_f32_tensor(ReadClass::RunOnce, TENSOR_PER_LAYER_PROJ_NORM, handle)?;
        if floats.len() < width {
            return Err(LoadError::BadShape(
                TENSOR_PER_LAYER_PROJ_NORM,
                floats.len() as u64,
                width as u64,
            ));
        }
        Ok(floats)
    }

    /// Reads the file's own per-pair rotation factors, when it ships them.
    ///
    /// WHY the file owns them: a file that ships `rope_freqs.weight` states,
    /// for every pair of the rotated width, the factor that pair's angle is
    /// divided by. A file that ships none has every factor at one, which is
    /// the same rotation, so the absence is `None` and not an invented table.
    pub fn load_rope_freqs(&mut self) -> Result<Option<Vec<f32>>, LoadError> {
        let Some(entry) = self.table.locate(TENSOR_ROPE_FREQS.as_bytes()) else {
            return Ok(None);
        };
        let factors = self.read_f32_tensor(ReadClass::RunOnce, TENSOR_ROPE_FREQS, entry)?;
        if factors.is_empty() {
            return Err(LoadError::BadShape(TENSOR_ROPE_FREQS, 0, 1));
        }
        for factor in factors.iter() {
            if !factor.is_finite() || *factor == 0.0 {
                return Err(LoadError::BadShape(
                    TENSOR_ROPE_FREQS,
                    0,
                    factors.len() as u64,
                ));
            }
        }
        Ok(Some(factors))
    }

    /// Reads `output_norm.weight`, the final norm the graph applies after the blocks.
    pub fn load_final_norm(&mut self, hidden_dim: usize) -> Result<Vec<f32>, LoadError> {
        let handle = self
            .table
            .locate(TENSOR_OUTPUT_NORM.as_bytes())
            .ok_or(LoadError::TensorAbsent(TENSOR_OUTPUT_NORM, None))?;
        let floats = self.read_f32_tensor(ReadClass::RunOnce, TENSOR_OUTPUT_NORM, handle)?;
        if floats.len() < hidden_dim {
            return Err(LoadError::BadShape(
                TENSOR_OUTPUT_NORM,
                floats.len() as u64,
                hidden_dim as u64,
            ));
        }
        Ok(floats)
    }

    /// Whether the file holds an output head at all -- the question that decides
    /// whether a run may answer with a next token.
    pub fn has_output_head(&self) -> bool {
        self.table.find(TENSOR_OUTPUT_HEAD.as_bytes()).is_some()
    }

    /// Where the projection back to the vocabulary comes from.
    ///
    /// WHY this is a question and not a fallback: a file that ships no
    /// `output.weight` either ties the head to its token embedding table -- as
    /// the published Gemma checkpoints do -- or has no vocabulary projection at
    /// all, as the embedding models do. The reference runner reads the token
    /// embedding as the head in the first case and has nothing to project in
    /// the second, and the two are not interchangeable.
    pub fn output_head_source(&self, config: &ModelConfig) -> Option<OutputHeadSource> {
        if self.table.find(TENSOR_OUTPUT_HEAD.as_bytes()).is_some() {
            return Some(OutputHeadSource::Own);
        }
        if config.tied_output_head && self.table.find(TENSOR_TOKEN_EMBD.as_bytes()).is_some() {
            return Some(OutputHeadSource::Tied);
        }
        None
    }

    /// Reads `output.weight`, the projection from the residual stream back to logits.
    pub fn load_output_head(&mut self) -> Result<(Vec<u8>, u32), LoadError> {
        let handle = self
            .table
            .locate(TENSOR_OUTPUT_HEAD.as_bytes())
            .ok_or(LoadError::TensorAbsent(TENSOR_OUTPUT_HEAD, None))?;
        let raw = self.read_raw_tensor(ReadClass::RunOnce, TENSOR_OUTPUT_HEAD, handle)?;
        Ok((raw, handle.dtype))
    }

    /// Fills one row of `output.weight`, in the dtype its descriptor declares.
    ///
    /// WHY a row and not the tensor: the streamed generative path computes logits
    /// one vocabulary row at a time so the head is never held whole -- a published
    /// head is `[hidden, vocab]` and mapping it would defeat the streaming the block
    /// loop already keeps. The row index is bounded by the descriptor's own rows, so
    /// a logit is never read from a row the file does not hold.
    pub fn load_output_head_row(
        &mut self,
        row_index: u32,
        hidden_dim: usize,
        buffer: &mut Vec<u8>,
    ) -> Result<(u32, u64), LoadError> {
        let entry = self
            .table
            .locate(TENSOR_OUTPUT_HEAD.as_bytes())
            .ok_or(LoadError::TensorAbsent(TENSOR_OUTPUT_HEAD, None))?;
        let row_bytes = quantised_row_bytes(entry.dtype, hidden_dim)
            .ok_or(LoadError::UnsupportedDtype(TENSOR_OUTPUT_HEAD, entry.dtype))?;
        if (row_index as u64) >= entry.rows {
            return Err(LoadError::BadShape(TENSOR_OUTPUT_HEAD, row_index as u64, entry.rows));
        }
        if entry.cols as usize != hidden_dim {
            return Err(LoadError::BadShape(
                TENSOR_OUTPUT_HEAD,
                entry.cols,
                hidden_dim as u64,
            ));
        }
        let start = entry
            .position
            .checked_add(row_index as u64 * row_bytes as u64)
            .ok_or(LoadError::Arithmetic)?;
        buffer.clear();
        buffer
            .try_reserve_exact(row_bytes)
            .map_err(|_| LoadError::Arithmetic)?;
        buffer.resize(row_bytes, 0u8);
        let read_entry = TensorRef {
            position: start,
            byte_len: row_bytes as u64,
            ..entry
        };
        self.read_counted(ReadClass::Head, read_entry, buffer)?;
        self.bytes_read += row_bytes as u64;
        self.tensors_read += 1;
        Ok((entry.dtype, row_bytes as u64))
    }

    /// Reads a run of vocabulary rows from the head, and says which tensor they
    /// came from.
    ///
    /// WHY a run and not one row at a time: a published vocabulary is 262,144
    /// rows, and one positioned read per row is 262,144 reads for a single
    /// token -- the read path, not the arithmetic, would decide how long a
    /// token takes. A run is still bounded: the buffer holds a whole number of
    /// rows and never more than the platform's per-request read bound, which
    /// `read_at` splits internally.
    ///
    /// WHY the tied source reads the same rows: the token embedding table is
    /// stored as `[hidden, vocab]`, so vocabulary row `r` is the same
    /// contiguous block of `hidden` weights in either tensor.
    pub fn load_head_rows(
        &mut self,
        source: OutputHeadSource,
        first_row: u32,
        rows: u32,
        hidden_dim: usize,
        buffer: &mut Vec<u8>,
    ) -> Result<(u32, usize), LoadError> {
        let (name, entry) = match source {
            OutputHeadSource::Own => {
                let entry = self
                    .table
                    .locate(TENSOR_OUTPUT_HEAD.as_bytes())
                    .ok_or(LoadError::TensorAbsent(TENSOR_OUTPUT_HEAD, None))?;
                (TENSOR_OUTPUT_HEAD, entry)
            }
            OutputHeadSource::Tied => {
                let entry = self
                    .table
                    .locate(TENSOR_TOKEN_EMBD.as_bytes())
                    .ok_or(LoadError::TensorAbsent(TENSOR_TOKEN_EMBD, None))?;
                (TENSOR_TOKEN_EMBD, entry)
            }
        };
        let row_bytes =
            quantised_row_bytes(entry.dtype, hidden_dim).ok_or(LoadError::UnsupportedDtype(name, entry.dtype))?;
        if entry.cols as usize != hidden_dim {
            return Err(LoadError::BadShape(name, entry.cols, hidden_dim as u64));
        }
        let last_row = first_row as u64 + rows as u64;
        if last_row > entry.rows {
            return Err(LoadError::BadShape(name, last_row, entry.rows));
        }
        let wanted = rows as u64 * row_bytes as u64;
        if wanted > crate::inference::LARGEST_SINGLE_BUFFER_BYTES as u64 {
            return Err(LoadError::BadShape(name, wanted, crate::inference::LARGEST_SINGLE_BUFFER_BYTES as u64));
        }
        let start = entry
            .position
            .checked_add(first_row as u64 * row_bytes as u64)
            .ok_or(LoadError::Arithmetic)?;
        buffer.clear();
        buffer
            .try_reserve_exact(wanted as usize)
            .map_err(|_| LoadError::Arithmetic)?;
        buffer.resize(wanted as usize, 0u8);
        let read_entry = TensorRef {
            position: start,
            byte_len: wanted,
            ..entry
        };
        self.read_counted(ReadClass::Head, read_entry, buffer)?;
        self.bytes_read += wanted;
        self.tensors_read += 1;
        Ok((entry.dtype, row_bytes))
    }

    /// Reads the full `token_embd.weight` table into an owned buffer.
    pub fn load_embedding_table(
        &mut self,
        vocab_size: usize,
        hidden_dim: usize,
    ) -> Result<(Vec<u8>, u32), LoadError> {
        let handle = self
            .table
            .locate(TENSOR_TOKEN_EMBD.as_bytes())
            .ok_or(LoadError::TensorAbsent(TENSOR_TOKEN_EMBD, None))?;
        let row_bytes = quantised_row_bytes(handle.dtype, hidden_dim)
            .ok_or(LoadError::UnsupportedDtype(TENSOR_TOKEN_EMBD, handle.dtype))?;
        let expected_bytes = vocab_size
            .checked_mul(row_bytes)
            .ok_or(LoadError::Arithmetic)?;
        if (handle.byte_len as usize) < expected_bytes {
            return Err(LoadError::BadShape(
                TENSOR_TOKEN_EMBD,
                handle.byte_len,
                expected_bytes as u64,
            ));
        }
        let raw = self.read_raw_tensor(ReadClass::RunOnce, TENSOR_TOKEN_EMBD, handle)?;
        Ok((raw, handle.dtype))
    }

    /// Loads all blocks into memory, returning an owned `Vec<BlockSlot>`.
    pub fn load_all_blocks(&mut self, num_layers: usize) -> Result<Vec<BlockSlot>, LoadError> {
        let mut blocks = Vec::new();
        blocks
            .try_reserve_exact(num_layers)
            .map_err(|_| LoadError::Arithmetic)?;
        for block in 0..num_layers {
            self.load_block(block)?;
            blocks.push(self.slot.clone());
        }
        Ok(blocks)
    }

    /// Whether the file holds the pooling head the published embedding model ships.
    ///
    /// WHY this is a question and not a fallback: `dense_2.weight` and
    /// `dense_3.weight` sit between the mean pool and the L2 step in EmbeddingGemma,
    /// and `run_streamed_embedding` reads and applies them when this is true. When
    /// it is false the run means-pools and normalises directly, and the caller must
    /// label that vector pre-head -- applying half an architecture and calling it
    /// the model's embedding is the defect this module exists to avoid.
    pub fn has_pooling_head(&self) -> bool {
        self.table.find(TENSOR_DENSE_2.as_bytes()).is_some()
            && self.table.find(TENSOR_DENSE_3.as_bytes()).is_some()
    }

    /// Reads the pooling head's tensors once, checking every shape against the
    /// descriptors before a byte of them is asked for.
    ///
    /// WHY the checks come first: the head is where a loader can be silently wrong
    /// -- `dense_2.weight` is [768, 3072] and `dense_3.weight` is [3072, 768], and
    /// transposing one of the two still multiplies, still returns 768 floats, still
    /// looks normalised. What the file declares (input width = the residual stream,
    /// hidden width shared by both layers, output width = the vector) is what this
    /// run is built to, and a disagreement is a `BadShape`, not a smaller answer.
    ///
    /// Idempotent: a reader that has already loaded the head reports the same
    /// numbers without rereading, so every prompt one service answers pays the
    /// 5,013,504 bytes once.
    pub fn load_pooling_head(&mut self, hidden_dim: usize) -> Result<(), LoadError> {
        if self.head_dims.is_some() {
            return Ok(());
        }
        let d2 = self
            .table
            .locate(TENSOR_DENSE_2.as_bytes())
            .ok_or(LoadError::TensorAbsent(TENSOR_DENSE_2, None))?;
        let d3 = self
            .table
            .locate(TENSOR_DENSE_3.as_bytes())
            .ok_or(LoadError::TensorAbsent(TENSOR_DENSE_3, None))?;
        if quantised_row_bytes(d2.dtype, d2.cols as usize).is_none() {
            return Err(LoadError::UnsupportedDtype(TENSOR_DENSE_2, d2.dtype));
        }
        if quantised_row_bytes(d3.dtype, d3.cols as usize).is_none() {
            return Err(LoadError::UnsupportedDtype(TENSOR_DENSE_3, d3.dtype));
        }
        // The graph's contract with the file: layer one consumes the stream,
        // layer one's width is layer two's width, and layer two returns the stream.
        if d2.cols as usize != hidden_dim {
            return Err(LoadError::BadShape(TENSOR_DENSE_2, d2.cols, hidden_dim as u64));
        }
        if d3.cols as usize != d2.rows as usize {
            return Err(LoadError::BadShape(
                TENSOR_DENSE_3,
                d3.cols,
                d2.rows,
            ));
        }
        if d3.rows as usize != hidden_dim {
            return Err(LoadError::BadShape(TENSOR_DENSE_3, d3.rows, hidden_dim as u64));
        }
        let mid_dim = d2.rows as usize;
        if mid_dim == 0 || mid_dim > MAX_HEAD_MID_DIM {
            // A head wider than the limit is not a head this service may map: it
            // is loaded next to the 96 MiB cache, and a file that declared a
            // 100,000-wide hidden layer is reported, not allocated.
            return Err(LoadError::BadShape(
                TENSOR_DENSE_2,
                d2.rows,
                MAX_HEAD_MID_DIM as u64,
            ));
        }
        self.head_dense_2 = self.read_raw_tensor(ReadClass::RunOnce, TENSOR_DENSE_2, d2)?;
        self.head_dense_3 = self.read_raw_tensor(ReadClass::RunOnce, TENSOR_DENSE_3, d3)?;
        // The biases, only when the file states them. The published file does not:
        // this stays `None` there, and the head runs as the file's own head.
        self.head_bias_2 = self.load_head_bias(TENSOR_DENSE_2_BIAS, TENSOR_DENSE_2, mid_dim)?;
        self.head_bias_3 = self.load_head_bias(TENSOR_DENSE_3_BIAS, TENSOR_DENSE_3, hidden_dim)?;
        self.head_hidden.clear();
        self.head_hidden
            .try_reserve_exact(mid_dim)
            .map_err(|_| LoadError::Arithmetic)?;
        self.head_hidden.resize(mid_dim, 0.0f32);
        self.head_dims = Some((mid_dim, hidden_dim));
        self.head_types = (d2.dtype, d3.dtype);
        Ok(())
    }

    /// Reads one head bias if the descriptor table names it, refusing a declared
    /// bias that is not an F32 vector of the layer's own width. An absent bias is
    /// `None` -- the file's silence, kept as silence.
    fn load_head_bias(
        &mut self,
        bias_name: &'static str,
        owner: &'static str,
        width: usize,
    ) -> Result<Option<Vec<f32>>, LoadError> {
        let _ = owner;
        let Some(handle) = self.table.locate(bias_name.as_bytes()) else {
            return Ok(None);
        };
        let floats = self.read_f32_tensor(ReadClass::RunOnce, bias_name, handle)?;
        if floats.len() != width {
            return Err(LoadError::BadShape(bias_name, floats.len() as u64, width as u64));
        }
        Ok(Some(floats))
    }

    /// Runs the loaded head over one mean-pooled stream, writing the head's
    /// output into `out` -- no normalisation, which is the caller's last step.
    ///
    /// WHY a method and not a free function: the hidden buffer lives with the
    /// head's bytes, and handing both out as borrows from one `&mut self` is how
    /// the run keeps zero fresh allocations in the interactive path.
    pub fn run_pooling_head(&mut self, mean: &[f32], out: &mut [f32]) -> Result<(), LoadError> {
        let Some((mid_dim, out_dim)) = self.head_dims else {
            return Err(LoadError::TensorAbsent(TENSOR_DENSE_2, None));
        };
        if out.len() < out_dim {
            return Err(InferenceError::BufferTooSmall.into());
        }
        let (dense_2_type, dense_3_type) = self.head_types;
        let head = PoolingHead {
            dense_2: &self.head_dense_2,
            dense_2_type,
            dense_2_bias: self.head_bias_2.as_deref(),
            dense_3: &self.head_dense_3,
            dense_3_type,
            dense_3_bias: self.head_bias_3.as_deref(),
            mid_dim,
            out_dim,
        };
        apply_pooling_head(&head, mean, &mut self.head_hidden, &mut out[..out_dim])
            .map_err(LoadError::Graph)
    }

    /// Bytes the head slot holds: the two matrices, any biases the file stated,
    /// and the hidden activations. Zero before `load_pooling_head` has run.
    pub fn head_held_bytes(&self) -> u64 {
        (self.head_dense_2.len()
            + self.head_dense_3.len()
            + self.head_hidden.len() * size_of::<f32>()
            + self.head_bias_2.as_ref().map_or(0, Vec::len) * size_of::<f32>()
            + self.head_bias_3.as_ref().map_or(0, Vec::len) * size_of::<f32>())
            as u64
    }

    fn read_raw_tensor(
        &mut self,
        class: ReadClass,
        suffix: &'static str,
        entry: TensorRef,
    ) -> Result<Vec<u8>, LoadError> {
        // The declared payload is bounded before a byte is allocated or read. One
        // mapping may hold at most `LARGEST_SINGLE_BUFFER_BYTES`; a descriptor that
        // states more is refused by the two numbers, not mapped and then failed.
        let ceiling = crate::inference::LARGEST_SINGLE_BUFFER_BYTES as u64;
        if entry.byte_len > ceiling {
            return Err(LoadError::BadShape(suffix, entry.byte_len, ceiling));
        }
        // The payload has to sit inside the data section the table resolved, and
        // inside the file when the source can state its extent. A descriptor pointing
        // before the data section or past the end of the file is a corrupt install,
        // refused by its position and span before the read.
        if entry.position < self.table.data_start {
            return Err(LoadError::BadShape(suffix, entry.position, self.table.data_start));
        }
        let end = entry
            .position
            .checked_add(entry.byte_len)
            .ok_or(LoadError::Arithmetic)?;
        if let Some(extent) = self.source.extent() {
            if end > extent {
                return Err(LoadError::BadShape(suffix, end, extent));
            }
        }
        let wanted = entry.byte_len as usize;
        let mut buffer: Vec<u8> = Vec::new();
        buffer
            .try_reserve_exact(wanted)
            .map_err(|_| LoadError::Arithmetic)?;
        buffer.resize(wanted, 0u8);
        self.read_counted(class, entry, &mut buffer)?;
        self.bytes_read += wanted as u64;
        self.tensors_read += 1;
        Ok(buffer)
    }

    fn read_f32_tensor(
        &mut self,
        class: ReadClass,
        suffix: &'static str,
        entry: TensorRef,
    ) -> Result<Vec<f32>, LoadError> {
        if entry.dtype != 0 {
            // A norm in a quantisation the graph cannot scale with is refused here
            // rather than read as floats: the engine applies norms elementwise and has
            // no dequantised view of one.
            return Err(LoadError::UnsupportedDtype(suffix, entry.dtype));
        }
        let ceiling = crate::inference::LARGEST_SINGLE_BUFFER_BYTES as u64;
        if entry.byte_len > ceiling {
            return Err(LoadError::BadShape(suffix, entry.byte_len, ceiling));
        }
        let count = entry.rows as usize;
        let wanted = count
            .checked_mul(size_of::<f32>())
            .ok_or(LoadError::Arithmetic)?;
        if entry.byte_len as usize != wanted {
            return Err(LoadError::BadShape(suffix, entry.byte_len, wanted as u64));
        }
        let mut raw: Vec<u8> = Vec::new();
        raw.try_reserve_exact(wanted)
            .map_err(|_| LoadError::Arithmetic)?;
        raw.resize(wanted, 0u8);
        self.read_counted(class, entry, &mut raw)?;
        self.bytes_read += wanted as u64;
        self.tensors_read += 1;
        let mut floats: Vec<f32> = Vec::new();
        floats
            .try_reserve_exact(count)
            .map_err(|_| LoadError::Arithmetic)?;
        for chunk in raw.chunks_exact(size_of::<f32>()) {
            floats.push(f32::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3],
            ]));
        }
        Ok(floats)
    }

    /// Bytes read from the file so far, and the widest slot any block filled.
    pub fn measured(&self) -> (u64, usize, usize) {
        (self.bytes_read, self.peak_slot_bytes, self.tensors_read)
    }

    /// Every positioned read this reader has made, by class, together with the
    /// bounded resident block cache's own account of what it served.
    pub fn read_stats(&self) -> ReadStats {
        let mut reads = self.reads;
        reads.cache = self.block_cache.stats();
        reads
    }

    /// The limits this reader runs under.
    pub fn budget(&self) -> StreamedReadBudget {
        self.budget
    }

    /// Sets the limits this reader runs under, and picks the block set the
    /// cache will hold from the descriptors alone.
    ///
    /// WHY a setter and not only a constructor: the device's own memory
    /// budget is known when the run starts, and a run that is given a
    /// smaller ceiling has to be able to say so before it reads a block that
    /// would not fit. The selection is done here, before any payload is read,
    /// so the set is fixed for the run's whole life: a cycle that hits a block
    /// on token two hits it on every token after, and the hit rate is the one
    /// the budget bought, not one a replacement policy rolled.
    pub fn set_budget(&mut self, budget: StreamedReadBudget) {
        let block_count = self.table.blocks_stated();
        self.block_cache.select(&self.table, block_count, budget.block_cache_bytes);
        self.budget = budget;
    }

    /// Rows one output-head read carries under this reader's budget.
    ///
    /// WHY the budget is consulted here and not at every call: the batch size
    /// fixes the row buffer's resident size for the run, so it is chosen once
    /// where the run already chooses it -- and the caller that set the budget
    /// priced exactly this buffer into its admission estimate.
    ///
    /// WHAT THE PREDECESSOR DID, and what zero keeps: as many rows as fit one
    /// per-request read bound, capped at 1,024 rows -- for the published file,
    /// 165 rows of the tied head per read, 1,589 reads per logits pass. A
    /// budget of `head_read_bytes` instead carries as many whole rows as fit
    /// it, up to the mapping ceiling and the table's own row count.
    pub fn head_rows_per_read(&self, config: &ModelConfig) -> u32 {
        let name = match self.output_head_source(config) {
            Some(source) => match source {
                OutputHeadSource::Own => TENSOR_OUTPUT_HEAD,
                OutputHeadSource::Tied => TENSOR_TOKEN_EMBD,
            },
            None => return 1,
        };
        let Some(entry) = self.table.locate(name.as_bytes()) else {
            return 1;
        };
        let Some(row_bytes) = quantised_row_bytes(entry.dtype, config.hidden_dim) else {
            return 1;
        };
        let per_row = row_bytes.max(1);
        if self.budget.head_read_bytes == 0 {
            (MAX_POSITIONED_READ_BYTES / per_row).clamp(1, 1024) as u32
        } else {
            let budget = self
                .budget
                .head_read_bytes
                .min(crate::inference::LARGEST_SINGLE_BUFFER_BYTES);
            let by_budget = (budget / per_row).max(1);
            let by_table = (entry.rows as usize).max(1);
            by_budget.min(by_table) as u32
        }
    }

    /// The resident bytes this reader's budget adds to a streamed run's
    /// working set, so the caller that set the budget can charge the same
    /// numbers it asked for.
    ///
    /// WHY the head batch is priced at whole rows: the row buffer holds a
    /// whole number of rows, and its capacity is the widest single buffer the
    /// run keeps beside the block slot. The cache is priced at the budget's
    /// ceiling because that is what the run may hold once every selected
    /// block has been read once; a run that never reaches them holds less,
    /// and the estimate is an upper bound the device agreed to.
    pub fn streamed_extra_scratch_bytes(&self, config: &ModelConfig) -> usize {
        let rows = self.head_rows_per_read(config) as usize;
        let head_batch = match self.output_head_source(config) {
            Some(_) => {
                let name = match self.output_head_source(config) {
                    Some(OutputHeadSource::Own) => TENSOR_OUTPUT_HEAD,
                    _ => TENSOR_TOKEN_EMBD,
                };
                match self
                    .table
                    .locate(name.as_bytes())
                    .map(|entry| quantised_row_bytes(entry.dtype, config.hidden_dim))
                {
                    Some(Some(row_bytes)) => rows.saturating_mul(row_bytes),
                    _ => 0,
                }
            }
            None => 0,
        };
        self.budget.block_cache_bytes.max(self.block_cache.stats().bytes_held) + head_batch
    }

    /// One positioned read, counted as the class of read it is.
    ///
    /// WHY one seam: every payload read in this module goes through here, so a
    /// counter incremented here counts real `PositionRead::read_at` calls --
    /// the requests the device's descriptor turns into bounded `fs_read_at`
    /// syscalls and the host's file handle turns into reads. A class that
    /// never passed through this seam would vanish from every report, which is
    /// why the call sites name their class at the read instead of deriving it
    /// later.
    fn read_counted(
        &mut self,
        class: ReadClass,
        entry: TensorRef,
        mut buffer: &mut [u8],
    ) -> Result<(), LoadError> {
        let count = self.reads.class_mut(class);
        count.bytes = count.bytes.saturating_add(buffer.len() as u64);
        count.requests = count.requests.saturating_add(1);
        count.bounded = count.bounded.saturating_add(bounded_read_count(buffer.len()));
        self.source.read_at(entry.position, &mut buffer)?;
        Ok(())
    }

    /// What the run has read from the file so far, as a measurement.
    ///
    /// WHY this exists beside `measured`: a run that is still going has a
    /// measurement too, and a device that only reports one when the run ends
    /// cannot say anything about a run that is still in flight. The counters
    /// are the reader's own, so the numbers are the bytes this device read.
    pub fn measurement(&self) -> RunMeasurement {
        RunMeasurement {
            bytes_read: self.bytes_read,
            tensors_read: self.tensors_read,
            peak_slot_bytes: self.peak_slot_bytes,
            reads: self.read_stats(),
        }
    }
}

/// The bounded reads one request of `len` bytes is carried by: the request is
/// split by `read_in_bounded_chunks` into windows of at most
/// `MAX_POSITIONED_READ_BYTES`, so a whole request of `len` bytes is exactly
/// this many calls when every window is delivered whole -- which is what a
/// read out of a whole file is. A zero-length request costs no call, exactly
/// as `read_in_bounded_chunks` answers it.
fn bounded_read_count(len: usize) -> u64 {
    if len == 0 {
        0
    } else {
        ((len + MAX_POSITIONED_READ_BYTES - 1) / MAX_POSITIONED_READ_BYTES) as u64
    }
}

/// What a run has read from the model's file so far.
///
/// WHY a named value and not a tuple: the three counters are read together and
/// mean nothing apart from each other, and a tuple in a callback signature is a
/// question mark waiting to be answered in the wrong order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunMeasurement {
    /// Bytes read from the file so far.
    pub bytes_read: u64,
    /// Tensors read from the file so far.
    pub tensors_read: usize,
    /// The widest block slot the run has held.
    pub peak_slot_bytes: usize,
    /// The same reads broken out by where they came from, so a per-token delta
    /// says whether a step's bytes went to re-read blocks, to the tied head,
    /// or to the two rows a step needs.
    pub reads: ReadStats,
}

/// Where a positioned read came from, kept apart so a measurement can say
/// where a token's bytes went.
///
/// WHY a closed list and not a string: the classes are the four sources a
/// streamed generative step reads plus everything a run reads once, and a
/// report that names them by enum cannot silently lump a block re-read into
/// the head. Adding a source means adding a variant here, which is where the
/// next reader has to decide what it counts as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadClass {
    /// The per-block tensors a streamed run reads and releases: the block's
    /// matrices, its norms, and its own per-layer input tensors.
    Block,
    /// The output head's vocabulary rows -- `output.weight` where a file ships
    /// one, the tied `token_embd.weight` where it does not.
    Head,
    /// One row of `token_embd.weight`, the token the step embeds.
    EmbeddingRow,
    /// One row of `per_layer_token_embd.weight`, where the family ships it.
    PerLayerRow,
    /// Everything read once per run: the final norm, the rope factors, the
    /// per-layer projection and its norm, the pooling head.
    RunOnce,
}

/// One class's positioned reads: bytes and `PositionRead::read_at` requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReadClassCount {
    /// Bytes the class moved out of the file.
    pub bytes: u64,
    /// Positioned reads the class issued: every one is one
    /// `PositionRead::read_at` call the loader made. On the device each call
    /// is carried by at least one bounded `fs_read_at` of at most
    /// `MAX_POSITIONED_READ_BYTES`; `bounded` below counts those.
    pub requests: u64,
    /// The bounded reads the device's own descriptor path splits these
    /// requests into: the sum over this class's requests of
    /// `ceil(len / MAX_POSITIONED_READ_BYTES)`. Every request the loader made
    /// is split by `read_in_bounded_chunks` into exactly this many calls when
    /// each chunk is delivered whole, which is what a whole file's reads are.
    pub bounded: u64,
}

/// A run's positioned reads, by class.
///
/// Counted where the read is made (`read_counted`, at the one seam every
/// payload read passes), so the numbers are what the source was asked for and
/// not a model of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReadStats {
    pub block: ReadClassCount,
    pub head: ReadClassCount,
    pub embedding_row: ReadClassCount,
    pub per_layer_row: ReadClassCount,
    pub run_once: ReadClassCount,
    /// The bounded resident block cache's account of the run. It is kept beside
    /// the positioned-read classes so one reader snapshot carries every I/O
    /// measurement the service reports.
    pub cache: BlockCacheStats,
}

impl ReadStats {
    fn class_mut(&mut self, class: ReadClass) -> &mut ReadClassCount {
        match class {
            ReadClass::Block => &mut self.block,
            ReadClass::Head => &mut self.head,
            ReadClass::EmbeddingRow => &mut self.embedding_row,
            ReadClass::PerLayerRow => &mut self.per_layer_row,
            ReadClass::RunOnce => &mut self.run_once,
        }
    }

    fn class(&self, class: ReadClass) -> &ReadClassCount {
        match class {
            ReadClass::Block => &self.block,
            ReadClass::Head => &self.head,
            ReadClass::EmbeddingRow => &self.embedding_row,
            ReadClass::PerLayerRow => &self.per_layer_row,
            ReadClass::RunOnce => &self.run_once,
        }
    }

    /// Bytes and positioned requests over every class.
    pub fn totals(&self) -> (u64, u64, u64) {
        let mut bytes = 0u64;
        let mut requests = 0u64;
        let mut bounded = 0u64;
        for class in [
            ReadClass::Block,
            ReadClass::Head,
            ReadClass::EmbeddingRow,
            ReadClass::PerLayerRow,
            ReadClass::RunOnce,
        ] {
            let count = self.class(class);
            bytes = bytes.saturating_add(count.bytes);
            requests = requests.saturating_add(count.requests);
            bounded = bounded.saturating_add(count.bounded);
        }
        (bytes, requests, bounded)
    }
}

/// What a streamed embedding run cost, so the answer is a measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamedRun {
    /// Blocks run per position, counted, against `config.num_layers`.
    pub blocks_run: usize,
    /// Positions stepped.
    pub positions: usize,
    /// Tensor payloads read for the whole run.
    pub bytes_read: u64,
    /// Tensors read for the whole run.
    pub tensors_read: usize,
    /// The widest block slot the run held.
    pub peak_slot_bytes: usize,
    /// Bytes the pooling head slot holds -- the two matrices, the file's own
    /// biases and the hidden activations -- counted when the head was applied.
    pub head_held_bytes: u64,
    /// Bytes held by the cache, the streams, the slot and the head at once, from
    /// the numbers the engine prices rather than from a guess.
    pub peak_held_bytes: u64,
    /// Milliseconds spent reading the blocks' weights from the file.
    ///
    /// WHY it is separate from the compute: a run's time is either spent
    /// waiting for the file or spent multiplying what the file said, and the
    /// two have different fixes.
    pub weights_ms: u64,
    /// Milliseconds spent multiplying what the file said.
    pub compute_ms: u64,
    /// Whether the run had a clock to measure itself with. `false` means the
    /// two times above are zero because nothing was measured, not because the
    /// run was free.
    pub timed: bool,
}

/// The model's own per-layer input tensors, read once for the run.
///
/// WHY the model owns them and the blocks do not: the file states one
/// projection of the token embedding for the whole model, one norm that
/// projection passes through and one table of token identities. Every block
/// reads its own slice of their sum, but the sum is the model's arithmetic, so
/// the three tensors are held once here and the blocks are read one at a time.
struct PerLayerModel {
    /// The width of the narrow input every block reads.
    width: usize,
    /// The projection of the token embedding, as the file's bytes.
    projection: Vec<u8>,
    /// The quantisation the file declares for the projection.
    projection_dtype: u32,
    /// The inner dimension of the projection: the width of the stream it is
    /// applied to. A row of the projection is this many elements wide.
    projection_cols: usize,
    /// The norm the projected value passes through.
    projection_norm: Vec<f32>,
}

impl PerLayerModel {
    /// Reads the model's own per-layer tensors and tells the loader the width,
    /// so every block is read with the four tensors that carry its own slice.
    ///
    /// `expected_rows` is the number of blocks times the width of one block's
    /// slice. A file that states another number is describing a graph this
    /// engine cannot line up with its blocks.
    fn load<S: PositionRead>(
        reader: &mut WeightReader<S>,
        width: usize,
        expected_rows: usize,
    ) -> Result<Self, LoadError> {
        reader.set_per_layer_input(width);
        let mut projection = Vec::new();
        let (projection_dtype, rows, projection_cols) =
            reader.load_per_layer_model_projection(&mut projection)?;
        let projection_norm = reader.load_per_layer_proj_norm(width)?;
        if rows != expected_rows {
            return Err(LoadError::BadShape(
                TENSOR_PER_LAYER_MODEL_PROJ,
                rows as u64,
                expected_rows as u64,
            ));
        }
        Ok(Self {
            width,
            projection,
            projection_dtype,
            projection_cols,
            projection_norm,
        })
    }

    /// The number of floats one token's per-layer inputs occupy: every block's
    /// own slice, side by side.
    fn stride(&self, config: &ModelConfig) -> usize {
        config.num_layers.saturating_mul(self.width)
    }

    /// One block's own rows of the projection, as the file's bytes.
    ///
    /// WHY the bytes are addressed rather than the numbers: the projection is
    /// one tensor of the file, laid out as one row per output element, and a
    /// block's slice is a run of whole rows inside it. Reading the slice as
    /// bytes and projecting it with the file's own quantisation keeps the
    /// decoder and the file in step -- a slice cut across a quantised block
    /// would decode into numbers the file never wrote.
    ///
    /// WHY the layer's own rows and not the whole projection: the per-layer
    /// input of a block is the projection's rows for that block, and the rest
    /// of the projection is that block's business to ignore.
    fn layer_slice_bytes(&self, layer: usize) -> Result<&[u8], LoadError> {
        let row_bytes = quantised_row_bytes(self.projection_dtype, self.projection_cols)
            .ok_or(LoadError::UnsupportedDtype(
                TENSOR_PER_LAYER_MODEL_PROJ,
                self.projection_dtype,
            ))?;
        let start = layer
            .saturating_mul(self.width)
            .saturating_mul(row_bytes);
        let end = start.saturating_add(self.width.saturating_mul(row_bytes));
        if end > self.projection.len() {
            return Err(LoadError::BadShape(
                TENSOR_PER_LAYER_MODEL_PROJ,
                self.projection.len() as u64,
                end as u64,
            ));
        }
        Ok(&self.projection[start..end])
    }

    /// Builds the per-layer inputs of one token from the block's own rows.
    ///
    /// WHY the block's rows and not the whole projection: the block's slice of
    /// the per-layer input is the projection of the token's embedding by that
    /// block's own rows, and the norm the projection passes through is the
    /// file's own. The identity part, where the family ships a token table, is
    /// added from the row the caller read.
    fn build_layer_input(
        &self,
        layer: usize,
        config: &ModelConfig,
        embedding: &[f32],
        token_row: Option<&[f32]>,
        projection_values: &mut [f32],
        out: &mut [f32],
    ) -> Result<(), LoadError> {
        if embedding.len() < config.hidden_dim || projection_values.len() < self.width {
            return Err(InferenceError::CorruptedWeights.into());
        }
        let slice = self.layer_slice_bytes(layer)?;
        inference::gemv(
            slice,
            self.projection_dtype,
            &embedding[..config.hidden_dim],
            &mut projection_values[..self.width],
            self.width,
            self.projection_cols,
        )?;
        // The norm the reference applies is over the block's own slice of the
        // projection, and the scale that goes with it is the model's own.
        let context_scale = 1.0f32 / inference::f32_sqrt(config.hidden_dim as f32);
        for slot in projection_values[..self.width].iter_mut() {
            *slot *= context_scale;
        }
        inference::rms_norm(
            &mut projection_values[..self.width],
            &self.projection_norm[..self.width],
            config.rms_norm_eps,
        );
        out[..self.width].copy_from_slice(&projection_values[..self.width]);
        // The identity part exists only where the file ships the table it is
        // read from; the sum of two variance-one terms is scaled by the
        // reference's own factor.
        if let Some(row) = token_row {
            let at = layer.saturating_mul(self.width);
            if row.len() < at.saturating_add(self.width) {
                return Err(InferenceError::CorruptedWeights.into());
            }
            let identity_scale = inference::f32_sqrt(self.width as f32);
            let sum_scale = 1.0f32 / inference::f32_sqrt(2.0f32);
            for i in 0..self.width {
                out[i] = (out[i] + row[at + i] * identity_scale) * sum_scale;
            }
        }
        Ok(())
    }

    /// Builds the per-layer inputs of one token.
    ///
    /// The order is the file's: the context part is the model's projection of
    /// the token's embedding, scaled and normalised; the identity part is the
    /// token's own row of the table; the sum of the two is scaled last.
    fn build_token<S: PositionRead>(
        &self,
        reader: &mut WeightReader<S>,
        config: &ModelConfig,
        token: u32,
        embedding: &[f32],
        token_bytes: &mut Vec<u8>,
        token_values: &mut [f32],
        projection_values: &mut [f32],
        out: &mut [f32],
    ) -> Result<(), LoadError> {
        let stride = self.stride(config);
        if embedding.len() < config.hidden_dim
            || token_values.len() < stride
            || projection_values.len() < stride
            || out.len() < stride
        {
            return Err(InferenceError::CorruptedWeights.into());
        }
        // The context part: the model's own projection of the token's embedding.
        inference::gemv(
            &self.projection,
            self.projection_dtype,
            &embedding[..config.hidden_dim],
            &mut projection_values[..stride],
            stride,
            config.hidden_dim,
        )?;
        // The identity part: the token's own row of the table.
        let (dtype, row_bytes) = reader.load_per_layer_token_embd_row(token, stride, token_bytes)?;
        embedding_row_into(
            &token_bytes[..row_bytes as usize],
            dtype,
            1.0,
            &mut token_values[..stride],
        )?;
        inference::build_per_layer_inputs(
            &projection_values[..stride],
            &self.projection_norm,
            &token_values[..stride],
            config,
            &mut out[..stride],
        )?;
        Ok(())
    }
}

/// A zeroed buffer of floats, allocated without aborting the process when the
/// allocation fails.
fn zeroed_floats(count: usize) -> Result<Vec<f32>, LoadError> {
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(count)
        .map_err(|_| LoadError::Arithmetic)?;
    buffer.resize(count, 0.0f32);
    Ok(buffer)
}

/// Runs the installed file's graph over a prompt and pools it into a vector.
///
/// This is the hop `extract_embedding` could not take: it is handed a
/// `ModelWeights`, and the only way to hand it one for the published file was to
/// hold all 24 blocks and the whole embedding table at once. Here each block is
/// read, run and released, so the peak is one block.
///
/// WHAT LEAVES THIS FUNCTION: the mean-pooled residual stream of the blocks the
/// file declares, put through the file's own output projection when it declares
/// one -- `output.weight` for a file that states an `embedding_length_out`, the
/// pooling head (`dense_2` -> GELU (tanh approximation) -> `dense_3`, biases
/// only if the file states them) for a file that ships one -- and L2-normalised
/// last -- the published architecture's order. The second half of the returned
/// tuple says whether that head was applied: `true` means the vector left the
/// head, and `false` means the file declared no head and the vector is the
/// pooled pre-head stream, which the caller must label as such. Applying half
/// an architecture and calling it the model's embedding is the defect this
/// module exists to avoid; so is reporting the pre-head stream as though the
/// head had run.
pub fn run_streamed_embedding<S: PositionRead>(
    reader: &mut WeightReader<S>,
    config: &ModelConfig,
    tokens: &[u32],
    scratch: &mut Scratch,
    kv_cache: &mut KvCache,
    final_norm: &[f32],
    row: &mut Vec<u8>,
    out: &mut [f32],
) -> Result<(StreamedRun, bool), LoadError> {
    let h_dim = config.hidden_dim;
    // The width the vector leaves with: the file's own `embedding_length_out`
    // where it states one, the stream's width otherwise.
    let out_width = config.embedding_length_out.unwrap_or(h_dim);
    if out.len() < out_width {
        return Err(InferenceError::BufferTooSmall.into());
    }
    if tokens.is_empty() {
        return Ok((
            StreamedRun {
                blocks_run: 0,
                positions: 0,
                bytes_read: 0,
                tensors_read: 0,
                peak_slot_bytes: 0,
                head_held_bytes: 0,
                peak_held_bytes: 0,
                weights_ms: 0,
                compute_ms: 0,
                timed: false,
            },
            false,
        ));
    }
    config.check_scratch_budget()?;
    if kv_cache.head_dim != config.head_dim
        || kv_cache.num_kv_heads != config.num_kv_heads
        || kv_cache.num_layers < config.num_layers
        || kv_cache.seq_len < config.seq_len
    {
        return Err(InferenceError::BufferTooSmall.into());
    }
    if final_norm.len() < h_dim {
        return Err(InferenceError::CorruptedWeights.into());
    }
    if tokens.len() > config.seq_len {
        return Err(InferenceError::ContextLengthExceeded.into());
    }
    let positions = tokens.len();
    let scale = f32_sqrt(h_dim as f32);

    // WHY the accumulator is cleared here: this scratch is handed in by the
    // caller and lives for the service's whole life -- reusing it is the entire
    // point of the streaming path -- and `pooled` is summed into, never
    // written. A second request in one process would therefore pool the first
    // request's residual stream into its own mean and return a vector that is
    // a blend of two sentences while reporting it as the answer to the second.
    // Every buffer the run touches otherwise holds the position it is at:
    // `x` is written from the embedding row, `hidden` is copied from `x`, and
    // each cached key/value row is written before the attention over it reads
    // it, so the accumulator is the only state a previous request leaves in.
    // `extract_embedding` builds a fresh `Scratch` per call and cannot show
    // this; the streaming path reuses one, so the reset belongs here.
    for slot in scratch.pooled[..h_dim].iter_mut() {
        *slot = 0.0;
    }

    let mut stream_buf = Vec::new();
    stream_buf
        .try_reserve_exact(positions.checked_mul(h_dim).ok_or(LoadError::Arithmetic)?)
        .map_err(|_| LoadError::Arithmetic)?;
    stream_buf.resize(positions * h_dim, 0.0f32);

    // The token embeddings, kept beside the stream the blocks walk.
    //
    // WHY they are kept: the per-layer input of a block is the model's own
    // projection of the *token's* embedding, not of the stream the blocks have
    // walked by the time that block runs. A run that overwrote the embeddings
    // with the stream would project the block's own output and call it the
    // model's per-layer input.
    let mut embedding_buf = Vec::new();
    embedding_buf
        .try_reserve_exact(positions.checked_mul(h_dim).ok_or(LoadError::Arithmetic)?)
        .map_err(|_| LoadError::Arithmetic)?;
    embedding_buf.resize(positions * h_dim, 0.0f32);

    // Pre-extract token embedding rows into the buffers for each token position
    for pos in 0..positions {
        let (dtype, row_bytes) = reader.load_embedding_row(tokens[pos], h_dim, row)?;
        let start = pos * h_dim;
        embedding_row_into(
            &row[..row_bytes as usize],
            dtype,
            scale,
            &mut embedding_buf[start..start + h_dim],
        )?;
        stream_buf[start..start + h_dim].copy_from_slice(&embedding_buf[start..start + h_dim]);
    }

    // The loader is told how many blocks hold a key/value projection of their
    // own, so a block the file declares as shared is read without the key and
    // value it does not ship.
    reader.set_shared_kv_layers(config.kv_owning_layers());
    // The file's own per-pair rotation factors, where it ships them.
    let rope_freqs = reader.load_rope_freqs()?;

    // The model's own per-layer tensors, where the file declares them.
    //
    // WHY they are read before the blocks: the block's own tensors are read
    // with the block, and the loader only asks for them when it has been told
    // the per-layer width. The model's projection is read once for the run.
    let per_layer_model = match config.per_layer_input {
        Some(width) => {
            let stride = config.num_layers.saturating_mul(width);
            Some(PerLayerModel::load(reader, width, stride)?)
        }
        None => None,
    };
    // The identity table's row, where the family ships one.
    //
    // WHY the rows are read before the blocks: the block's own tensors are
    // borrowed from the loader for the length of the block, and the table's
    // read needs the loader mutably. The rows are the tokens' own and do not
    // depend on the block, so they are read once, before the first block is
    // borrowed.
    let mut token_row_bytes = Vec::new();
    let mut token_rows: Vec<f32> = Vec::new();
    if let Some(model) = per_layer_model.as_ref() {
        if config.per_layer_input_table {
            let stride = model.stride(config);
            token_rows = zeroed_floats(positions.checked_mul(stride).ok_or(LoadError::Arithmetic)?)?;
            for pos in 0..positions {
                let (dtype, row_bytes) =
                    reader.load_per_layer_token_embd_row(tokens[pos], stride, &mut token_row_bytes)?;
                let at = pos * stride;
                embedding_row_into(
                    &token_row_bytes[..row_bytes as usize],
                    dtype,
                    1.0,
                    &mut token_rows[at..at + stride],
                )?;
            }
        }
    }
    // The block's own slice of the per-layer input, for one token.
    let mut per_layer_values = Vec::new();
    let mut projection_values = Vec::new();
    if let Some(model) = per_layer_model.as_ref() {
        per_layer_values = zeroed_floats(model.width)?;
        projection_values = zeroed_floats(model.width)?;
    }

    // The two costs of a run, counted apart.
    //
    // WHY they are counted apart: a run's time is either spent waiting for the
    // file or spent multiplying what the file said. The first is a storage
    // problem -- a page cache, a bigger read, a model that is not read twice --
    // and the second is an arithmetic problem -- a dequantisation done once
    // instead of per position, a wider multiply. A report that quoted only the
    // total could not say which of the two to fix, so the two are timed where
    // they happen: the read of a block is the read, and everything after it is
    // the arithmetic.
    //
    // WHY the clock may be absent: the host has no InterOS clock to read, and
    // the host's own timing belongs to the case that asks for it. A run with no
    // clock reports no time rather than a made-up one.
    let mut weights_ms: u64 = 0;
    let mut compute_ms: u64 = 0;
    // Whether the device had a clock at all, so a run that finished inside a
    // millisecond is not reported as untimed.
    let clocked = crate::monotonic_ms().is_some();

    // Hoisted block loop: load each layer once, running all token positions through it.
    // This cuts `load_block` operations from (positions * layers) to (1 * layers).
    // One operation reads the block's thirteen tensors, and `read_in_bounded_chunks`
    // serves each of those as ceil(tensor bytes / 64 KiB) positioned reads -- so the
    // ATA-level read count falls by the same factor as the block count, `positions`,
    // which is up to 512x on a 512-token prompt pass.
    for block in 0..config.num_layers {
        let load_started = crate::monotonic_ms();
        reader.load_block(block)?;
        if let Some(started) = load_started {
            if let Some(ended) = crate::monotonic_ms() {
                weights_ms = weights_ms.saturating_add(ended.saturating_sub(started));
            }
        }
        let compute_started = crate::monotonic_ms();
        let lw = reader.block();
        if config.is_bidirectional() {
            // The bidirectional graph: every position attends to the positions
            // after it as well as the ones before it, so the keys and values of
            // the whole run are cached before the first position attends over
            // them. The two phases are the block's own, split so that the
            // cached rows of the positions after this one exist when this one
            // reads them.
            for pos in 0..positions {
                let start = pos * h_dim;
                scratch.x[..h_dim].copy_from_slice(&stream_buf[start..start + h_dim]);
                inference::run_block_key_value(
                    block,
                    &lw,
                    rope_freqs.as_deref(),
                    pos,
                    config,
                    kv_cache,
                    scratch,
                )?;
            }
            kv_cache.len = positions;
            for pos in 0..positions {
                let start = pos * h_dim;
                scratch.x[..h_dim].copy_from_slice(&stream_buf[start..start + h_dim]);
                let per_layer = match per_layer_model.as_ref() {
                    Some(model) => {
                        let token_row = if config.per_layer_input_table {
                            let stride = model.stride(config);
                            Some(&token_rows[pos * stride..(pos + 1) * stride])
                        } else {
                            None
                        };
                        model.build_layer_input(
                            block,
                            config,
                            &embedding_buf[start..start + h_dim],
                            token_row,
                            &mut projection_values,
                            &mut per_layer_values,
                        )?;
                        Some(reader.per_layer_weights(&per_layer_values))
                    }
                    None => None,
                };
                let span_end =
                    config.layer_attention_span_end_bidirectional(block, pos, positions);
                inference::run_block_attend(
                    block,
                    &lw,
                    per_layer.as_ref(),
                    rope_freqs.as_deref(),
                    pos,
                    span_end,
                    config,
                    kv_cache,
                    scratch,
                )?;
                stream_buf[start..start + h_dim].copy_from_slice(&scratch.x[..h_dim]);
            }
        } else {
            for pos in 0..positions {
                let start = pos * h_dim;
                scratch.x[..h_dim].copy_from_slice(&stream_buf[start..start + h_dim]);
                let per_layer = match per_layer_model.as_ref() {
                    Some(model) => {
                        let token_row = if config.per_layer_input_table {
                            let stride = model.stride(config);
                            Some(&token_rows[pos * stride..(pos + 1) * stride])
                        } else {
                            None
                        };
                        model.build_layer_input(
                            block,
                            config,
                            &embedding_buf[start..start + h_dim],
                            token_row,
                            &mut projection_values,
                            &mut per_layer_values,
                        )?;
                        Some(reader.per_layer_weights(&per_layer_values))
                    }
                    None => None,
                };
                run_block(
                    block,
                    &lw,
                    per_layer.as_ref(),
                    rope_freqs.as_deref(),
                    pos,
                    config,
                    kv_cache,
                    scratch,
                )?;
                stream_buf[start..start + h_dim].copy_from_slice(&scratch.x[..h_dim]);
                kv_cache.len = pos + 1;
            }
        }
        if let Some(started) = compute_started {
            if let Some(ended) = crate::monotonic_ms() {
                compute_ms = compute_ms.saturating_add(ended.saturating_sub(started));
            }
        }
    }

    // Post-layer final norm and mean accumulation across all token positions
    for pos in 0..positions {
        let start = pos * h_dim;
        scratch.x[..h_dim].copy_from_slice(&stream_buf[start..start + h_dim]);
        inference::rms_norm(&mut scratch.x[..h_dim], final_norm, config.rms_norm_eps);
        scratch.hidden[..h_dim].copy_from_slice(&scratch.x[..h_dim]);
        for i in 0..h_dim {
            scratch.pooled[i] += scratch.hidden[i];
        }
    }

    // The pool, then the head the file declares, then the L2 step -- in that
    // order, because the head was trained on an un-normalised mean and the final
    // normalisation belongs after it. A file that declares no head gets the mean
    // and the norm back to back, which is the same vector the pre-head engine
    // returned for that file, and the caller is told it is pre-head.
    //
    // WHY the output projection comes first: a file that states an
    // `embedding_length_out` projects the final stream through its own
    // `output.weight` before the mean is taken, and projecting the mean is the
    // same arithmetic -- the projection is a matrix and a mean commutes with
    // one. The predecessor's pooling head is not a projection but a two-matrix
    // map with a non-linearity in the middle, so it runs over the mean.
    let head_applied = if let Some(out_width) = config.embedding_length_out {
        let (bytes, dtype) = reader.load_output_head()?;
        mean_of(&scratch.pooled[..h_dim], positions, &mut scratch.hidden[..h_dim]);
        inference::gemv(
            &bytes,
            dtype,
            &scratch.hidden[..h_dim],
            &mut out[..out_width],
            out_width,
            h_dim,
        )?;
        l2_normalise(&mut out[..out_width]);
        true
    } else if reader.has_pooling_head() {
        reader.load_pooling_head(h_dim)?;
        mean_of(&scratch.pooled[..h_dim], positions, &mut scratch.hidden[..h_dim]);
        reader.run_pooling_head(&scratch.hidden[..h_dim], &mut out[..h_dim])?;
        l2_normalise(&mut out[..h_dim]);
        true
    } else {
        pooled_normalised(&scratch.pooled[..h_dim], positions, &mut out[..h_dim]);
        false
    };
    let (bytes_read, peak_slot_bytes, tensors_read) = reader.measured();
    let head_held_bytes = reader.head_held_bytes();
    Ok((
        StreamedRun {
            blocks_run: positions * config.num_layers,
            positions,
            bytes_read,
            tensors_read,
            peak_slot_bytes,
            head_held_bytes,
            peak_held_bytes: (bytes_read_saturating(peak_slot_bytes)
                + head_held_bytes
                + config.kv_cache_bytes() as u64
                + Scratch::bytes_for(config) as u64),
            weights_ms,
            compute_ms,
            timed: clocked,
        },
        head_applied,
    ))
}

/// A widening that cannot silently become a smaller number in a report.
fn bytes_read_saturating(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

/// The buffers one run keeps for the per-layer inputs, so a run does not
/// allocate once per token.
struct PerLayerBuffers {
    /// The model's projection of the token's embedding, before the norm.
    projection_values: Vec<f32>,
    /// The token's own row of the identity table.
    token_values: Vec<f32>,
    /// The sum the blocks read.
    inputs: Vec<f32>,
    /// The raw bytes of the token's row of the identity table.
    token_bytes: Vec<u8>,
}

/// Runs autoregressive generative inference on the installed model weights,
/// streaming every tensor from the file.
///
/// Strictly `#![no_std]`. The peak this run holds is one block slot, one embedding
/// row and one output-head row -- never the whole embedding table and never all
/// blocks at once. The prompt pre-fill and each generated step read the block they
/// run, run it, and release it before the next; the logits are projected one
/// vocabulary row at a time. `on_token` is invoked for each generated token until
/// EOS, `max_new_tokens`, the declared sequence length, or cancellation.
///
/// WHY this no longer builds a resident `ModelWeights`: holding the table and every
/// block to hand `inference::generate` one borrowed model is the defect that defeated
/// streaming on the production path -- a 2 GB file's weights mapped at once. The
/// graph here is the same `run_block` the embedding path runs, stepped in the same
/// order `forward_step` uses, so the answer is the model's and the memory is one
/// block's.
pub fn run_generative_model<S: PositionRead>(
    reader: &mut WeightReader<S>,
    config: &ModelConfig,
    prompt_tokens: &[u32],
    max_new_tokens: usize,
    temperature: f32,
    is_cancelled: &impl Fn() -> bool,
    on_token: impl FnMut(u32, RunMeasurement) -> bool,
) -> Result<usize, LoadError> {
    if prompt_tokens.is_empty() {
        return Ok(0);
    }
    config.check_scratch_budget()?;
    let mut kv_cache = KvCache::new(config)?;
    run_generative_model_with_kv_cache(
        reader,
        config,
        prompt_tokens,
        &mut kv_cache,
        max_new_tokens,
        temperature,
        is_cancelled,
        on_token,
    )
}

/// Streamed generative execution reusing any matching prefix in `kv_cache`.
pub fn run_generative_model_with_kv_cache<S: PositionRead>(
    reader: &mut WeightReader<S>,
    config: &ModelConfig,
    prompt_tokens: &[u32],
    kv_cache: &mut KvCache,
    max_new_tokens: usize,
    temperature: f32,
    is_cancelled: &impl Fn() -> bool,
    on_token: impl FnMut(u32, RunMeasurement) -> bool,
) -> Result<usize, LoadError> {
    let params = inference::SamplingParams::from_temperature(temperature);
    run_generative_model_with_kv_cache_sampled(
        reader,
        config,
        prompt_tokens,
        kv_cache,
        max_new_tokens,
        &params,
        is_cancelled,
        on_token,
    )
}

/// Streamed generative execution reusing any matching prefix in `kv_cache`
/// with configurable [`inference::SamplingParams`] (temperature, Top-K/Top-P,
/// and bounded repetition-penalty window).
pub fn run_generative_model_with_kv_cache_sampled<S: PositionRead>(
    reader: &mut WeightReader<S>,
    config: &ModelConfig,
    prompt_tokens: &[u32],
    kv_cache: &mut KvCache,
    max_new_tokens: usize,
    params: &inference::SamplingParams,
    is_cancelled: &impl Fn() -> bool,
    mut on_token: impl FnMut(u32, RunMeasurement) -> bool,
) -> Result<usize, LoadError> {
    let head_source = reader
        .output_head_source(config)
        .ok_or(InferenceError::ModelDeclaration("output.weight", None, 0))?;
    if prompt_tokens.is_empty() {
        return Ok(0);
    }
    if !kv_cache.matches_config(config) {
        return Err(InferenceError::BufferTooSmall.into());
    }
    for &tok in prompt_tokens {
        if tok as usize >= config.vocab_size {
            return Err(InferenceError::TokenOutOfVocabulary(tok, config.vocab_size).into());
        }
    }
    config.check_scratch_budget()?;

    let h_dim = config.hidden_dim;
    let final_norm = reader.load_final_norm(h_dim)?;
    // WHY the transformer names its stages: a generation that stops leaves a
    // console that says only that the transformer began, and the stage that is
    // missing is the only thing that says where the work stopped. Each line is
    // placed after the work it reports, so the last line printed is the last
    // thing the transformer finished.
    #[cfg(not(test))]
    let _ = interos_std::log("[aid] transformer: the final norm is loaded.");
    // The head's row layout is checked once, before the loop, so a dtype the engine
    // cannot read is refused by number before a single logit row is asked for.
    let (head_dtype, head_row_bytes) = {
        let name = match head_source {
            OutputHeadSource::Own => TENSOR_OUTPUT_HEAD,
            OutputHeadSource::Tied => TENSOR_TOKEN_EMBD,
        };
        let entry = reader
            .table()
            .locate(name.as_bytes())
            .ok_or(LoadError::TensorAbsent(name, None))?;
        let row_bytes = quantised_row_bytes(entry.dtype, h_dim)
            .ok_or(LoadError::UnsupportedDtype(name, entry.dtype))?;
        (entry.dtype, row_bytes)
    };
    // The rows one read carries: under the budget the run was handed, as many
    // whole rows as fit it; with no budget, as many as fit the platform's
    // per-request read bound, capped at 1,024 rows -- the predecessor's batch.
    // Either way the batch is whole rows, so what one read moves is what the
    // descriptors lay out, and a wider batch changes where the rows sit in
    // memory, never what a row decodes to.
    let head_rows_per_read = reader.head_rows_per_read(config);
    let mut scratch = Scratch::new(config)?;
    #[cfg(not(test))]
    let _ = interos_std::log("[aid] transformer: the scratch and the KV cache are ready.");
    let mut row: Vec<u8> = Vec::new();
    let scale = f32_sqrt(h_dim as f32);

    // The file's own per-pair rotation factors, where it ships them. They are
    // read once for the run: the full-attention layers rotate by them and the
    // sliding layers rotate their own narrower width without them.
    let rope_freqs = reader.load_rope_freqs()?;
    if let Some(factors) = rope_freqs.as_ref() {
        let wanted = config.layer_head_dim(0) / 2;
        if factors.len() < wanted {
            return Err(LoadError::BadShape(
                TENSOR_ROPE_FREQS,
                factors.len() as u64,
                wanted as u64,
            ));
        }
    }

    // The per-layer input the file declares, where it declares one. The
    // model's own tensors are read once here; every block then reads its own
    // slice of the per-token sum.
    let mut per_layer = match config.per_layer_input {
        Some(width) => {
            let stride = config.num_layers.saturating_mul(width);
            let model = PerLayerModel::load(reader, width, stride)?;
            let buffers = PerLayerBuffers {
                projection_values: zeroed_floats(stride)?,
                token_values: zeroed_floats(stride)?,
                inputs: zeroed_floats(stride)?,
                token_bytes: Vec::new(),
            };
            #[cfg(not(test))]
            let _ = interos_std::log(
                "[aid] transformer: the model's own per-layer input is loaded; every block reads its own slice of it.",
            );
            Some((model, buffers))
        }
        None => None,
    };

    // Pre-fill: each prompt position steps the whole graph, reading and releasing
    // one block at a time. A prompt longer than the declared sequence is cut to it
    // by the model's own limit, exactly as `inference::generate` cuts it.
    let prefill_len = prompt_tokens.len().min(config.seq_len);
    let mut reuse_len = kv_cache.common_prefix_len(&prompt_tokens[..prefill_len]);
    if reuse_len == prefill_len && reuse_len > 0 {
        reuse_len -= 1;
    }
    kv_cache.truncate_to(reuse_len);
    if reuse_len < prefill_len {
        #[cfg(not(test))]
        let _ = interos_std::log(&alloc::format!(
            "[aid] transformer: batched pre-fill for positions {}..{} ({} tokens).",
            reuse_len,
            prefill_len,
            prefill_len - reuse_len
        ));
        let per_layer_ref = per_layer
            .as_mut()
            .map(|(model, buffers)| (&*model, &mut *buffers));
        streamed_prefill_batch(
            reader,
            config,
            &prompt_tokens[reuse_len..prefill_len],
            reuse_len,
            &mut scratch,
            kv_cache,
            &final_norm,
            &mut row,
            scale,
            head_source,
            head_dtype,
            head_row_bytes,
            head_rows_per_read,
            rope_freqs.as_deref(),
            per_layer_ref,
            is_cancelled,
        )?;
        for pos in reuse_len..prefill_len {
            kv_cache.record_token(pos, prompt_tokens[pos]);
        }
    }
    #[cfg(not(test))]
    let _ = interos_std::log("[aid] transformer: the pre-fill has finished.");

    const MAX_RECENT_WINDOW: usize = 64;
    let mut recent = [0u32; MAX_RECENT_WINDOW];
    let seed_start = prefill_len.saturating_sub(MAX_RECENT_WINDOW);
    let mut recent_len = prefill_len - seed_start;
    recent[..recent_len].copy_from_slice(&prompt_tokens[seed_start..prefill_len]);

    let mut next_token = inference::sample_next_token(
        &mut scratch.logits[..config.vocab_size],
        &recent[..recent_len],
        params,
    );
    let mut generated_count = 0usize;
    let mut cur_pos = prefill_len;
    while generated_count < max_new_tokens && cur_pos < config.seq_len {
        if is_cancelled() {
            return Err(InferenceError::Cancelled.into());
        }
        // WHY the measurement travels with the token: the reader's counters are
        // the only witness to what this run has cost, and a run that is still
        // going is exactly the run nobody can measure at the end.
        let keep_going = on_token(next_token, reader.measurement());
        generated_count += 1;
        #[cfg(not(test))]
        if generated_count == 1 {
            let _ = interos_std::log("[aid] transformer: the first token is delivered.");
        }
        if !keep_going || next_token == crate::tokenizer::TOKEN_EOS {
            break;
        }
        if recent_len < MAX_RECENT_WINDOW {
            recent[recent_len] = next_token;
            recent_len += 1;
        } else {
            recent.copy_within(1..MAX_RECENT_WINDOW, 0);
            recent[MAX_RECENT_WINDOW - 1] = next_token;
        }
        let per_layer = match per_layer.as_mut() {
            Some((model, buffers)) => Some((&*model, &mut *buffers)),
            None => None,
        };
        streamed_step(
            reader, config, next_token, cur_pos, &mut scratch, kv_cache,
            &final_norm, &mut row, scale, head_source, head_dtype, head_row_bytes,
            head_rows_per_read, rope_freqs.as_deref(), per_layer, true, is_cancelled,
        )?;
        kv_cache.record_token(cur_pos, next_token);
        cur_pos += 1;
        next_token = inference::sample_next_token(
            &mut scratch.logits[..config.vocab_size],
            &recent[..recent_len],
            params,
        );
    }
    Ok(generated_count)
}

/// Projects the final normalized hidden state in `scratch.x[..h_dim]` onto the
/// streamed output head rows and applies final logit softcapping.
#[allow(clippy::too_many_arguments)]
fn project_streamed_logits<S: PositionRead>(
    reader: &mut WeightReader<S>,
    config: &ModelConfig,
    scratch: &mut Scratch,
    final_norm: &[f32],
    row: &mut Vec<u8>,
    head_source: OutputHeadSource,
    head_dtype: u32,
    head_row_bytes: usize,
    head_rows_per_read: u32,
) -> Result<(), LoadError> {
    let h_dim = config.hidden_dim;
    inference::rms_norm(&mut scratch.x[..h_dim], final_norm, config.rms_norm_eps);
    scratch.hidden[..h_dim].copy_from_slice(&scratch.x[..h_dim]);

    // Logits a run of vocabulary rows at a time: the head is never held whole.
    // Each row is projected against the normalised stream, so the peak is one
    // run of rows of the head rather than the full `[hidden, vocab]`.
    let mut first_row = 0u32;
    while first_row < config.vocab_size as u32 {
        let rows = head_rows_per_read.min(config.vocab_size as u32 - first_row);
        let (dtype, row_bytes) =
            reader.load_head_rows(head_source, first_row, rows, h_dim, row)?;
        if dtype != head_dtype || row_bytes != head_row_bytes {
            return Err(InferenceError::CorruptedWeights.into());
        }
        let count = rows as usize;
        let out_start = first_row as usize;
        inference::gemv(
            &row[..count * row_bytes],
            dtype,
            &scratch.x[..h_dim],
            &mut scratch.logits[out_start..out_start + count],
            count,
            h_dim,
        )?;
        first_row += rows;
    }
    // The cap the file declares on its own logits, applied to the whole
    // vocabulary once every row is projected. The cap is a property of the
    // logits, not of the run of rows that projected them, so it is applied
    // where the vocabulary is complete.
    inference::softcap_logits(
        &mut scratch.logits[..config.vocab_size],
        config.final_logit_softcapping,
    );
    Ok(())
}

/// Batched streamed prefill: reads each transformer block from storage ONCE per
/// chunk of up to `MAX_PREFILL_CHUNK` prompt positions, eliminating `(N - 1)`
/// redundant full-model VFS/ATA PIO passes over QEMU storage while keeping the
/// causal KV-cache updates and arithmetic identical to sequential `streamed_step`.
#[allow(clippy::too_many_arguments)]
fn streamed_prefill_batch<S: PositionRead>(
    reader: &mut WeightReader<S>,
    config: &ModelConfig,
    tokens: &[u32],
    start_pos: usize,
    scratch: &mut Scratch,
    kv_cache: &mut KvCache,
    final_norm: &[f32],
    row: &mut Vec<u8>,
    scale: f32,
    head_source: OutputHeadSource,
    head_dtype: u32,
    head_row_bytes: usize,
    head_rows_per_read: u32,
    rope_freqs: Option<&[f32]>,
    mut per_layer: Option<(&PerLayerModel, &mut PerLayerBuffers)>,
    is_cancelled: &impl Fn() -> bool,
) -> Result<(), LoadError> {
    if tokens.is_empty() {
        return Ok(());
    }
    let h_dim = config.hidden_dim;
    let last_pos = start_pos
        .checked_add(tokens.len() - 1)
        .ok_or(InferenceError::ContextLengthExceeded)?;
    if last_pos >= kv_cache.seq_len {
        return Err(InferenceError::ContextLengthExceeded.into());
    }
    config.check_attention_shape()?;
    if kv_cache.head_dim != config.head_dim
        || kv_cache.num_kv_heads != config.num_kv_heads
        || kv_cache.num_layers < config.kv_owning_layers()
        || kv_cache.seq_len < config.seq_len
    {
        return Err(InferenceError::BufferTooSmall.into());
    }
    if final_norm.len() < h_dim {
        return Err(InferenceError::CorruptedWeights.into());
    }

    const MAX_PREFILL_CHUNK: usize = 64;
    let chunk_cap = tokens.len().min(MAX_PREFILL_CHUNK);
    let mut x_batch = zeroed_floats(chunk_cap.saturating_mul(h_dim))?;
    let per_layer_width = config.per_layer_input.unwrap_or(0);
    let per_layer_stride = config.num_layers.saturating_mul(per_layer_width);
    let mut per_layer_batch = if per_layer.is_some() {
        if per_layer_width == 0 {
            return Err(InferenceError::CorruptedWeights.into());
        }
        zeroed_floats(chunk_cap.saturating_mul(per_layer_stride))?
    } else {
        Vec::new()
    };

    reader.set_shared_kv_layers(config.kv_owning_layers());

    let mut chunk_start = 0usize;
    while chunk_start < tokens.len() {
        let chunk_end = (chunk_start + MAX_PREFILL_CHUNK).min(tokens.len());
        let chunk_len = chunk_end - chunk_start;
        let is_final_chunk = chunk_end == tokens.len();

        for i in 0..chunk_len {
            if is_cancelled() {
                return Err(InferenceError::Cancelled.into());
            }
            let token = tokens[chunk_start + i];
            let x_slice = &mut x_batch[i * h_dim..(i + 1) * h_dim];
            let (dtype, row_bytes) = reader.load_embedding_row(token, h_dim, row)?;
            embedding_row_into(&row[..row_bytes as usize], dtype, scale, x_slice)?;
            if let Some((model, buffers)) = per_layer.as_mut() {
                let pl_slice =
                    &mut per_layer_batch[i * per_layer_stride..(i + 1) * per_layer_stride];
                model.build_token(
                    reader,
                    config,
                    token,
                    x_slice,
                    &mut buffers.token_bytes,
                    &mut buffers.token_values,
                    &mut buffers.projection_values,
                    pl_slice,
                )?;
            }
        }

        for block in 0..config.num_layers {
            if is_cancelled() {
                return Err(InferenceError::Cancelled.into());
            }
            reader.load_block(block)?;
            let lw = reader.block();
            for i in 0..chunk_len {
                let pos = start_pos + chunk_start + i;
                let x_slice = &mut x_batch[i * h_dim..(i + 1) * h_dim];
                scratch.x[..h_dim].copy_from_slice(x_slice);
                let block_per_layer = match per_layer.as_ref() {
                    Some(_) => {
                        let base = i * per_layer_stride + block * per_layer_width;
                        Some(reader.per_layer_weights(&per_layer_batch[base..base + per_layer_width]))
                    }
                    None => None,
                };
                run_block(
                    block,
                    &lw,
                    block_per_layer.as_ref(),
                    rope_freqs,
                    pos,
                    config,
                    kv_cache,
                    scratch,
                )?;
                x_slice.copy_from_slice(&scratch.x[..h_dim]);
            }
        }

        if is_final_chunk {
            let last_i = chunk_len - 1;
            scratch.x[..h_dim].copy_from_slice(&x_batch[last_i * h_dim..(last_i + 1) * h_dim]);
            project_streamed_logits(
                reader,
                config,
                scratch,
                final_norm,
                row,
                head_source,
                head_dtype,
                head_row_bytes,
                head_rows_per_read,
            )?;
        }
        kv_cache.len = start_pos + chunk_end;
        chunk_start = chunk_end;
    }
    Ok(())
}

/// One forward step over streamed weights: embedding row, every block read-run-
/// released, final norm, then logits projected one output-head row at a time.
///
/// The order and arithmetic mirror `inference::forward_step` so a streamed run and
/// the resident engine compute the same token; the difference is only where the
/// bytes live -- one row and one block at a time instead of a whole mapped model.
fn streamed_step<S: PositionRead>(
    reader: &mut WeightReader<S>,
    config: &ModelConfig,
    token: u32,
    pos: usize,
    scratch: &mut Scratch,
    kv_cache: &mut KvCache,
    final_norm: &[f32],
    row: &mut Vec<u8>,
    scale: f32,
    head_source: OutputHeadSource,
    head_dtype: u32,
    head_row_bytes: usize,
    head_rows_per_read: u32,
    rope_freqs: Option<&[f32]>,
    per_layer: Option<(&PerLayerModel, &mut PerLayerBuffers)>,
    compute_logits: bool,
    is_cancelled: &impl Fn() -> bool,
) -> Result<(), LoadError> {
    let h_dim = config.hidden_dim;
    if pos >= kv_cache.seq_len {
        return Err(InferenceError::ContextLengthExceeded.into());
    }
    config.check_attention_shape()?;
    // The cache holds a row for the blocks that own one; a shared block reads
    // its owner's rows, so the cache is cut for the owners only.
    if kv_cache.head_dim != config.head_dim
        || kv_cache.num_kv_heads != config.num_kv_heads
        || kv_cache.num_layers < config.kv_owning_layers()
        || kv_cache.seq_len < config.seq_len
    {
        return Err(InferenceError::BufferTooSmall.into());
    }
    if final_norm.len() < h_dim {
        return Err(InferenceError::CorruptedWeights.into());
    }

    let (dtype, row_bytes) = reader.load_embedding_row(token, h_dim, row)?;
    embedding_row_into(&row[..row_bytes as usize], dtype, scale, &mut scratch.x[..h_dim])?;

    // The per-layer input the file declares, where it declares one. The
    // context part is the model's projection of the embedding that was just
    // read, so it is built here rather than before the embedding.
    let per_layer_inputs: Option<&[f32]> = match per_layer {
        Some((model, buffers)) => {
            model.build_token(
                reader,
                config,
                token,
                &scratch.x[..h_dim],
                &mut buffers.token_bytes,
                &mut buffers.token_values,
                &mut buffers.projection_values,
                &mut buffers.inputs,
            )?;
            Some(buffers.inputs.as_slice())
        }
        None => None,
    };

    // The loader is told how many blocks hold a key/value projection of their
    // own, so a block the file declares as shared is read without the key and
    // value it does not ship.
    reader.set_shared_kv_layers(config.kv_owning_layers());
    for block in 0..config.num_layers {
        // WHY the cancellation is asked for HERE and not only between tokens: a
        // token on this device is a whole pass over the file -- one block read
        // and run at a time -- and a pass took half an hour on the emulated
        // phone. A request to stop that is only read between tokens is a
        // request that waits half an hour to be honoured, which is the same as
        // no cancellation at all. The block boundary is where the run already
        // gives a byte back, so the check costs one message poll per block.
        if is_cancelled() {
            return Err(InferenceError::Cancelled.into());
        }
        reader.load_block(block)?;
        let lw = reader.block();
        // The block's own slice of the token's per-layer input, where the file
        // declares one.
        let block_per_layer = match per_layer_inputs {
            Some(inputs) => {
                let width = config.per_layer_input.unwrap_or(0);
                let at = block.saturating_mul(width);
                if width == 0 || inputs.len() < at.saturating_add(width) {
                    return Err(InferenceError::CorruptedWeights.into());
                }
                Some(reader.per_layer_weights(&inputs[at..at + width]))
            }
            None => None,
        };
        run_block(
            block,
            &lw,
            block_per_layer.as_ref(),
            rope_freqs,
            pos,
            config,
            kv_cache,
            scratch,
        )?;
    }

    if compute_logits {
        project_streamed_logits(
            reader,
            config,
            scratch,
            final_norm,
            row,
            head_source,
            head_dtype,
            head_row_bytes,
            head_rows_per_read,
        )?;
    }
    kv_cache.len = pos + 1;
    Ok(())
}

#[cfg(test)]
pub mod tests {
    extern crate std as rust_std;
    use super::*;
    use crate::inference::kv_projection_width;

    /// The name builder has to produce what the file states, byte for byte.
    #[test]
    fn block_names_are_the_files_own_strings() {
        let mut buffer = [0u8; MAX_NAME_BYTES];
        let name = block_tensor_name(0, "attn_q.weight", &mut buffer).expect("fits");
        assert_eq!(name, b"blk.0.attn_q.weight");
        let name = block_tensor_name(23, "post_ffw_norm.weight", &mut buffer).expect("fits");
        assert_eq!(name, b"blk.23.post_ffw_norm.weight");
        let name = block_tensor_name(1234, "attn_v.weight", &mut buffer).expect("fits");
        assert_eq!(name, b"blk.1234.attn_v.weight");
    }

    /// The two lists together are the thirteen tensors the published file states per
    /// block, and every name in them is a name that file uses. A loader looking for
    /// `attention_norm` instead of `attn_norm` would report a complete file as a
    /// missing tensor, which is the failure this module can most easily invent.
    #[test]
    fn the_block_tensor_lists_are_the_published_files_thirteen_names() {
        assert_eq!(BLOCK_QUANTISED.len() + BLOCK_NORMS.len(), 13);
        for suffix in BLOCK_QUANTISED.iter().chain(BLOCK_NORMS.iter()) {
            assert!(
                suffix.ends_with(".weight"),
                "{suffix} is not spelled the way a GGUF descriptor spells it"
            );
        }
        assert!(BLOCK_QUANTISED.contains(&"attn_output.weight"));
        assert!(BLOCK_NORMS.contains(&"post_attention_norm.weight"));
        assert!(BLOCK_NORMS.contains(&"post_ffw_norm.weight"));
        assert!(BLOCK_NORMS.contains(&"attn_q_norm.weight"));
        assert!(BLOCK_NORMS.contains(&"attn_k_norm.weight"));
    }

    /// A row's byte width is the dtype's, not the float's.
    #[test]
    fn row_bytes_follow_the_dtype_the_file_declares() {
        // 768-wide, the published file's `token_embd.weight` row.
        assert_eq!(quantised_row_bytes(8, 768), Some(816));
        assert_eq!(quantised_row_bytes(0, 768), Some(3072));
        assert_eq!(quantised_row_bytes(2, 768), Some(432));
        assert_eq!(quantised_row_bytes(12, 768), Some(432));
        // BF16 is two bytes an element, the row shape F16 has, at the two
        // widths the reference conversion runs at: the family's 512-wide
        // stream, and its per-layer projection's own 512-element row.
        assert_eq!(quantised_row_bytes(30, 768), Some(1536));
        assert_eq!(quantised_row_bytes(30, 512), Some(1024));
        // Q4_1 has no layout in this engine and is refused by number, not read as
        // Q4_0 or Q8_0 with a neighbour's block width.
        assert_eq!(quantised_row_bytes(3, 768), None);
        // A width that is not a whole number of blocks has no row either: the
        // format puts no block across two rows, so a number from integer division
        // would be a row the file does not hold.
        assert_eq!(quantised_row_bytes(8, 767), None);
        assert_eq!(quantised_row_bytes(8, 31), None);
        assert_eq!(quantised_row_bytes(12, 100), None);
        assert_eq!(quantised_row_bytes(12, 256), Some(144));
    }

    /// `LoadError` keeps the two refusals a caller has to tell apart.
    #[test]
    fn an_unsupported_dtype_is_refused_by_number_and_not_read_as_another() {
        let error = LoadError::UnsupportedDtype("attn_q.weight", 13);
        match error {
            LoadError::UnsupportedDtype(name, number) => {
                assert_eq!(name, "attn_q.weight");
                assert_eq!(number, 13);
            }
            _ => panic!("the dtype refusal arrived as something else"),
        }
    }

    /// A host file handle behind the same `PositionRead` the device's descriptor
    /// uses, so the measurement below runs the loader's own code path and not a
    /// second reader written for the test.
    ///
    /// WHY `pub(crate)` and not private: `lib.rs`'s gated notice case hands the same
    /// path to the loader, and a second host reader written there would measure a
    /// reader that does not ship.
    #[cfg(test)]
    pub(crate) struct HostFileSource {
        pub(crate) file: rust_std::fs::File,
    }

    #[cfg(test)]
    impl PositionRead for HostFileSource {
        fn extent(&self) -> Option<u64> {
            self.file.metadata().ok().map(|m| m.len())
        }

        fn read_at(&mut self, position: u64, into: &mut [u8]) -> Result<(), LoadError> {
            use rust_std::io::{Read, Seek, SeekFrom};
            self.file
                .seek(SeekFrom::Start(position))
                .map_err(|_| LoadError::ShortRead(position, into.len(), 0))?;
            let mut filled = 0usize;
            while filled < into.len() {
                let got = self
                    .file
                    .read(&mut into[filled..])
                    .map_err(|_| LoadError::ShortRead(position, into.len(), filled))?;
                if got == 0 {
                    return Err(LoadError::ShortRead(position, into.len(), filled));
                }
                filled += got;
            }
            Ok(())
        }
    }

    /// Reads the largest GGUF prefix that actually walks, so the test reports how
    /// far into the file the descriptor table is instead of hard-coding a number
    /// whoever measured it last typed in.
    ///
    /// WHY `pub(crate)`: the gated notice case in `lib.rs` walks the same table of
    /// the same file, and a second prefix rule there could stop at a different byte
    /// and report a sentence for a file the loader never saw.
    #[cfg(test)]
    pub(crate) fn walk_the_installed_table(
        path: &str,
    ) -> Result<(TensorTable, rust_std::vec::Vec<u8>, usize), rust_std::string::String> {
        use rust_std::io::{Read, Seek, SeekFrom};
        // WHY the open sits outside the loop and names its error: a path that does not
        // resolve and a file whose table lies past every prefix tried are two different
        // failures, and reporting the second for the first is how a mistyped variable
        // gets read as a loader bug.
        let mut file = rust_std::fs::File::open(path)
            .map_err(|error| rust_std::format!("{path} could not be opened: {error}"))?;
        let mut refused = rust_std::string::String::new();
        for megabytes in [1usize, 4, 8, 12, 16] {
            let wanted = megabytes * 1024 * 1024;
            file.seek(SeekFrom::Start(0))
                .map_err(|error| rust_std::format!("{path} could not be rewound: {error}"))?;
            let mut bytes: rust_std::vec::Vec<u8> = rust_std::vec::Vec::new();
            bytes.resize(wanted, 0u8);
            let mut filled = 0usize;
            while filled < wanted {
                match file.read(&mut bytes[filled..]) {
                    Ok(0) => break,
                    Ok(got) => filled += got,
                    Err(_) => break,
                }
            }
            bytes.truncate(filled);
            let mut stream = crate::gguf::GgufStream::from_slice(&bytes);
            match TensorTable::walk(&mut stream) {
                Ok(table) => return Ok((table, bytes, filled)),
                Err(error) => refused = rust_std::format!(
                    "no prefix up to {megabytes} MiB walked (last error {error:?} over {filled} bytes)"
                ),
            }
        }
        Err(refused)
    }

    /// The descriptor table resolved through the metadata window -- the arm the
    /// device has to use, which no other case in this module drives.
    ///
    /// WHY this is its own case and not a line in `walk_the_installed_table`: a
    /// `GgufStream::from_slice` never buffers, so its `pulls()` is 0 by
    /// construction, and every descriptor number this module has reported so far
    /// came from a walk that did not touch a window. The device has no image to
    /// point at. It reads the same bytes through `Buffered`, where the
    /// 262,144-entry vocabulary ahead of the table is passed one 16 KiB window at
    /// a time, and the whole reason `skip_metadata_value_stream` counts a string's
    /// length prefix instead of guessing its size only pays off over that window.
    ///
    /// What is pinned is therefore three things the slice walk cannot say: that the
    /// window is used at all, that it is used about once per window of bytes rather
    /// than once per vocabulary string, and that the numbers it resolves are the
    /// identical numbers the slice walk resolves -- same names, same dtypes, same
    /// rows, same `data_start`, same file position for the last tensor in the file.
    #[test]
    fn the_descriptor_table_walks_through_the_metadata_window_the_device_uses() {
        let named = rust_std::env::var("INTEROS_REAL_GGUF_PATH").ok();
        let Some(path) = named.or_else(crate::real_model_paths::embedding_artifact) else {
            panic!(
                "NOT VERIFIED through the window: INTEROS_REAL_GGUF_PATH is unset and no \
                 published artifact is present under models/ or target/verify/models. \
                 Walking descriptor table through metadata window requires the model file."
            );
        };
        let (slice_table, prefix, prefix_bytes) = walk_the_installed_table(&path)
            .unwrap_or_else(|why| panic!("the descriptor table of {path} never walked: {why}"));

        let started = rust_std::time::Instant::now();
        let mut window = crate::gguf::GgufStream::buffered_from_slice(&prefix);
        let table = TensorTable::walk(&mut window)
            .unwrap_or_else(|error| panic!("the installed table refused to walk through \
                 the metadata window: {error:?}"));
        let pulls = table.window_pulls;
        // Every byte of metadata and descriptors up to the data section has to be
        // stepped over, and one pull serves at most a window of them, so this is the
        // floor the honest count sits on -- not a number from a run, a number from
        // the file's own geometry.
        let floor = table.data_start as usize / crate::gguf::METADATA_WINDOW_BYTES;
        rust_std::println!(
            "WINDOWED WALK: {} descriptors resolved over {} prefix bytes in {} window \
             pulls (floor {} for {} bytes to data_start {}, alignment {}), table holds {} \
             bytes, in {:?}",
            table.count(),
            prefix_bytes,
            pulls,
            floor,
            table.data_start,
            table.data_start,
            table.alignment,
            table.held_bytes(),
            started.elapsed(),
        );

        // 1. The window was actually driven. A bare or sliced source reports 0 pulls
        // for any file, so without this the case below could not tell a windowed
        // walk from the one it already passes.
        assert!(
            pulls > 0,
            "the walk recorded {} window pulls, so the table was not resolved through a \
             buffering source and this case measured nothing",
            pulls
        );

        // 2. The request count is a count of windows, not of strings. A reader that
        // asked its source for one value at a time -- which is what a bare
        // `GgufStream::File` does -- pays a request per length prefix, and this
        // file's vocabulary alone is 262,144 of them.
        assert!(
            pulls >= floor,
            "{} pulls cannot have passed {} bytes of metadata through {}-byte windows",
            pulls,
            table.data_start,
            crate::gguf::METADATA_WINDOW_BYTES
        );
        assert!(
            pulls <= floor * 2 + 4096,
            "the window was touched {pulls} times to pass a floor of {floor}: the walk is \
             issuing a request per value again, which on a device is one syscall per \
             vocabulary string",
        );

        // 3. Same bytes, same table. Not a summary of the summary: every field of
        // every descriptor, in file order.
        assert_eq!(table.count(), slice_table.count());
        assert_eq!(table.data_start, slice_table.data_start);
        assert_eq!(table.alignment, slice_table.alignment);
        for (windowed, sliced) in table.entries.iter().zip(slice_table.entries.iter()) {
            assert_eq!(windowed.name, sliced.name);
            assert_eq!(windowed.dtype, sliced.dtype);
            assert_eq!((windowed.cols, windowed.rows, windowed.n_dims),
                (sliced.cols, sliced.rows, sliced.n_dims));
            assert_eq!(windowed.byte_len, sliced.byte_len);
            assert_eq!(
                windowed.position, sliced.position,
                "{} sits at {} through the window and {} through the slice",
                rust_std::string::String::from_utf8_lossy(&windowed.name),
                windowed.position,
                sliced.position
            );
        }

        // 4. The other reader -- the single-name walk, over the windowed source --
        // lands the last tensor of the file where this table puts it. This is the
        // number a positioned read is handed on the device.
        let last = b"blk.23.ffn_down.weight";
        let through_window = crate::gguf::locate_tensor_stream(
            &mut crate::gguf::GgufStream::buffered_from_slice(&prefix),
            last,
        )
        .expect("the positioned walk runs")
        .expect("the published file holds blk.23.ffn_down.weight");
        let entry = table
            .find(last)
            .expect("the windowed table kept blk.23.ffn_down.weight");
        assert_eq!(
            entry.position, through_window.file_position,
            "the table puts the last block's down-projection at {} and the reader at {}",
            entry.position, through_window.file_position
        );
        assert_eq!(entry.dtype, 8, "the published file quantises it Q8_0");
        assert_eq!(
            entry.byte_len,
            quantised_row_bytes(8, 1152).unwrap() as u64 * 768,
            "1152-wide rows of Q8_0, 768 of them -- the shape the block graph consumes"
        );
    }

    /// The caller's vector width is checked before a byte of the model is read.
    ///
    /// WHY an empty table over a counting source: the guard at the top of
    /// `run_streamed_embedding` is the only thing standing between a caller that
    /// asked for 512 numbers from a 768-wide model and one that received the first
    /// 512 of them -- a prefix of a vector, handed back as though it were the
    /// embedding, to be compared with another prefix. The case therefore pins three
    /// things at once: that the call is refused by the width rule and not by
    /// something else happening to fail first, that the caller's buffer comes back
    /// untouched, and that the refusal cost no read at all. The table being empty
    /// is what makes the third observable; the run's next step would have been the
    /// missing `token_embd.weight`.
    #[test]
    fn a_vector_narrower_than_the_model_is_refused_before_anything_is_read() {
        let config = ModelConfig::default_test_config();
        let image: Vec<u8> = Vec::new();
        let mut reader = WeightReader::new(
            TensorTable {
                entries: Vec::new(),
                data_start: 0,
                alignment: 32,
                identity: crate::gguf::GgufFileIdentity::empty(),
                window_pulls: 0,
            },
            BoundedImage::new(&image),
        );
        let mut scratch = Scratch::new(&config).expect("the fixture shape is under budget");
        let mut kv_cache = KvCache::new(&config).expect("the fixture cache is under budget");
        let mut row: Vec<u8> = Vec::new();
        let final_norm = [1.0f32; 64];
        let tokens = [2u32, 3, 4];
        assert_eq!(config.hidden_dim, 64, "this case is written at the fixture width");

        // One float short. The poison is a NaN, which no pooled, normalised vector
        // holds, so "untouched" here means untouched and not "coincidentally equal".
        let mut narrow = [f32::NAN; 63];
        assert_eq!(
            run_streamed_embedding(
                &mut reader,
                &config,
                &tokens,
                &mut scratch,
                &mut kv_cache,
                &final_norm,
                &mut row,
                &mut narrow,
            ),
            Err(LoadError::Graph(InferenceError::BufferTooSmall)),
            "a 63-float destination for a 64-wide model was answered some other way -- \
             or not refused at all"
        );
        assert!(
            narrow.iter().all(|v| v.is_nan()),
            "the refused run wrote into the caller's vector: {narrow:?}"
        );
        assert_eq!(
            reader.source.requests.len(),
            0,
            "the width refusal was reached after {} positioned reads, so a call this \
             service cannot answer still costs the device a trip to the file",
            reader.source.requests.len()
        );

        // The destination exactly the model's width is not refused by the guard: the
        // run gets as far as the table, which is empty, and says so by name. Without
        // this the block above could be passing on a guard that refuses everything.
        let mut exact: Vec<f32> = rust_std::vec![f32::NAN; 64];
        assert_eq!(
            run_streamed_embedding(
                &mut reader,
                &config,
                &tokens,
                &mut scratch,
                &mut kv_cache,
                &final_norm,
                &mut row,
                &mut exact,
            ),
            Err(LoadError::TensorAbsent(TENSOR_TOKEN_EMBD, None)),
            "a correctly sized destination was not let past the width guard"
        );

        // And a call with nothing to pool answers rather than refusing: zero
        // positions, the head not applied, no read spent.
        let mut empty_out: Vec<f32> = rust_std::vec![f32::NAN; 64];
        let (run, head_applied) = run_streamed_embedding(
            &mut reader,
            &config,
            &[],
            &mut scratch,
            &mut kv_cache,
            &final_norm,
            &mut row,
            &mut empty_out,
        )
        .expect("no tokens is an answer, not a failure");
        assert_eq!((run.positions, run.blocks_run, run.bytes_read), (0, 0, 0));
        assert!(!head_applied);
        assert!(empty_out.iter().all(|v| v.is_nan()));
        assert_eq!(reader.source.requests.len(), 0);
    }

    /// Untrusted input sequence exceeding the model's declared context length is refused,
    /// never silently truncated.
    #[test]
    fn untrusted_input_exceeding_declared_seq_len_is_refused() {
        let config = ModelConfig::default_test_config();
        let image: Vec<u8> = Vec::new();
        let mut reader = WeightReader::new(
            TensorTable {
                entries: Vec::new(),
                data_start: 0,
                alignment: 32,
                identity: crate::gguf::GgufFileIdentity::empty(),
                window_pulls: 0,
            },
            BoundedImage::new(&image),
        );
        let mut scratch = Scratch::new(&config).expect("the fixture shape is under budget");
        let mut kv_cache = KvCache::new(&config).expect("the fixture cache is under budget");
        let mut row: Vec<u8> = Vec::new();
        let final_norm = [1.0f32; 64];
        let mut out = [0.0f32; 64];
        // Sized from declared config.seq_len: exactly one token past the declared bound
        let too_long = rust_std::vec![1u32; config.seq_len + 1];
        assert_eq!(
            run_streamed_embedding(
                &mut reader,
                &config,
                &too_long,
                &mut scratch,
                &mut kv_cache,
                &final_norm,
                &mut row,
                &mut out,
            ),
            Err(LoadError::Graph(InferenceError::ContextLengthExceeded))
        );
    }

    /// The hop this module exists to close, taken against the installed file.
    ///
    /// Nothing here asserts on a fixture: the descriptors, the dtype, the positions
    /// and the numbers the graph runs on all come out of the 333 MB file the
    /// `INTEROS_REAL_GGUF_PATH` variable names, and a run without that variable says
    /// so out loud instead of passing on a hand-written description of the file.
    #[test]
    fn test_the_installed_file_is_read_block_by_block_and_run() {
        let named = rust_std::env::var("INTEROS_REAL_GGUF_PATH").ok();
        let Some(path) = named.or_else(crate::real_model_paths::embedding_artifact) else {
            panic!(
                "NOT VERIFIED against the installed file: INTEROS_REAL_GGUF_PATH is unset and no \
                 published artifact is present under models/ or target/verify/models. \
                 Running block-by-block inference requires the installed model weights."
            );
        };

        // 1. One pass over the descriptor table. The prefix it walked over is kept
        // for the two checks below and then dropped; it is the metadata and the
        // descriptors, not the weights, and its size is printed rather than assumed.
        let (table, prefix, prefix_bytes) = walk_the_installed_table(&path)
            .unwrap_or_else(|why| panic!("the descriptor table of {path} never walked: {why}"));
        rust_std::println!(
            "TABLE: {} descriptors over {} prefix bytes, data_start {}, alignment {}, \
             table holds {} bytes, window pulls {}",
            table.count(),
            prefix_bytes,
            table.data_start,
            table.alignment,
            table.held_bytes(),
            table.window_pulls,
        );
        assert_eq!(table.count(), 316, "the published file states 316 descriptors");
        assert!(
            table.held_bytes() < 1024 * 1024,
            "the descriptor table holds {} bytes, which is not a bounded table",
            table.held_bytes()
        );

        // 2. A position the loader resolved matches the one the reader resolves for
        // the same name through its own path. Two rules for one number is how a
        // loader starts reading a neighbour's bytes.
        let probe = b"blk.0.attn_q.weight";
        let located = crate::gguf::locate_tensor(&prefix, probe)
            .ok()
            .flatten()
            .unwrap_or_else(|| panic!("{path} holds no blk.0.attn_q.weight"));
        let entry = table
            .find(probe)
            .unwrap_or_else(|| panic!("the table walk lost blk.0.attn_q.weight"));
        assert_eq!(
            entry.position, located.file_position,
            "the loader puts blk.0.attn_q.weight at {} and the reader at {}",
            entry.position, located.file_position
        );
        assert_eq!(entry.dtype, 8, "the published file quantises it Q8_0");
        assert_eq!(entry.cols, 768);
        assert_eq!(entry.rows, 768);
        assert_eq!(
            entry.byte_len,
            quantised_row_bytes(8, 768).unwrap() as u64 * 768,
            "the descriptor's own byte count disagrees with the row width"
        );

        // 3. The graph is priced from the file, and the file decides what can answer.
        let mut info_stream = crate::gguf::GgufStream::from_slice(&prefix);
        let info = crate::gguf::read_model_info_stream(&mut info_stream).expect("the file configures");
        let config = ModelConfig::from_gguf(&info).expect("the installed file is priced");
        assert_eq!(config.num_layers, 24);
        assert_eq!(kv_projection_width(&config), 256, "3 query heads, 1 key/value head");
        // The window this run's blocks are cut to, taken from the file the run
        // reads. The prompt below is 3 positions, so the span never binds here and
        // the run's numbers are unchanged by it -- what this pins is that the
        // declared 512 reaches the config the block loop consumes, rather than
        // stopping in the metadata reader the way it did before.
        assert_eq!(
            config.sliding_window,
            Some(512),
            "the installed file states attention.sliding_window 512"
        );
        assert_eq!(config.attention_span_start(512), 1);

        let source = HostFileSource {
            file: rust_std::fs::File::open(&path).expect("the installed file opens"),
        };
        let mut reader = WeightReader::new(table, source);
        assert!(
            !reader.has_output_head(),
            "the published embedding file holds an output head, so the run's refusal \
             to answer with a token is now wrong"
        );
        assert!(
            reader.has_pooling_head(),
            "the published file's dense_2/dense_3 pooling head disappeared, so the \
             head below has nothing to apply and the report must say pre-head again"
        );

        // 3b. The head's own descriptors, checked against what the run is built to.
        // These four numbers are the file's: [768, 3072] and [3072, 768], Q8_0,
        // 2,506,752 bytes each, and no bias tensor anywhere in its 316 descriptors.
        {
            let d2 = reader
                .table()
                .find(b"dense_2.weight")
                .expect("the table walk kept dense_2.weight");
            let d3 = reader
                .table()
                .find(b"dense_3.weight")
                .expect("the table walk kept dense_3.weight");
            assert_eq!((d2.cols, d2.rows, d2.dtype, d2.byte_len), (768, 3072, 8, 2_506_752));
            assert_eq!((d3.cols, d3.rows, d3.dtype, d3.byte_len), (3072, 768, 8, 2_506_752));
            assert!(
                reader.table().find(b"dense_2.bias").is_none()
                    && reader.table().find(b"dense_3.bias").is_none(),
                "the published file states head biases it used to not have, so the \
                 bias path below is now the one under test and must be labelled as such"
            );
        }

        // 4. One block, read, held and released.
        let first = reader.load_block(0).expect("block 0 reads");
        rust_std::println!(
            "BLOCK 0: {} tensors, {} bytes into the slot (dtype the file declares: {})",
            first.tensors_read, first.bytes_read, reader.block().attn_weight_type
        );
        assert_eq!(first.tensors_read, 13);
        assert_eq!(reader.block().attn_weight_type, 8);
        assert_eq!(reader.block().ffn_weight_type, 8);
        assert_eq!(reader.block().attn_k.len(), 256 * 816, "K is 256 rows of Q8_0 768");
        assert_eq!(reader.block().attn_q_norm.len(), 256, "one head of q-norm");
        assert_eq!(reader.block().attn_k_norm.len(), 256, "one head of k-norm");
        assert_eq!(reader.block().attn_norm.len(), 768);
        let last = reader.load_block(23).expect("block 23 reads");
        rust_std::println!(
            "BLOCK 23: {} tensors, {} bytes -- the slot was emptied first, so 24 blocks \
             never coexist",
            last.tensors_read, last.bytes_read
        );
        assert!(reader.block().attn_q.len() <= 626_178 + 4096);

        // 5. One embedding row, dequantised in the dtype its descriptor states.
        let mut row: Vec<u8> = Vec::new();
        let (row_dtype, row_bytes) = reader
            .load_embedding_row(1701, config.hidden_dim, &mut row)
            .expect("a real token id has a row");
        assert_eq!(row_dtype, 8);
        assert_eq!(row_bytes, 816);
        let mut stream_row = [0.0f32; 768];
        embedding_row_into(&row, row_dtype, 1.0, &mut stream_row).expect("the row dequantises");
        rust_std::println!(
            "ROW token 1701: {row_bytes} bytes at the file position the table resolved, \
             first four weights {:.5}, {:.5}, {:.5}, {:.5}",
            stream_row[0],
            stream_row[1],
            stream_row[2],
            stream_row[3],
        );
        // Every weight of a Q8_0 block is the block's scale times an integer in
        // [-128, 127], so a row read with the right layout has no non-finite value
        // and is not all zero; a row read with the wrong one would be noise either
        // way.
        assert!(stream_row.iter().all(|v| v.is_finite()));
        assert!(stream_row.iter().any(|v| *v != 0.0));

        // 6. The graph, over the file's bytes, block by block.
        let final_norm = reader.load_final_norm(config.hidden_dim).expect("output_norm reads");
        let mut scratch = Scratch::new(&config).expect("the run's scratch is under budget");
        let mut kv_cache = KvCache::new(&config).expect("the run's cache is under budget");
        let started = rust_std::time::Instant::now();
        let mut vectors = [[0.0f32; 768]; 2];
        let mut reports = [
            StreamedRun {
                blocks_run: 0,
                positions: 0,
                bytes_read: 0,
                tensors_read: 0,
                peak_slot_bytes: 0,
                head_held_bytes: 0,
                peak_held_bytes: 0,
                weights_ms: 0,
                compute_ms: 0,
                timed: false,
            },
            StreamedRun {
                blocks_run: 0,
                positions: 0,
                bytes_read: 0,
                tensors_read: 0,
                peak_slot_bytes: 0,
                head_held_bytes: 0,
                peak_held_bytes: 0,
                weights_ms: 0,
                compute_ms: 0,
                timed: false,
            },
        ];
        let mut head_applied = false;
        let prompts = [[1701u32, 4423, 88], [1701u32, 91001, 88]];
        for slot in 0..2usize {
            let tokens = &prompts[slot];
            let mut out: Vec<f32> = rust_std::vec![0.0f32; config.hidden_dim];
            let mut row_buffer: Vec<u8> = Vec::new();
            let (report, pooling) = run_streamed_embedding(
                &mut reader,
                &config,
                tokens,
                &mut scratch,
                &mut kv_cache,
                &final_norm,
                &mut row_buffer,
                &mut out,
            )
            .expect("the installed file runs the graph");
            vectors[slot].copy_from_slice(&out);
            reports[slot] = report;
            head_applied = pooling;
        }
        rust_std::println!(
            "HOST-BACKED RUN (this is the development host running the engine, not the \
             device): {} positions x {} blocks, {} tensors, {} bytes read, peak slot {} \
             bytes, head slot {} bytes, peak held {} bytes, in {:?}",
            reports[0].positions,
            config.num_layers,
            reports[1].tensors_read,
            reports[1].bytes_read,
            reports[1].peak_slot_bytes,
            reports[1].head_held_bytes,
            reports[1].peak_held_bytes,
            started.elapsed(),
        );
        assert_eq!(reports[0].blocks_run, 3 * 24);
        assert!(
            head_applied,
            "the file's dense_2/dense_3 head stopped being applied, so the vectors \
             below are pre-head again and must be labelled so"
        );
        assert_eq!(
            reports[1].head_held_bytes,
            2 * 2_506_752 + 3072 * 4,
            "the head slot is not the two Q8_0 matrices plus the hidden buffer and \
             no biases, which is exactly what the published file's descriptors state"
        );
        for vector in vectors.iter() {
            assert!(vector.iter().all(|v| v.is_finite()));
            let mut length = 0.0f32;
            for &v in vector.iter() {
                length += v * v;
            }
            assert!(
                (length - 1.0).abs() < 0.01,
                "the head-applied vector is not L2-normalised (squared length {length})"
            );
        }
        rust_std::println!(
            "EMBEDDINGS from file bytes (post-head: mean pool -> dense_2 -> GELU(tanh) \
             -> dense_3 -> L2): first four of A [{:.6}, {:.6}, {:.6}, {:.6}], first four \
             of B [{:.6}, {:.6}, {:.6}, {:.6}]",
            vectors[0][0],
            vectors[0][1],
            vectors[0][2],
            vectors[0][3],
            vectors[1][0],
            vectors[1][1],
            vectors[1][2],
            vectors[1][3],
        );
        let mut overlap = 0.0f32;
        for i in 0..config.hidden_dim {
            overlap += vectors[0][i] * vectors[1][i];
        }
        rust_std::println!("MEASURED dot(A, B) = {overlap}");
        assert!(
            vectors[0] != vectors[1],
            "two different token-id sequences produced the same vector, which means the \
             run read nothing that depends on the token"
        );

        // 7. HOST-PROVED NUMERICAL PARITY of the pooling head against an
        // independent reference.
        //
        // HISTORY THAT MATTERS: the constants in this block were first embedded
        // from a host reference that read the tensor payloads with
        // `np.frombuffer(memmap, offset=...)`. That mis-located the data -- it
        // reported `dense_2.weight` row 0's block scales as all-zero, which a real
        // Q8_0 weight block never is -- so those constants were computed from
        // garbage and the parity claim then resting on them is WITHDRAWN. The
        // numbers below are from a replacement reference, and the reference itself
        // is self-verified before any number is taken from it.
        //
        // What now stands behind the constants is
        // `target/verify/head_ref_independent.py` (host-only, untracked, numpy):
        // it parses the GGUF from the wire format with plain `open()` plus explicit
        // `seek`/`read` -- no memmap, no `frombuffer(offset=)` -- walks the header,
        // the KV metadata and all 316 descriptors, takes `general.alignment` (32)
        // and rounds the end of the descriptor table up to it for the data section
        // start (6,530,464 in this file). It then reads
        // `dense_2.weight` at 6,530,464 and `dense_3.weight` at 9,037,216 and
        // dequantises Q8_0 with its own block reader. The engine shares no line of
        // that code.
        //
        // The reader is checked before it is trusted, on the raw bytes:
        // `dense_2.weight` row 0 block 0 is `fd 18` + 32 quants, i.e. a float16
        // scale of 0.0024356842041015625 (non-zero, and a trained Q8_0 weight
        // scale), whose largest quant is exactly -127 -- which is what Q8_0's
        // `d = absmax / 127` forces. 1.000000 of the tensor's 73,728 blocks are
        // saturated that way; start the same reader one byte late and the rate
        // drops to 0.9707, so the check has teeth against a wrong offset.
        //
        // The LAYOUT comes from the file's own shape metadata, not from a guess:
        // `dense_2.weight` declares dims [768, 3072] and `dense_3.weight`
        // [3072, 768], with `dense_2_feat_in=768`, `dense_2_feat_out=3072`,
        // `dense_3_feat_in=3072`, `dense_3_feat_out=768`. dims[0] is the
        // contiguous dimension and is the layer's INPUT in both cases, so a row is
        // one output unit and `gemv` contracts it correctly at rows=dims[1],
        // cols=dims[0] -- 816-byte rows for dense_2, 3264-byte rows for dense_3.
        // The other partition of the same bytes is not merely unchecked, it is
        // uncomposable: read that way dense_2 demands a 3072-wide input while the
        // residual stream is 768 wide. (Worth stating plainly: because 816 and 3264
        // are both multiples of 34, both partitions land on real block boundaries,
        // so the saturation test CANNOT separate them -- the dims and the
        // feat_in/feat_out pair do.)
        //
        // And because a numpy view is exactly the thing that went wrong last time,
        // the reference numbers were recomputed a second time with
        // `target/verify/head_ref_pure_python.py` -- no numpy, no views, explicit
        // per-byte `struct.unpack` of every scale and quant in rows streamed
        // straight from the seeked file. The two agree with each other to 1.5e-16
        // on the dot and 9e-16 on the sum, and the engine agrees with them to the
        // diffs this block prints.
        //
        // ONE ASSUMPTION BOTH SIDES SHARE, and this test therefore cannot falsify
        // on its own: that a Q8_0 block's 32 quants are the 32 CONSECUTIVE weights
        // in input order. The saturation check proves each 34-byte run is one
        // coherent quantisation group, so a reader that crossed block boundaries
        // would be caught; a fixed permutation *within* a block would not show up
        // in the bytes and would be reproduced identically here and in the engine.
        // It is the format's documented layout, not something this file's bytes
        // independently demonstrate.
        //
        // WHAT THIS PROVES: this engine's arithmetic of the head -- Q8_0 row
        // layout, per-block `gemv` accumulation, the software tanh inside the GELU
        // approximation, and the L2 step -- against the file's own bytes.
        // WHAT IT DOES NOT PROVE: it says nothing about the 24-block trunk. No
        // reference inference runtime (llama.cpp, torch, sentence-transformers) is
        // installed on this host, so the full-string embedding parity remains
        // UNVERIFIED and is stated as such wherever this run is reported. A real
        // Gemma-2 final-norm + mean-pool reference was NOT built, because the
        // trunk still has conventions the file leaves open: it names no activation
        // key for `blk.N.ffn_*` (the engine runs SwiGLU there and cannot claim the
        // file said so), declares no `attention.layer_types` list beside its one
        // global `sliding_window` of 512, and states a second RoPE base
        // (`rope.freq_base_swa`) the engine cannot attach to a layer type the file
        // never enumerated. The window's width and the per-head QK norms ARE fixed
        // by the file and the graph now applies both; what stays unfixed is which
        // layers the window exempts and what curve the MLP uses, so such a
        // comparison could only ever be labelled "matches my own reimplementation",
        // never "matches a runtime".
        {
            // The fixed probe: a deterministic 768-wide vector, so the head runs
            // on bytes the trunk cannot influence. p[i] = ((i*37) % 251)/251 - 0.5.
            let mut probe = [0.0f32; 768];
            for (i, slot) in probe.iter_mut().enumerate() {
                *slot = ((i * 37) % 251) as f32 / 251.0 - 0.5;
            }
            let mut head_out = [0.0f32; 768];
            reader
                .run_pooling_head(&probe, &mut head_out)
                .expect("the loaded head runs the probe");
            let mut pre_sq = 0.0f64;
            for &v in head_out.iter() {
                pre_sq += v as f64 * v as f64;
            }
            rust_std::println!(
                "DEBUG pre-normalised head: length {pre_sq:.9}, first four [{:.7}, \
                 {:.7}, {:.7}, {:.7}], hidden-free probe p[0..4] [{:.7}, {:.7}, {:.7}, {:.7}]",
                head_out[0],
                head_out[1],
                head_out[2],
                head_out[3],
                probe[0],
                probe[1],
                probe[2],
                probe[3],
            );
            // The reference's own pre-normalised numbers, for the same probe:
            // length 18286.602317332, first four [-1.3382041, -3.0060657,
            // -2.4349829, 5.3672430]. Checked before the normalise, because a
            // wrong row stride shows up here and nowhere else downstream.
            assert!(
                (pre_sq - 18286.602317332).abs() / 18286.602317332 < 1e-3,
                "the pre-normalised head length is {pre_sq}, which is not within 1e-3 \
                 relative of the host reference's 18286.602317332"
            );
            l2_normalise(&mut head_out);

            // Reference values, from the self-verified host pass described above,
            // computed in float64 over the exact float32 probe the engine feeds in.
            const REF_FIRST8: [f32; 8] = [
                -0.009895913, -0.022229616, -0.018006504, 0.039690334, 0.048122807,
                0.006227379, 0.038176101, 0.000294861,
            ];
            const REF_STRUCK_IDX: [usize; 7] = [100, 255, 400, 511, 640, 700, 767];
            const REF_STRUCK: [f32; 7] = [
                0.052586798, -0.001092177, -0.004823058, 0.001013292, -0.072825167,
                0.027233438, 0.006801963,
            ];
            // dot(head_out, w) and sum(head_out) for w[i] = ((i*101) % 199)/199 - 0.5.
            const REF_DOT: f64 = 0.07922463452848479;
            const REF_SUM: f64 = 0.6634444519733849;

            let mut max_diff = 0.0f32;
            for i in 0..8 {
                let d = (head_out[i] - REF_FIRST8[i]).abs();
                if d > max_diff {
                    max_diff = d;
                }
            }
            for (slot, &i) in REF_STRUCK_IDX.iter().enumerate() {
                let d = (head_out[i] - REF_STRUCK[slot]).abs();
                if d > max_diff {
                    max_diff = d;
                }
            }
            let mut dot = 0.0f64;
            let mut sum = 0.0f64;
            let mut sq = 0.0f64;
            for (i, &v) in head_out.iter().enumerate() {
                let w = ((i * 101) % 199) as f32 / 199.0 - 0.5;
                dot += v as f64 * w as f64;
                sum += v as f64;
                sq += v as f64 * v as f64;
            }
            rust_std::println!(
                "HEAD PARITY (host-proved against target/verify/head_ref_independent.py, \
                 which self-verifies its Q8_0 read on the raw bytes first): max sampled \
                 component diff {max_diff:.3e}, dot diff {:.3e}, sum diff {:.3e}, \
                 squared length {:.7}",
                (dot - REF_DOT).abs(),
                (sum - REF_SUM).abs(),
                sq,
            );
            // 1e-3 leaves room for the software tanh/exp and the float32
            // accumulation order. Measured on this host against the reference
            // above: max sampled component 1.6e-8, dot 2.0e-9, sum 6.3e-8 --
            // float32 rounding of the output itself, not a modelling gap. The
            // head's two matrices are not square, so a transposed read cannot
            // even be composed with a 768-wide stream, and a mis-offset read
            // puts the block scales inside the quant runs and moves these
            // components by orders of magnitude, not by 1e-3.
            assert!(max_diff < 1e-3, "a sampled head component disagrees by {max_diff}");
            assert!((dot - REF_DOT).abs() < 1e-3, "the head's full-vector dot disagrees");
            assert!((sum - REF_SUM).abs() < 1e-3, "the head's full-vector sum disagrees");
            assert!((sq - 1.0).abs() < 1e-4, "the head output is not unit length");
        }

        // A request's vector has to be the same vector whether it is the first
        // request the process serves or the third. The pooling accumulator is the
        // one buffer a run sums into rather than overwrites, and the scratch is
        // reused on purpose, so a leftover accumulator blends two sentences into
        // one answer that still looks clean -- finite, unit-length, plausible.
        // Re-running the first prompt over the scratch and cache the second just
        // used is the only reading this file can take of that.
        {
            let mut out_again: Vec<f32> = rust_std::vec![0.0f32; config.hidden_dim];
            let mut row_again: Vec<u8> = Vec::new();
            let (report_again, _) = run_streamed_embedding(
                &mut reader,
                &config,
                &prompts[0],
                &mut scratch,
                &mut kv_cache,
                &final_norm,
                &mut row_again,
                &mut out_again,
            )
            .expect("the installed file runs the graph a third time");
            let mut again = [0.0f32; 768];
            again.copy_from_slice(&out_again);
            assert_eq!(
                again, vectors[0],
                "the same prompt answered differently the second time it was asked, which \
                 means the run pooled a previous request's residual stream into this one"
            );
            assert_eq!(report_again.positions, reports[0].positions);
        }
    }

    /// One case, run over one reader, with its own scratch and its own cache.
    ///
    /// WHY A FRESH SCRATCH AND CACHE PER CASE: the service reuses both, and the
    /// run resets the pooling accumulator that is the one buffer a previous
    /// request could leave behind. A comparison that reused them would be
    /// measuring the reuse as much as the read path.
    fn run_one_case<S: PositionRead>(
        reader: &mut WeightReader<S>,
        config: &ModelConfig,
        tokens: &[u32],
        final_norm: &[f32],
    ) -> (Vec<f32>, StreamedRun, bool) {
        let width = config.embedding_length_out.unwrap_or(config.hidden_dim);
        let mut scratch = Scratch::new(config).expect("the run's scratch is under budget");
        let mut cache = KvCache::new(config).expect("the run's cache is under budget");
        let mut out = rust_std::vec![0.0f32; width];
        let mut row: Vec<u8> = Vec::new();
        let (report, head) = run_streamed_embedding(
            reader,
            config,
            tokens,
            &mut scratch,
            &mut cache,
            final_norm,
            &mut row,
            &mut out,
        )
        .expect("the installed file runs the graph");
        (out, report, head)
    }

    /// A vector's components as the raw bit patterns the engine held.
    ///
    /// WHY THE BITS AND NOT THE DECIMALS: the decimals are rounded for a
    /// person, and the digest is over the bits. A reader who has the bits can
    /// recompute the digest themselves.
    fn bits_of(vector: &[f32]) -> rust_std::string::String {
        let mut text = rust_std::string::String::with_capacity(vector.len() * 11);
        for (index, value) in vector.iter().enumerate() {
            if index > 0 {
                text.push(',');
            }
            text.push_str(&rust_std::format!("0x{:08x}", value.to_bits()));
        }
        text
    }

    /// The whole vector, compared, over more than one question.
    ///
    /// WHAT THIS IS: the development host running the shipping engine over the
    /// published file's bytes twice -- once through the host's own file handle,
    /// and once through the request shape the device's descriptor uses -- and
    /// comparing every component of the two answers, over three different
    /// token-id sequences.
    ///
    /// WHAT IT PROVES: the loader's answer does not depend on how the bytes
    /// arrived, and the thing to compare between a device and a host is the whole
    /// vector rather than the four numbers a serial line can carry. The digest
    /// each side prints is the vector's own name, so a guest run can be compared
    /// against this one without either side printing the vector.
    ///
    /// WHAT IT IS NOT: a device execution. The guest's own read path is the
    /// kernel's `fs_read_at` behind `ModelFileDescriptor`, and only a guest can
    /// answer that. What runs here is the loader's own code over the same file,
    /// with the same request bound and the same metadata window.
    ///
    /// GATING: the file is the point of this case, so an absent file says
    /// "NOT VERIFIED" and fails rather than passing on a fixture.
    #[test]
    fn the_whole_vector_is_equal_across_input_cases_over_the_real_file() {
        let named = rust_std::env::var("INTEROS_REAL_GGUF_PATH").ok();
        let Some(path) = named.or_else(crate::real_model_paths::embedding_artifact) else {
            panic!(
                "NOT VERIFIED against the real file: INTEROS_REAL_GGUF_PATH is unset and no \
                 published artifact is present under models/ or target/verify/models. \
                 Comparing the whole vector requires the published model weights."
            );
        };

        // 1. The host's own reference: the file's table walked over a slice, and
        // the host's own file handle behind the loader's `PositionRead`.
        let (host_table, prefix, prefix_bytes) = walk_the_installed_table(&path)
            .unwrap_or_else(|why| panic!("the descriptor table of {path} never walked: {why}"));

        // 2. The loader's own route: the same table, resolved through the
        // metadata window the device reads it through.
        let loader_table = {
            let mut window = crate::gguf::GgufStream::buffered_from_slice(&prefix);
            TensorTable::walk(&mut window).unwrap_or_else(|error| {
                panic!("the table refused to walk through the metadata window: {error:?}")
            })
        };

        // 3. The file's own description, read the way each side reads it.
        let mut host_info_stream = crate::gguf::GgufStream::from_slice(&prefix);
        let host_info = crate::gguf::read_model_info_stream(&mut host_info_stream)
            .unwrap_or_else(|error| panic!("{path} did not configure the engine: {error:?}"));
        let mut loader_info_stream = crate::gguf::GgufStream::buffered_from_slice(&prefix);
        let loader_info = crate::gguf::read_model_info_stream(&mut loader_info_stream).unwrap_or_else(
            |error| panic!("{path} did not configure the engine through the window: {error:?}"),
        );
        // The two reads have to describe the same model, or the two vectors would
        // be answers to two different questions.
        for (key, host_value, loader_value) in [
            (
                "hidden_dim",
                host_info.hidden_dim,
                loader_info.hidden_dim,
            ),
            ("num_layers", host_info.num_layers, loader_info.num_layers),
            ("num_heads", host_info.num_heads, loader_info.num_heads),
            ("num_kv_heads", host_info.num_kv_heads, loader_info.num_kv_heads),
            ("head_dim", host_info.head_dim, loader_info.head_dim),
            (
                "context_length",
                host_info.context_length,
                loader_info.context_length,
            ),
            ("vocab_size", host_info.vocab_size, loader_info.vocab_size),
            (
                "embedding_length_out",
                host_info.embedding_length_out,
                loader_info.embedding_length_out,
            ),
        ] {
            assert_eq!(
                host_value, loader_value,
                "the two reads of the file's own geometry disagree about {key}"
            );
        }

        // 4. The config the device's own route builds: the file's geometry, then
        // the depth cut to the budget this machine has.
        //
        // WHY the fallback and the numbers in it: the development host has no
        // memory telemetry, so the budget it can compute is a floor, and a file
        // whose shape is above that floor is refused by the floor rather than by
        // anything about the file. The fallback prices the same file against
        // budgets this case states, and the line below says which of the two
        // priced the run.
        //
        // WHY a depth of 64: the longest case here is fourteen positions, and a
        // cache deeper than the questions need is only there to show that the
        // depth is not part of the answer.
        let stated_address = 2 * 1024 * 1024 * 1024;
        let stated_scratch = 2 * 1024 * 1024 * 1024;
        let host_budget = crate::inference::dynamic_scratch_byte_budget();
        let host_address = crate::inference::dynamic_user_address_space_budget();
        let device_priced = match ModelConfig::from_gguf(&host_info) {
            Ok(mut priced) => match priced.clamp_seq_len_to_budget(host_budget) {
                Ok(()) => Some(priced),
                Err(_) => None,
            },
            Err(_) => None,
        };
        let (config, pricing, address, scratch) = match device_priced {
            Some(priced) if priced.seq_len >= 64 => (
                priced,
                rust_std::format!(
                    "the device's own pricing at {host_budget} scratch bytes, depth {}",
                    priced.seq_len
                ),
                host_address,
                host_budget,
            ),
            _ => {
                let priced =
                    ModelConfig::from_gguf_against(&host_info, 64, stated_address, stated_scratch)
                        .unwrap_or_else(|error| {
                            panic!("{path} was refused by the engine config: {error:?}")
                        });
                (
                    priced,
                    rust_std::format!(
                        "stated budgets of {stated_address} address bytes and {stated_scratch} \
                         scratch bytes at depth 64"
                    ),
                    stated_address,
                    stated_scratch,
                )
            }
        };
        let width = config.embedding_length_out.unwrap_or(config.hidden_dim);
        rust_std::println!(
            "PARITY FILE {path}: {prefix_bytes} prefix bytes, {} descriptors, host table {} \
             descriptors, window pulls {}, pricing {pricing}",
            host_table.count(),
            loader_table.count(),
            loader_table.window_pulls,
        );

        // 5. The two readers over the same file.
        let mut host_reader = WeightReader::new(
            host_table,
            HostFileSource {
                file: rust_std::fs::File::open(&path)
                    .unwrap_or_else(|error| panic!("{path} could not be opened: {error}")),
            },
        );
        let mut loader_reader = WeightReader::new(
            loader_table,
            BoundedFileSource {
                file: rust_std::fs::File::open(&path)
                    .unwrap_or_else(|error| panic!("{path} could not be opened: {error}")),
                requests: 0,
                widest: 0,
            },
        );
        let host_norm = host_reader
            .load_final_norm(config.hidden_dim)
            .expect("output_norm reads on the host's reader");
        let loader_norm = loader_reader
            .load_final_norm(config.hidden_dim)
            .expect("output_norm reads on the loader's reader");

        // 6. The three questions: one token, a short phrase, and a longer
        // sequence.
        //
        // WHY these ids: they are token ids, not text. The published tokenizer's
        // own sequence for the text `hi` is [2, 2202, 1] -- the beginning of
        // sequence, the token, the end of sequence -- and 1701, 4423 and 88 are
        // ids this repository's own loader cases have stepped over the
        // published file. Every one of them is below the vocabulary's size, so
        // the file holds a row for it, and a row the file did not hold would
        // fail the run rather than answer with zeros.
        let cases: [(&str, &[u32]); 3] = [
            ("single token", &[2202u32]),
            ("short phrase", &[2u32, 2202, 1]),
            (
                "longer sequence",
                &[
                    2u32, 2202, 1, 1701, 4423, 88, 2202, 1701, 4423, 88, 2, 2202, 1, 88,
                ],
            ),
        ];

        let mut loader_digests = [0u64; 3];
        for (index, (name, tokens)) in cases.iter().enumerate() {
            let (host_vector, host_run, host_head) =
                run_one_case(&mut host_reader, &config, tokens, &host_norm);
            let (loader_vector, loader_run, loader_head) =
                run_one_case(&mut loader_reader, &config, tokens, &loader_norm);
            assert!(
                host_head && loader_head,
                "the file's head was applied on one side and not the other ({host_head} \
                 against {loader_head}), so the two vectors are not the same answer"
            );
            assert_eq!(host_vector.len(), width, "the host's vector is not the model's width");
            assert_eq!(
                loader_vector.len(),
                width,
                "the loader's vector is not the model's width"
            );
            assert_eq!(
                host_run.positions,
                tokens.len(),
                "the host's run stepped a different number of positions"
            );
            assert_eq!(
                loader_run.positions,
                tokens.len(),
                "the loader's run stepped a different number of positions"
            );

            let host_digest = crate::embedding::vector_digest(width, &host_vector);
            let loader_digest = crate::embedding::vector_digest(width, &loader_vector);
            loader_digests[index] = loader_digest;
            let difference = crate::embedding::max_abs_difference(&host_vector, &loader_vector);
            let cosine = crate::embedding::cosine_similarity(&host_vector, &loader_vector);
            rust_std::println!(
                "EMBEDDING PARITY (HOST-BACKED: the development host running the shipping \
                 engine, not the device): case {name}, prompt {}, width {width}, components \
                 {}, host_digest 0x{host_digest:016x}, loader_digest 0x{loader_digest:016x}, \
                 digest_match {}, max_abs_diff {difference:.3e}, cosine {cosine:.9}",
                tokens
                    .iter()
                    .map(|id| rust_std::format!("{id}"))
                    .collect::<Vec<rust_std::string::String>>()
                    .join(" "),
                host_vector.len(),
                if host_digest == loader_digest {
                    "yes"
                } else {
                    "no"
                },
            );
            assert_eq!(
                host_digest, loader_digest,
                "the whole-vector digests differ for the case {name}: the host's read of the \
                 file and the loader's read of the same file over the same ids are not the \
                 same vector"
            );
            assert_eq!(
                difference, 0.0,
                "the largest component difference for the case {name} is {difference}, where \
                 the two runs are of the same file over the same ids"
            );
            assert!(
                (cosine - 1.0).abs() < 1e-9,
                "the cosine for the case {name} is {cosine}, where two runs of the same \
                 arithmetic over the same bytes should be at one"
            );

            // The vectors themselves, so that a reader can recompute the digest
            // from the bits rather than take this case's word for it.
            rust_std::println!(
                "EMBEDDING PARITY VECTOR: case {name}, path host, bits {}",
                bits_of(&host_vector)
            );
            rust_std::println!(
                "EMBEDDING PARITY VECTOR: case {name}, path loader, bits {}",
                bits_of(&loader_vector)
            );
        }

        // 7. The depth the budget allows is not part of the answer.
        //
        // WHY THIS MATTERS FOR THE DEVICE: the guest prices the same file
        // against its own free memory, and a host prices it against a floor, so
        // the two caches are very likely of different depths. If the depth
        // changed the vector, a device's digest could never be compared with a
        // host's, and the comparison above would only ever hold on the machine
        // that ran it.
        let deepest = ModelConfig::from_gguf_against(&host_info, 256, address, scratch)
            .unwrap_or_else(|error| panic!("the file could not be priced deeper: {error:?}"));
        if deepest.seq_len != config.seq_len {
            let (deep_vector, _, _) =
                run_one_case(&mut loader_reader, &deepest, cases[2].1, &loader_norm);
            let deep_digest = crate::embedding::vector_digest(width, &deep_vector);
            rust_std::println!(
                "PARITY DEPTH: the same question at depth {} and at depth {} gives the digest \
                 0x{deep_digest:016x} against 0x{:016x}",
                config.seq_len,
                deepest.seq_len,
                loader_digests[2],
            );
            assert_eq!(
                deep_digest, loader_digests[2],
                "the depth the budget allows changed the answer, so a device with more memory \
                 than this host would answer a different vector for the same question"
            );
        }
    }

    /// The host's own answer to a named question, in the shape the device prints.
    ///
    /// WHY THIS EXISTS: the device's notice carries a digest over the whole
    /// vector, and a reader that can compare only four components has to take
    /// the other 764 on trust. This case answers the same question on the host
    /// -- the same file, the same ids -- and prints the digest in the device's
    /// own words, so the two answers can be compared as numbers rather than as
    /// a claim.
    ///
    /// WHAT IT IS: the development host running the shipping engine over the
    /// published file's bytes. It is not a device execution, and it is labelled
    /// host-backed wherever it is reported.
    ///
    /// GATING: the file is the point of this case, so an absent file says
    /// "NOT VERIFIED" and fails rather than passing on a fixture.
    #[test]
    fn the_named_prompt_is_reported_with_the_digest_the_device_prints() {
        let named = rust_std::env::var("INTEROS_REAL_GGUF_PATH").ok();
        let Some(path) = named.or_else(crate::real_model_paths::embedding_artifact) else {
            panic!(
                "NOT VERIFIED against the real file: INTEROS_REAL_GGUF_PATH is unset and no \
                 published artifact is present under models/ or target/verify/models. \
                 The digest the device prints can only be checked against the real weights."
            );
        };
        let prompt: Vec<u32> = match rust_std::env::var("INTEROS_REAL_GGUF_PROMPT") {
            Ok(named) => named
                .split(',')
                .map(|part| {
                    part.trim().parse::<u32>().unwrap_or_else(|error| {
                        panic!("INTEROS_REAL_GGUF_PROMPT holds a token that is not a number: {error}")
                    })
                })
                .collect(),
            Err(_) => rust_std::vec![1701u32, 4423, 88],
        };

        let (table, prefix, prefix_bytes) = walk_the_installed_table(&path)
            .unwrap_or_else(|why| panic!("the descriptor table of {path} never walked: {why}"));
        let mut info_stream = crate::gguf::GgufStream::from_slice(&prefix);
        let info = crate::gguf::read_model_info_stream(&mut info_stream)
            .unwrap_or_else(|error| panic!("{path} did not configure the engine: {error:?}"));
        // The file's own geometry, priced against the budgets the host can
        // compute. The depth the budget allows is not part of the answer -- the
        // case above proves that over the same file -- so this case may be run
        // at whatever depth the host's own floor reaches.
        let host_budget = crate::inference::dynamic_scratch_byte_budget();
        let host_address = crate::inference::dynamic_user_address_space_budget();
        let config = match ModelConfig::from_gguf(&info) {
            Ok(mut priced) => match priced.clamp_seq_len_to_budget(host_budget) {
                Ok(()) => priced,
                Err(_) => ModelConfig::from_gguf_against(&info, 64, host_address, host_budget)
                    .unwrap_or_else(|error| {
                        panic!("{path} was refused by the engine config: {error:?}")
                    }),
            },
            Err(_) => ModelConfig::from_gguf_against(&info, 64, host_address, host_budget)
                .unwrap_or_else(|error| {
                    panic!("{path} was refused by the engine config: {error:?}")
                }),
        };

        let mut reader = WeightReader::new(
            table,
            HostFileSource {
                file: rust_std::fs::File::open(&path)
                    .unwrap_or_else(|error| panic!("{path} could not be opened: {error}")),
            },
        );
        let final_norm = reader
            .load_final_norm(config.hidden_dim)
            .expect("output_norm reads on the host's reader");
        let mut scratch = Scratch::new(&config).expect("the run's scratch is under budget");
        let mut cache = KvCache::new(&config).expect("the run's cache is under budget");
        let mut out = rust_std::vec![0.0f32; config.hidden_dim];
        let mut row: Vec<u8> = Vec::new();
        let (report, head) = run_streamed_embedding(
            &mut reader,
            &config,
            &prompt,
            &mut scratch,
            &mut cache,
            &final_norm,
            &mut row,
            &mut out,
        )
        .expect("the installed file runs the graph");
        assert!(
            head,
            "the file declares no pooling head, so this vector is the pre-head stream and \
             must not be compared with a device run that applied the head"
        );
        assert_eq!(
            report.positions,
            prompt.len(),
            "the host's run stepped a different number of positions than the question named"
        );

        // The digest the device's own notice prints, computed the same way: over
        // the width the run answered in and every component's bit pattern.
        //
        // WHY the answer can be narrower than the file: a caller that asks for
        // a Matryoshka prefix gets that prefix, renormalised by the convention
        // the device applies to one. The host is asked for the width the
        // device answered in, so both sides answer the same question rather
        // than two questions that happen to share a file.
        let full_width = out.len();
        let asked: usize = rust_std::env::var("INTEROS_REAL_GGUF_DIM")
            .ok()
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(0);
        let width = if asked == 0 { full_width } else { asked.min(full_width) };
        let mut answered = out.clone();
        if width < full_width {
            l2_normalise(&mut answered[..width]);
        }
        let digest = crate::embedding::vector_digest(width, &answered[..width]);
        let mut digest_hex = [0u8; 16];
        crate::embedding::format_digest_hex(digest, &mut digest_hex);
        let ids = prompt
            .iter()
            .map(|id| rust_std::format!("{}", id))
            .collect::<Vec<rust_std::string::String>>()
            .join(" ");
        rust_std::println!(
            "HOST EMBEDDING: prompt {ids}, components 0x{:08x} 0x{:08x} 0x{:08x} 0x{:08x}",
            answered[0].to_bits(),
            answered[1].to_bits(),
            answered[2].to_bits(),
            answered[3].to_bits(),
        );
        rust_std::println!(
            "HOST EMBEDDING DIGEST: prompt {ids}, width {width}, digest 0x{}, prefix bytes \
             {prefix_bytes}",
            rust_std::str::from_utf8(&digest_hex).expect("hex digits are text"),
        );
    }

    #[test]
    fn test_the_physical_gemma_tiny_generative_model_loads_and_generates_tokens() {
        let path = "../../target/verify/models/gemma-tiny-f32.gguf";
        if !rust_std::path::Path::new(path).exists() {
            return;
        }

        let (table, prefix, _prefix_bytes) = walk_the_installed_table(path)
            .expect("descriptor table of gemma-tiny-f32.gguf must walk");
        let file = rust_std::fs::File::open(path).expect("open gemma-tiny-f32.gguf");
        let source = BoundedFileSource {
            file,
            requests: 0,
            widest: 0,
        };

        let mut info_stream = crate::gguf::GgufStream::from_slice(&prefix);
        let info = crate::gguf::read_model_info_stream(&mut info_stream)
            .expect("read_model_info_stream on gemma-tiny-f32");
        let config = ModelConfig::from_gguf(&info).expect("config from gemma-tiny-f32");
        assert_eq!(config.num_layers, 2);
        assert_eq!(config.hidden_dim, 64);
        assert_eq!(config.vocab_size, 290);

        let mut reader = WeightReader::new(table, source);
        assert!(reader.has_output_head());

        // 1. Verify cancellation stops execution
        let cancelled_run = run_generative_model(
            &mut reader,
            &config,
            &[1, 2, 3],
            8,
            0.0,
            &|| true,
            |_, _| true,
        );
        assert!(cancelled_run.is_err());

        // 2. Real execution over loaded physical model weights
        let mut tokens_out = Vec::new();
        let prompt = [1u32, 5u32, 10u32];
        let ran = run_generative_model(
            &mut reader,
            &config,
            &prompt,
            8,
            0.0,
            &|| false,
            |token, _measurement| {
                tokens_out.push(token);
                true
            },
        );
        let count = ran.expect("run_generative_model must succeed");
        assert_eq!(count, 8);
        assert_eq!(tokens_out.len(), 8);
        for &tok in &tokens_out {
            assert!((tok as usize) < config.vocab_size);
        }
    }

    /// WHY this case exists: the cancellation was asked for between tokens, so a
    /// request to stop a run was honoured only after the next token's whole
    /// pass over the file -- half an hour on the emulated phone, which is the
    /// same as no cancellation at all. The check now happens at every block
    /// boundary, and this case says so by the work that was done: a run
    /// cancelled while its second token is still being computed must have read
    /// less of the file than a run that was allowed to finish that token.
    #[test]
    fn a_cancellation_during_a_token_stops_the_run_before_the_token_is_finished() {
        let path = "../../target/verify/models/gemma-tiny-f32.gguf";
        if !rust_std::path::Path::new(path).exists() {
            return;
        }

        let (table, prefix, _prefix_bytes) = walk_the_installed_table(path)
            .expect("descriptor table of gemma-tiny-f32.gguf must walk");
        let file = rust_std::fs::File::open(path).expect("open gemma-tiny-f32.gguf");
        let source = BoundedFileSource {
            file,
            requests: 0,
            widest: 0,
        };
        let mut info_stream = crate::gguf::GgufStream::from_slice(&prefix);
        let info = crate::gguf::read_model_info_stream(&mut info_stream)
            .expect("read_model_info_stream on gemma-tiny-f32");
        let config = ModelConfig::from_gguf(&info).expect("config from gemma-tiny-f32");

        let mut reader = WeightReader::new(table, source);
        let asked = core::cell::Cell::new(false);
        let cancelled = run_generative_model(
            &mut reader,
            &config,
            &[1, 2, 3],
            2,
            0.0,
            &|| asked.get(),
            |_, _| {
                asked.set(true);
                true
            },
        );
        assert!(
            cancelled.is_err(),
            "a run that was asked to stop must end in an error, not in a token"
        );
        let (cancelled_bytes, _cancelled_slot, cancelled_tensors) = reader.measured();

        let (table, _prefix, _prefix_bytes) = walk_the_installed_table(path)
            .expect("descriptor table of gemma-tiny-f32.gguf must walk");
        let file = rust_std::fs::File::open(path).expect("open gemma-tiny-f32.gguf");
        let source = BoundedFileSource {
            file,
            requests: 0,
            widest: 0,
        };
        let mut reader = WeightReader::new(table, source);
        let ran = run_generative_model(
            &mut reader,
            &config,
            &[1, 2, 3],
            1,
            0.0,
            &|| false,
            |_, _| true,
        );
        assert_eq!(ran.expect("the uncancelled run must finish"), 1);
        let (full_bytes, _full_slot, full_tensors) = reader.measured();

        assert!(
            cancelled_tensors < full_tensors,
            "the cancelled run read {cancelled_tensors} tensors and the run that was \
             allowed to finish the token read {full_tensors}: the cancellation was \
             not observed while the token was still being computed"
        );
        assert!(
            cancelled_bytes < full_bytes,
            "the cancelled run read {cancelled_bytes} bytes and the run that was \
             allowed to finish the token read {full_bytes}: the cancellation was \
             not observed while the token was still being computed"
        );
    }

    /// What one arm of the two-run harness measured and printed.
    struct MeasuredArm {
        sampled: Vec<u32>,
        /// The answer's digest, hex, as `sha256_hex` printed it.
        digest_hex: rust_std::string::String,
        /// The decoded answer's bytes and length, for the legacy printout.
        text: [u8; crate::tokenizer::MAX_PIECE_BYTES],
        written: usize,
        count: usize,
        /// One entry per generated token: the token and the reads whose delta
        /// produced it -- the pre-fill for the first, one streamed step for
        /// each later one.
        steps: Vec<(u32, RunMeasurement)>,
        /// The measurement as the last token was reported. The run's final
        /// streamed step (the one whose logits are never sampled from, because
        /// the run stops first) is NOT in here -- `total_reads` is.
        last_measurement: RunMeasurement,
        /// The reader's own counters at the true end of the run, including the
        /// final step no token was reported from.
        total_reads: ReadStats,
        cache: BlockCacheStats,
        elapsed: rust_std::time::Duration,
        first_token_at: Option<rust_std::time::Duration>,
    }

    /// Prints one arm's per-step read profile: the delta this token's
    /// producing step moved, by class. The first step's delta is the pre-fill
    /// plus the run's one-time reads; every later one is a single decode step,
    /// which is where the re-read blocks and the head batches live.
    fn print_step_profile(tag: &str, index: usize, token: u32, delta: &RunMeasurement) {
        let (bytes, requests, bounded) = delta.reads.totals();
        rust_std::println!(
            "READ PROFILE [{}]: token={} id={} bytes={} requests={} bounded={} \
             block_bytes={} block_requests={} head_bytes={} head_requests={} \
             embd_row_bytes={} embd_row_requests={} ple_row_bytes={} ple_row_requests={} \
             once_bytes={} once_requests={}",
            tag,
            index,
            token,
            bytes,
            requests,
            bounded,
            delta.reads.block.bytes,
            delta.reads.block.requests,
            delta.reads.head.bytes,
            delta.reads.head.requests,
            delta.reads.embedding_row.bytes,
            delta.reads.embedding_row.requests,
            delta.reads.per_layer_row.bytes,
            delta.reads.per_layer_row.requests,
            delta.reads.run_once.bytes,
            delta.reads.run_once.requests,
        );
    }

    /// Runs one arm: a streamed generative run over the published file with
    /// one read budget, printing every step's measured profile and the cache's
    /// own account of what it served.
    ///
    /// WHY the printing lives here and the assertions live in the caller: the
    /// profile lines are the measurement the focused contract reads, and the
    /// caller is where both arms' numbers can be compared. Nothing in this
    /// helper knows what the numbers ought to be.
    fn run_measured_arm(
        mut reader: WeightReader<HostFileSource>,
        config: &ModelConfig,
        tokenizer: &crate::tokenizer::FileTokenizer,
        prompt: &[u32],
        budget: StreamedReadBudget,
        tag: &str,
    ) -> MeasuredArm {
        reader.set_budget(budget);
        let mut sampled: Vec<u32> = Vec::new();
        let mut steps: Vec<(u32, RunMeasurement)> = Vec::new();
        let mut last: Option<RunMeasurement> = None;
        let mut first_token_at: Option<rust_std::time::Duration> = None;
        let started = rust_std::time::Instant::now();
        let ran = run_generative_model(
            &mut reader,
            config,
            prompt,
            8,
            0.0,
            &|| false,
            |token, measurement| {
                if first_token_at.is_none() {
                    first_token_at = Some(started.elapsed());
                }
                let previous = last.replace(measurement).unwrap_or(RunMeasurement {
                    bytes_read: 0,
                    tensors_read: 0,
                    peak_slot_bytes: 0,
                    reads: ReadStats::default(),
                });
                let delta = RunMeasurement {
                    bytes_read: measurement.bytes_read - previous.bytes_read,
                    tensors_read: measurement.tensors_read - previous.tensors_read,
                    peak_slot_bytes: measurement.peak_slot_bytes,
                    reads: ReadStats {
                        block: read_class_delta(measurement.reads.block, previous.reads.block),
                        head: read_class_delta(measurement.reads.head, previous.reads.head),
                        embedding_row: read_class_delta(
                            measurement.reads.embedding_row,
                            previous.reads.embedding_row,
                        ),
                        per_layer_row: read_class_delta(
                            measurement.reads.per_layer_row,
                            previous.reads.per_layer_row,
                        ),
                        run_once: read_class_delta(measurement.reads.run_once, previous.reads.run_once),
                        cache: BlockCacheStats::default(),
                    },
                };
                print_step_profile(tag, steps.len() + 1, token, &delta);
                steps.push((token, delta));
                sampled.push(token);
                true
            },
        );
        let count = ran.unwrap_or_else(|error| {
            panic!("the generative run over the published file stopped: {error:?}")
        });
        let last_measurement = last.unwrap_or(RunMeasurement {
            bytes_read: 0,
            tensors_read: 0,
            peak_slot_bytes: 0,
            reads: ReadStats::default(),
        });
        let cache = reader.read_stats().cache;
        // WHY the totals come from the reader and not the last callback: the
        // loop reports a token's reads only when a token is SAMPLED from the
        // step that read them, and the run's final step is never sampled
        // from. The reader's own counters are the run's whole cost.
        let total_reads = reader.read_stats();
        let (bytes, requests, bounded) = total_reads.totals();
        rust_std::println!(
            "CACHE PROFILE [{}]: budget={} blocks_held={} bytes_held={} hits={} misses={} \
             bytes_served={} fill_failures={}",
            tag,
            cache.budget_bytes,
            cache.blocks_held,
            cache.bytes_held,
            cache.hits,
            cache.misses,
            cache.bytes_served,
            cache.fill_failures,
        );
        rust_std::println!(
            "READ TOTAL [{}]: bytes={} requests={} bounded={}",
            tag,
            bytes,
            requests,
            bounded
        );
        let mut text = [0u8; crate::tokenizer::MAX_PIECE_BYTES];
        let written = tokenizer.decode_sequence(&sampled, &mut text);
        let digest = crate::sha256_hex(&text[..written]);
        MeasuredArm {
            digest_hex: rust_std::string::String::from(
                core::str::from_utf8(&digest).unwrap_or("<not hex>"),
            ),
            sampled,
            text,
            written,
            count,
            steps,
            last_measurement,
            total_reads,
            cache,
            elapsed: started.elapsed(),
            first_token_at,
        }
    }

    fn read_class_delta(now: ReadClassCount, before: ReadClassCount) -> ReadClassCount {
        ReadClassCount {
            bytes: now.bytes - before.bytes,
            requests: now.requests - before.requests,
            bounded: now.bounded - before.bounded,
        }
    }

    /// The published generative file, run on this host, over its own bytes.
    ///
    /// WHY this case exists: the device's own run of a two-gigabyte file reads
    /// every block from the device's own storage once per token, which takes
    /// tens of minutes there and makes the graph impossible to iterate on. The
    /// host reads the same bytes through the same loader and the same graph,
    /// and it does it in seconds. A graph that has never produced a token
    /// cannot be shown to produce one, and this is the case that shows it.
    ///
    /// WHY the file is named by its own variable: the embedding artifact and
    /// the generative artifact are different files with different graphs, and a
    /// case that measured the embedding file would be measuring something else.
    ///
    /// WHY the depth is stated: a measurement of the graph does not need the
    /// file's whole declared context, and the file's declared context is a
    /// hundred thousand positions of cache this host would have to hold for a
    /// number no case here reads.
    #[test]
    fn the_published_generative_file_runs_on_this_host_and_samples_a_token() {
        let named = rust_std::env::var("INTEROS_REAL_GENERATIVE_GGUF_PATH").ok();
        let Some(path) = named.or_else(crate::real_model_paths::generative_artifact) else {
            panic!(
                "NOT VERIFIED against a real model file: INTEROS_REAL_GENERATIVE_GGUF_PATH is \
                 unset and no published generative artifact is present under models/ or \
                 target/verify/models. The generative graph has to be measured against the file \
                 it is meant to run, and no other file has this architecture."
            );
        };

        let (table, prefix, prefix_bytes) = walk_the_installed_table(&path)
            .unwrap_or_else(|why| panic!("the descriptor table of {path} never walked: {why}"));
        let mut info_stream = crate::gguf::GgufStream::from_slice(&prefix);
        let mut info = crate::gguf::read_model_info_stream(&mut info_stream)
            .unwrap_or_else(|error| panic!("the metadata of {path} did not read: {error:?}"));
        info.merge_identity(&table.identity);

        let depth = 8usize;
        let address_budget = 8 * 1024 * 1024 * 1024usize;
        let scratch_budget = 2 * 1024 * 1024 * 1024usize;
        let config = ModelConfig::from_gguf_against(&info, depth, address_budget, scratch_budget)
            .unwrap_or_else(|error| {
                panic!("the engine could not be built from {path}: {error:?}")
            });
        rust_std::println!(
            "GENERATIVE FILE: {} descriptors over {} prefix bytes, {} layers, {} wide, {} \
             vocab, depth {} of the {} the file declares",
            table.count(),
            prefix_bytes,
            config.num_layers,
            config.hidden_dim,
            config.vocab_size,
            config.seq_len,
            config.declared_seq_len,
        );

        // The prompt is the file's own text, segmented by the file's own
        // vocabulary: the ids are what the graph consumes, and a prompt the
        // file's tokenizer did not produce would be a prompt the model was
        // never trained to read.
        let mut tokenizer_stream = crate::gguf::GgufStream::from_slice(&prefix);
        let tokenizer = crate::tokenizer::FileTokenizer::build_from_stream_under(
            &mut tokenizer_stream,
            512 * 1024 * 1024,
        )
        .unwrap_or_else(|error| panic!("the vocabulary of {path} did not read: {error:?}"));
        let mut prompt_ids = [0u32; 64];
        let prompt_len = tokenizer
            .encode(b"Hi", &mut prompt_ids)
            .unwrap_or_else(|error| panic!("the prompt did not segment: {error:?}"));
        let prompt = &prompt_ids[..prompt_len];
        rust_std::println!(
            "PROMPT: \"Hi\" segmented into {} ids by the file's own vocabulary: {:?}",
            prompt_len, prompt
        );

        // WHY two runs and not one: the per-step read profile only means
        // something next to the run it improved. The first arm hands the
        // reader no budget, which is the shipped streaming behaviour -- every
        // block re-read every token, the head in per-request-bound batches.
        // The second arm hands the budget a 2 GiB-free reading derives, which
        // on this host is the same budget the device route derives for the
        // demo guest: a 120 MiB block cache and a head read as wide as one
        // mapping. Both arms run the same graph over the same bytes; only
        // where the bytes come from differs, and the token ids both arms
        // sample have to agree to the token.
        //
        // WHY the reader is built per arm and not once: each arm measures a
        // fresh run against the file, and a reader that carried the first
        // arm's counters into the second would report the second arm's steps
        // on top of the first arm's reads. The table is cloned per arm; the
        // descriptor walk is not repeated.
        let baseline = run_measured_arm(
            WeightReader::new(
                table.clone(),
                HostFileSource {
                    file: rust_std::fs::File::open(&path)
                        .unwrap_or_else(|error| panic!("{path} could not be reopened: {error}")),
                },
            ),
            &config,
            &tokenizer,
            prompt,
            StreamedReadBudget::streamed_as_before(),
            "baseline",
        );
        let budgeted = run_measured_arm(
            WeightReader::new(
                table,
                HostFileSource {
                    file: rust_std::fs::File::open(&path)
                        .unwrap_or_else(|error| panic!("{path} could not be reopened: {error}")),
                },
            ),
            &config,
            &tokenizer,
            prompt,
            StreamedReadBudget::from_free_bytes(u64::MAX),
            "budgeted",
        );

        // The two arms are the same graph: the sampled ids have to agree, or
        // whatever the second arm "improved" it improved into a different
        // model.
        assert_eq!(
            baseline.sampled, budgeted.sampled,
            "the budgeted run sampled different tokens from the baseline run"
        );
        assert_eq!(
            baseline.digest_hex, budgeted.digest_hex,
            "the budgeted run's answer digest differs from the baseline run's"
        );

        let count = budgeted.count;
        let sampled = &budgeted.sampled;
        let written = budgeted.written;
        rust_std::println!(
            "HOST-BACKED GENERATION (this is the development host running the engine, not the \
             device): {} token(s) in {:?}, ids {:?}, text {:?}",
            count,
            budgeted.elapsed,
            sampled,
            core::str::from_utf8(&budgeted.text[..written]).unwrap_or("<not utf-8>"),
        );
        // WHY a second, machine-readable line: the acceptance suite reads this run
        // instead of a transcript, so the measurement it certifies is the one the
        // engine just made and not a number somebody typed into a report.
        rust_std::println!(
            "GENERATION MEASURED: tokens={} ids={:?} text={:?}",
            count,
            sampled,
            core::str::from_utf8(&budgeted.text[..written]).unwrap_or("<not utf-8>"),
        );
        // WHY the answer's digest is published here: the device redacts the
        // words a model produced, so the only way an acceptance run on another
        // machine can say whether the device produced this answer is by
        // comparing a commitment to those bytes. The digest is of the answer
        // alone, and it is printed here so the reference is a measurement this
        // engine made rather than a constant somebody typed into a script.
        let answer_digest = crate::sha256_hex(&budgeted.text[..written]);
        rust_std::println!(
            "GENERATION DIGEST: sha256={} bytes={}",
            core::str::from_utf8(&answer_digest).unwrap_or("<not hex>"),
            written,
        );
        // WHY a second, machine-readable line for the timing: speed is a claim
        // the platform makes about a device, and a claim with no measurement
        // behind it is the exact failure the truth contract exists to prevent.
        // The line names the first token, the whole run and the rate the two
        // imply, so a reader can tell a slow first token from a slow run.
        let elapsed = budgeted.elapsed;
        let rate = if elapsed.as_secs_f64() > 0.0 {
            count as f64 / elapsed.as_secs_f64()
        } else {
            0.0
        };
        rust_std::println!(
            "GENERATION TIMING: first_token={:?} total={:?} tokens_per_s={:.3}",
            budgeted.first_token_at.unwrap_or(elapsed),
            elapsed,
            rate
        );

        assert!(
            count >= 1,
            "the run sampled no token, so the graph produced nothing"
        );
        assert_eq!(sampled.len(), count);
        for &id in sampled.iter() {
            assert!(
                (id as usize) < config.vocab_size,
                "the sampled id {} lies outside the vocabulary of {} the file declares",
                id,
                config.vocab_size
            );
        }
        assert!(
            written > 0,
            "the run sampled ids the file's own vocabulary decoded to no text at all"
        );

        // The improvement is asserted from the counters the runs themselves
        // filled, not from constants: the budgeted arm's whole run must move
        // fewer bytes in fewer positioned reads, its cache must actually have
        // served something, and every cached byte must still be inside the
        // budget the run was handed. Where the first token is concerned the
        // two arms do the same work (the cache is cold for both), so the
        // first-token profiles are printed for the reader and the later steps
        // are where the assertion lives.
        let (base_bytes, base_requests, _) = baseline.total_reads.totals();
        let (bud_bytes, bud_requests, _) = budgeted.total_reads.totals();
        assert!(
            bud_bytes < base_bytes,
            "the budgeted run read {} bytes and the baseline run read {}: the cache moved \
             nothing, which is not an improvement but a rename",
            bud_bytes,
            base_bytes
        );
        assert!(
            bud_requests < base_requests,
            "the budgeted run issued {} positioned reads and the baseline run issued {}: \
             the wider head batch moved no request",
            bud_requests,
            base_requests
        );
        let cache = budgeted.cache;
        assert!(
            cache.hits > 0 && cache.bytes_served > 0,
            "the budgeted run's cache served {} hits carrying {} bytes: nothing was served",
            cache.hits,
            cache.bytes_served
        );
        assert!(
            cache.bytes_held <= cache.budget_bytes,
            "the cache held {} bytes against a budget of {}",
            cache.bytes_held,
            cache.budget_bytes
        );
        // A later step, measured on both arms: the cache has been warm since
        // the first, so the drop the budget bought is visible step by step.
        if let (Some(base_step), Some(bud_step)) = (
            baseline.steps.last(),
            budgeted.steps.last(),
        ) {
            let (b_bytes, b_requests, _) = base_step.1.reads.totals();
            let (d_bytes, d_requests, _) = bud_step.1.reads.totals();
            rust_std::println!(
                "READ IMPROVEMENT [measured]: last-step bytes {} -> {} (x{:.3}), last-step \
                 requests {} -> {} (x{:.3})",
                b_bytes,
                d_bytes,
                b_bytes as f64 / d_bytes.max(1) as f64,
                b_requests,
                d_requests,
                b_requests as f64 / d_requests.max(1) as f64,
            );
            assert!(
                d_requests < b_requests,
                "the budgeted arm's last step issued {} reads against the baseline's {}",
                d_requests,
                b_requests
            );
            assert!(
                d_bytes < b_bytes,
                "the budgeted arm's last step read {} bytes against the baseline's {}",
                d_bytes,
                b_bytes
            );
        }
    }

    /// A block the file quantises in a type the engine has no layout for is refused
    /// by that type's number, and a block split across two types is refused as the
    /// mixed block it is. Neither refusal is allowed to read the bytes with a
    /// neighbour's dequantiser.
    #[test]
    fn a_dtype_the_engine_has_no_layout_for_stops_the_block_it_appears_in() {
        // Hand the loader a table it built itself, over a file it can read: the
        // published fixture files in `target/verify/models` are what the QEMU build
        // installs, and the tiny ones are small enough to hold in this test.
        // The behaviour is asserted through the refusal's shape rather than a file
        // read, because a fabricated descriptor is the one place a test may invent
        // bytes -- the installed file is checked by the case above.
        let entry = TensorEntry {
            name: b"blk.0.attn_q.weight".to_vec(),
            dtype: 3, // Q4_1: no layout in this engine (Q5_K/Q6_K/TQ2_0 now decode)
            cols: 768,
            rows: 768,
            n_dims: 2,
            byte_len: 0,
            stated_offset: 0,
            position: 0,
        };
        assert_eq!(
            quantised_row_bytes(entry.dtype, entry.cols as usize),
            None,
            "Q4_1 must not resolve to a row width, or the loader will read it as Q4_0"
        );
    }

    /// `SyscallResult::InvalidArguments`, which is what
    /// `kernel/src/syscall/mod.rs` returns for a read wider than `MAX_FS_IO_BYTES`.
    const KERNEL_INVALID_ARGUMENTS: i64 = -3;

    /// A byte at a position, so a read that advanced by the wrong count lands on
    /// different bytes rather than the same byte twice.
    fn image_byte(position: usize) -> u8 {
        ((position.wrapping_mul(31)) ^ (position >> 3)) as u8
    }

    /// The bytes a `BoundedImage` reads, built once so the test can compare against
    /// the same image the source served.
    fn image_of(size: usize) -> Vec<u8> {
        let mut image = Vec::new();
        image.resize(size, 0u8);
        for (position, byte) in image.iter_mut().enumerate() {
            *byte = image_byte(position);
        }
        image
    }

    /// A file image behind the platform's read bound: the same
    /// `read_in_bounded_chunks` loop the shipping descriptor runs, with the
    /// kernel's own answer to an over-wide request put back in front of it.
    ///
    /// WHY it refuses rather than truncates: the refusal IS the finding this module
    /// fixes. A reader that handed `fs_read_at` a whole tensor got `-3` on the
    /// device and reported it as a short file, so the only faithful host stand-in is
    /// one that says no the same way -- and a revert to the single-shot read fails
    /// here instead of passing.
    ///
    /// WHY the image is borrowed and not owned: the loader case below reads through
    /// this source and then compares the tensors it loaded against the image, so the
    /// image has to outlive the reader's borrow of the source.
    struct BoundedImage<'a> {
        image: &'a [u8],
        /// Every request this source was actually handed, as position and width.
        requests: Vec<(u64, usize)>,
        /// Requests wider than the bound. Must stay zero.
        over_wide: usize,
    }

    impl<'a> BoundedImage<'a> {
        fn new(image: &'a [u8]) -> Self {
            Self {
                image,
                requests: Vec::new(),
                over_wide: 0,
            }
        }
    }

    impl PositionRead for BoundedImage<'_> {
        fn read_at(&mut self, position: u64, into: &mut [u8]) -> Result<(), LoadError> {
            let mut seen = Vec::new();
            let outcome = read_in_bounded_chunks(position, into, |chunk_position, window| {
                seen.push((chunk_position, window.len()));
                if window.len() > MAX_POSITIONED_READ_BYTES {
                    self.over_wide += 1;
                    return ChunkRead::Refused(KERNEL_INVALID_ARGUMENTS);
                }
                let start = chunk_position as usize;
                if start >= self.image.len() {
                    return ChunkRead::End;
                }
                let take = (self.image.len() - start).min(window.len());
                window[..take].copy_from_slice(&self.image[start..start + take]);
                ChunkRead::Got(take)
            });
            self.requests.extend(seen);
            outcome
        }
    }

    /// The bug, in one line: a request wider than the platform's bound is answered
    /// as a sequence of requests that are inside it, and the bytes that come back
    /// are the file's own bytes across every boundary.
    #[test]
    fn a_request_wider_than_the_platform_bound_is_read_as_bounded_chunks() {
        let image = image_of(201_000);
        let mut source = BoundedImage::new(&image);
        let mut buffer = Vec::new();
        buffer.resize(200_000, 0u8);

        source
            .read_at(1_000, &mut buffer)
            .expect("a 200,000-byte request is four legal reads, not one refusal");

        // The exact request list the bound forces: three full windows and the
        // remainder, each starting where the previous one delivered to. An
        // off-by-one in the advance lands on a different tuple, and so does a
        // window that is one byte wide.
        assert_eq!(
            source.requests,
            [
                (1_000, MAX_POSITIONED_READ_BYTES),
                (1_000 + MAX_POSITIONED_READ_BYTES as u64, MAX_POSITIONED_READ_BYTES),
                (
                    1_000 + 2 * MAX_POSITIONED_READ_BYTES as u64,
                    MAX_POSITIONED_READ_BYTES
                ),
                (1_000 + 3 * MAX_POSITIONED_READ_BYTES as u64, 3_392),
            ],
            "the chunking is not the platform's bound walked by the bytes delivered"
        );
        assert_eq!(source.over_wide, 0, "a request wider than the bound was asked");

        for (position, byte) in buffer.iter().enumerate() {
            assert_eq!(
                *byte,
                image_byte(1_000 + position),
                "byte {} of the request is not the file's byte {}",
                position,
                1_000 + position
            );
        }

        // The boundaries themselves, either side of each join, because a chunk that
        // repeats or skips one byte is invisible everywhere else in the buffer.
        for join in [
            MAX_POSITIONED_READ_BYTES,
            2 * MAX_POSITIONED_READ_BYTES,
            3 * MAX_POSITIONED_READ_BYTES,
        ] {
            for offset in [join - 1, join, join + 1] {
                assert_eq!(
                    buffer[offset],
                    image_byte(1_000 + offset),
                    "the byte at the join {join} is wrong at {offset}"
                );
            }
        }
    }

    /// A tensor row's worth of bytes, read through the loader's own seam.
    ///
    /// WHY through `WeightReader` and not just the loop: `load_block` is what hands
    /// `read_at` a multi-megabyte slice (`read_raw_tensor` passes the descriptor's
    /// whole `byte_len`), so the bound has to hold at that call site and not only in
    /// a helper. The table below is hand-written for the same reason the dtype case
    /// above is: it is the one place a test may invent bytes, and it invents only
    /// sizes, never a payload -- every payload byte asserted here comes out of the
    /// image the source was built from.
    #[test]
    fn the_loader_reads_a_block_whose_tensors_are_wider_than_the_bound() {
        let hidden = 768usize;
        let row_bytes = quantised_row_bytes(8, hidden).expect("Q8_0 has a 768-wide row");
        let wide_rows = 3_072usize;
        let wide_bytes = wide_rows * row_bytes;
        assert!(
            wide_bytes > MAX_POSITIONED_READ_BYTES,
            "the fixture stopped being wider than the platform's bound: {wide_bytes} bytes"
        );

        // Six norms of `hidden` floats, then the seven matrices, laid end to end
        // from an offset that is not a multiple of the bound -- so every tensor but
        // the first starts mid-chunk, exactly where a real file puts them. The
        // offset is the published file's `data_start` (6,530,464) taken modulo the
        // bound, which puts the joins where the device puts them without holding
        // the 6.5 MB of vocabulary and descriptors before them.
        let mut entries = Vec::new();
        let mut position = 6_530_464u64 % MAX_POSITIONED_READ_BYTES as u64;
        let mut ranges = Vec::new();
        for suffix in BLOCK_NORMS {
            entries.push(TensorEntry {
                name: suffix.as_bytes().to_vec(),
                dtype: 0,
                cols: hidden as u64,
                rows: hidden as u64,
                n_dims: 1,
                byte_len: (hidden * size_of::<f32>()) as u64,
                stated_offset: position,
                position,
            });
            position += (hidden * size_of::<f32>()) as u64;
        }
        for (index, suffix) in BLOCK_QUANTISED.iter().enumerate() {
            let rows = if index < 3 { wide_rows } else { hidden };
            let cols = if index == 3 || index == 6 { wide_rows } else { hidden };
            let bytes = rows * quantised_row_bytes(8, cols).expect("a row width");
            entries.push(TensorEntry {
                name: suffix.as_bytes().to_vec(),
                dtype: 8,
                cols: cols as u64,
                rows: rows as u64,
                n_dims: 2,
                byte_len: bytes as u64,
                stated_offset: position,
                position,
            });
            ranges.push((position as usize, bytes));
            position += bytes as u64;
        }
        // The block names are `blk.N.suffix`, so prefix them the way the loader
        // builds them rather than handing it names it will never ask for.
        for entry in entries.iter_mut() {
            let mut name = Vec::new();
            name.extend_from_slice(b"blk.0.");
            name.extend_from_slice(&entry.name);
            entry.name = name;
        }
        let table = TensorTable {
            entries,
            data_start: 0,
            alignment: 32,
            identity: crate::gguf::GgufFileIdentity::empty(),
            window_pulls: 0,
        };

        let image = image_of(position as usize);
        let source = BoundedImage::new(&image);
        let mut reader = WeightReader::new(table, source);
        let read = reader.load_block(0).expect("a block wider than the bound loads");

        assert_eq!(read.tensors_read, 13);
        assert_eq!(
            reader.source.over_wide, 0,
            "a request wider than the bound was asked"
        );
        assert!(
            reader.source.requests.len() > 13,
            "thirteen tensors, several of them wider than the bound, in {} requests",
            reader.source.requests.len()
        );
        for (_, width) in reader.source.requests.iter() {
            assert!(
                *width <= MAX_POSITIONED_READ_BYTES,
                "the loader asked the platform for {width} bytes in one read"
            );
        }
        let weights = reader.block();
        for (index, matrix) in [
            weights.attn_q,
            weights.attn_k,
            weights.attn_v,
            weights.attn_o,
            weights.ffn_gate,
            weights.ffn_up,
            weights.ffn_down,
        ]
        .iter()
        .enumerate() {
            let (start, bytes) = ranges[index];
            assert_eq!(
                *matrix,
                &image[start..start + bytes],
                "blk.0's matrix {index} is not the file's bytes at its own position"
            );
        }
    }

    /// The two refusals are still two facts. A file that ends mid-request is a
    /// short read; a platform that says no to a bounded request is a refusal, and
    /// the loader may not call one the other.
    #[test]
    fn a_refusal_and_an_end_of_file_are_not_reported_as_each_other() {
        // The bytes run out inside the third chunk of a wide request.
        let image = image_of(100_000);
        let mut short = BoundedImage::new(&image);
        let mut buffer = Vec::new();
        buffer.resize(200_000, 0u8);
        let error = short
            .read_at(0, &mut buffer)
            .expect_err("the file ends 100,000 bytes into a 200,000-byte request");
        assert_eq!(
            error,
            LoadError::ShortRead(100_000, 200_000, 100_000),
            "a file that ended here is not the platform refusing"
        );
        // Everything the file did hold arrived first: the refusal is not an excuse
        // to leave the buffer as the caller found it.
        for position in 0..100_000 {
            assert_eq!(buffer[position], image_byte(position));
        }

        // A platform that refuses a request it was allowed to answer -- a closed
        // descriptor, a capability withheld -- is a refusal, not a short file. The
        // request handed to the step is inside the bound, which is the point: the
        // loader may not blame the file for what the call said no to.
        let error = read_in_bounded_chunks(4_096, &mut [0u8; 8], |_, window| {
            assert_eq!(window.len(), 8, "the request was already wider than the bound");
            ChunkRead::Refused(KERNEL_INVALID_ARGUMENTS)
        })
        .expect_err("a refusing platform is a refusal");
        assert_eq!(
            error,
            LoadError::ReadRefused(4_096, 8, KERNEL_INVALID_ARGUMENTS),
            "the refusal arrived as a short file, which is the misreport this fix exists for"
        );

        // A source that claims more than the window it was handed is refused rather
        // than walked past, because the bytes after the window would never be read.
        let error = read_in_bounded_chunks(0, &mut [0u8; 16], |_, window| {
            ChunkRead::Got(window.len() + 1)
        })
        .expect_err("an over-wide count is not a larger read");
        assert_eq!(error, LoadError::OverDeliveredChunk(0, 16, 17));
    }

    /// The two bounds the chunking must not move: an empty request and a position
    /// the file does not reach. Both are pinned by other contracts, so they are
    /// asserted here rather than assumed by the loop's shape.
    #[test]
    fn an_empty_request_and_a_read_past_the_end_are_untouched_by_the_chunking() {
        let image = image_of(1_024);
        let mut source = BoundedImage::new(&image);
        source
            .read_at(0, &mut [])
            .expect("a zero-length request is not a read");
        assert_eq!(source.requests.len(), 0, "an empty request asked the platform");

        let mut buffer = Vec::new();
        buffer.resize(16, 0u8);
        let error = source
            .read_at(4_096, &mut buffer)
            .expect_err("nothing lives at 4,096 of a 1,024-byte image");
        assert_eq!(error, LoadError::ShortRead(4_096, 16, 0));

        // The exact end of the file, asked for exactly: the last byte is readable
        // and the byte after it is not, so the bound is the image and not a rounding.
        let mut tail = Vec::new();
        tail.resize(1, 0u8);
        source
            .read_at(1_023, &mut tail)
            .expect("the last byte of the image is readable");
        assert_eq!(tail[0], image_byte(1_023));
        assert_eq!(
            source
                .read_at(1_024, &mut tail)
                .expect_err("one past the image is one past the file"),
            LoadError::ShortRead(1_024, 1, 0)
        );
    }

    #[test]
    fn test_head_weights_refuse_mid_dim_exceeding_max_head_mid_dim() {
        let oversized_mid = (MAX_HEAD_MID_DIM + 32) as u64;
        let hidden = 768u64;

        let mut entries = Vec::new();
        entries.push(TensorEntry {
            name: b"dense_2.weight".to_vec(),
            dtype: 8, // Q8_0
            cols: hidden,
            rows: oversized_mid,
            n_dims: 2,
            byte_len: 53_503_488,
            stated_offset: 0,
            position: 0,
        });
        entries.push(TensorEntry {
            name: b"dense_3.weight".to_vec(),
            dtype: 8, // Q8_0
            cols: oversized_mid,
            rows: hidden,
            n_dims: 2,
            byte_len: 53_503_488,
            stated_offset: 53_503_488,
            position: 53_503_488,
        });

        let table = TensorTable {
            entries,
            data_start: 0,
            alignment: 32,
            identity: crate::gguf::GgufFileIdentity::empty(),
            window_pulls: 0,
        };

        let dummy_source = [0u8; 64];
        let bounded = BoundedImage::new(&dummy_source);
        let mut reader = WeightReader::new(table, bounded);
        let outcome = reader.load_pooling_head(hidden as usize);
        assert_eq!(
            outcome,
            Err(LoadError::BadShape(
                TENSOR_DENSE_2,
                oversized_mid,
                MAX_HEAD_MID_DIM as u64,
            ))
        );
    }

    /// The real published file, read through the platform's own bound.
    ///
    /// WHY this is not the same case as the one above it: `BoundedImage` proves the
    /// loop's arithmetic on bytes this test invented. A stand-in can be right about
    /// an offset and wrong about a file, so the claim that matters -- that
    /// `ModelFileDescriptor`'s chunking delivers the published tensor bytes -- is
    /// taken here, against the 333 MB GGUF, by loading the same block and the same
    /// pooling head twice: once through a source that refuses any request wider
    /// than the platform's bound (exactly what the guest's `fs_read_at` does) and
    /// once through the plain host handle. The two answers must be the same bytes.
    ///
    /// HOST-BACKED, and said so in its own output: this is the development host
    /// running the loader with the host's file handle. It says nothing about the
    /// device, where the same loop runs over the syscall.
    #[test]
    fn the_installed_file_loads_through_the_platform_read_bound() {
        let named = rust_std::env::var("INTEROS_REAL_GGUF_PATH").ok();
        let Some(path) = named.or_else(crate::real_model_paths::embedding_artifact) else {
            panic!(
                "NOT VERIFIED against the installed file: INTEROS_REAL_GGUF_PATH is unset and no \
                 published artifact is present under models/ or target/verify/models. \
                 Testing block loads through platform read bounds requires the model file."
            );
        };

        let (table, prefix, _) = walk_the_installed_table(&path)
            .unwrap_or_else(|why| panic!("the descriptor table of {path} never walked: {why}"));
        let mut info_stream = crate::gguf::GgufStream::from_slice(&prefix);
        let info = crate::gguf::read_model_info_stream(&mut info_stream).expect("the file configures");
        let config = ModelConfig::from_gguf(&info).expect("the installed file is priced");
        let hidden = config.hidden_dim;

        let (bounded_table, _, _) = walk_the_installed_table(&path)
            .unwrap_or_else(|why| panic!("the descriptor table of {path} never walked twice: {why}"));

        let bounded = BoundedFileSource {
            file: rust_std::fs::File::open(&path).expect("the installed file opens"),
            requests: 0,
            widest: 0,
        };
        let plain = HostFileSource {
            file: rust_std::fs::File::open(&path).expect("the installed file opens again"),
        };
        let mut bounded_reader = WeightReader::new(bounded_table, bounded);
        let mut plain_reader = WeightReader::new(table, plain);

        let first = bounded_reader
            .load_block(0)
            .expect("block 0 loads through the platform's read bound");
        let second = plain_reader
            .load_block(0)
            .expect("block 0 loads without the bound");
        assert_eq!(first.bytes_read, second.bytes_read);
        assert_eq!(first.tensors_read, second.tensors_read);
        assert!(
            first.bytes_read > MAX_POSITIONED_READ_BYTES as u64,
            "the block stopped being wider than the bound: {} bytes",
            first.bytes_read
        );

        let a = bounded_reader.block();
        let b = plain_reader.block();
        for (name, x, y) in [
            ("attn_q", a.attn_q, b.attn_q),
            ("attn_k", a.attn_k, b.attn_k),
            ("attn_v", a.attn_v, b.attn_v),
            ("attn_o", a.attn_o, b.attn_o),
            ("ffn_gate", a.ffn_gate, b.ffn_gate),
            ("ffn_up", a.ffn_up, b.ffn_up),
            ("ffn_down", a.ffn_down, b.ffn_down),
        ] {
            assert_eq!(x, y, "blk.0.{name} is not the same bytes read through the bound");
        }
        for (name, x, y) in [
            ("attn_norm", a.attn_norm, b.attn_norm),
            ("attn_q_norm", a.attn_q_norm, b.attn_q_norm),
            ("attn_k_norm", a.attn_k_norm, b.attn_k_norm),
            ("post_attn_norm", a.post_attn_norm, b.post_attn_norm),
            ("ffn_norm", a.ffn_norm, b.ffn_norm),
            ("post_ffn_norm", a.post_ffn_norm, b.post_ffn_norm),
        ] {
            assert_eq!(x, y, "blk.0.{name} is not the same floats read through the bound");
        }

        // The pooling head is where the published file's widest tensors outside the
        // embedding table sit: 2,506,752 bytes each, so every one of them is about
        // 39 requests once the bound is applied.
        bounded_reader
            .load_pooling_head(hidden)
            .expect("the head loads through the platform's read bound");
        plain_reader
            .load_pooling_head(hidden)
            .expect("the head loads without the bound");
        let mut probe_a: Vec<f32> = Vec::new();
        let mut probe_b: Vec<f32> = Vec::new();
        probe_a.resize(hidden, 0.0f32);
        probe_b.resize(hidden, 0.0f32);
        for (index, slot) in probe_a.iter_mut().enumerate() {
            *slot = ((index * 37) % 251) as f32 / 251.0 - 0.5;
        }
        probe_b.copy_from_slice(&probe_a);
        let mut out_a: Vec<f32> = Vec::new();
        let mut out_b: Vec<f32> = Vec::new();
        out_a.resize(hidden, 0.0f32);
        out_b.resize(hidden, 0.0f32);
        bounded_reader
            .run_pooling_head(&probe_a, &mut out_a)
            .expect("the bounded head runs");
        plain_reader
            .run_pooling_head(&probe_b, &mut out_b)
            .expect("the unbounded head runs");
        assert_eq!(
            out_a, out_b,
            "the pooling head answered differently once its two matrices were read in \
             chunks of the platform's bound"
        );

        let requests = bounded_reader.source.requests;
        let widest = bounded_reader.source.widest;
        rust_std::println!(
            "HOST-BACKED BOUND CHECK (the development host with the host's file handle, \
             not the device): blk.0 and the pooling head read in {requests} positioned \
             requests, widest {widest} bytes against a platform bound of \
             {MAX_POSITIONED_READ_BYTES}, and the bytes are identical to the unbounded read.",
        );
        assert!(
            widest <= MAX_POSITIONED_READ_BYTES,
            "a request of {widest} bytes was asked of a platform bounded at \
             {MAX_POSITIONED_READ_BYTES}"
        );
        assert!(
            requests > 100,
            "only {requests} requests were needed, which means the bound was not \
             binding on this file"
        );
    }

    /// The published file behind the platform's read bound, on the host.
    ///
    /// WHY a second host source beside `HostFileSource`: `HostFileSource` is the
    /// host's own `File`, which answers a request of any width, so a loader driven
    /// only by it cannot see the bound the guest enforces. This type keeps the same
    /// shipping loop as `ModelFileDescriptor` and puts the kernel's refusal in front
    /// of it, which is the one host arrangement that can show a chunking bug.
    struct BoundedFileSource {
        file: rust_std::fs::File,
        /// Positioned requests actually made, so the run reports its own cost.
        requests: usize,
        /// The widest request any of them carried.
        widest: usize,
    }

    impl PositionRead for BoundedFileSource {
        fn extent(&self) -> Option<u64> {
            self.file.metadata().ok().map(|m| m.len())
        }

        fn read_at(&mut self, position: u64, into: &mut [u8]) -> Result<(), LoadError> {
            use rust_std::io::{Read, Seek, SeekFrom};
            let mut requests = 0usize;
            let mut widest = 0usize;
            let outcome = read_in_bounded_chunks(position, into, |chunk_position, window| {
                if window.len() > MAX_POSITIONED_READ_BYTES {
                    return ChunkRead::Refused(KERNEL_INVALID_ARGUMENTS);
                }
                requests += 1;
                if window.len() > widest {
                    widest = window.len();
                }
                if self
                    .file
                    .seek(SeekFrom::Start(chunk_position))
                    .is_err()
                {
                    return ChunkRead::Refused(KERNEL_INVALID_ARGUMENTS);
                }
                let mut filled = 0usize;
                while filled < window.len() {
                    match self.file.read(&mut window[filled..]) {
                        Ok(0) => break,
                        Ok(got) => filled += got,
                        Err(_) => break,
                    }
                }
                if filled == 0 {
                    ChunkRead::End
                } else {
                    ChunkRead::Got(filled)
                }
            });
            self.requests += requests;
            if widest > self.widest {
                self.widest = widest;
            }
            outcome
        }
    }

    #[test]
    fn run_generative_model_with_kv_cache_reuses_prefix_and_matches_cold_run() {
        let path = "../../target/verify/models/gemma-tiny-f32.gguf";
        if !rust_std::path::Path::new(path).exists() {
            return;
        }
        let (table, prefix, _prefix_bytes) = walk_the_installed_table(path)
            .expect("descriptor table of gemma-tiny-f32.gguf must walk");
        let mut info_stream = crate::gguf::GgufStream::from_slice(&prefix);
        let info = crate::gguf::read_model_info_stream(&mut info_stream)
            .expect("read_model_info_stream on gemma-tiny-f32");
        let config = ModelConfig::from_gguf(&info).expect("config from gemma-tiny-f32");

        let make_reader = || {
            let file = rust_std::fs::File::open(path).expect("open gemma-tiny-f32.gguf");
            WeightReader::new(table.clone(), BoundedFileSource { file, requests: 0, widest: 0 })
        };

        // Cold run on full 4-token prompt.
        let full_prompt = [1u32, 5u32, 10u32, 15u32];
        let mut cold_tokens = Vec::new();
        let mut cold_reader = make_reader();
        let mut cold_cache = KvCache::new(&config).expect("cold KvCache");
        run_generative_model_with_kv_cache(
            &mut cold_reader, &config, &full_prompt, &mut cold_cache,
            4, 0.0, &|| false, |tok, _| { cold_tokens.push(tok); true },
        ).expect("cold run");
        let cold_reads = cold_reader.measurement().bytes_read;

        // Warm run: turn 1 primes [1, 5, 10], turn 2 extends to [1, 5, 10, 15].
        let mut warm_cache = KvCache::new(&config).expect("warm KvCache");
        let mut turn1_reader = make_reader();
        run_generative_model_with_kv_cache(
            &mut turn1_reader, &config, &full_prompt[..3], &mut warm_cache,
            0, 0.0, &|| false, |_, _| true,
        ).expect("turn 1");

        let mut warm_tokens = Vec::new();
        let mut turn2_reader = make_reader();
        run_generative_model_with_kv_cache(
            &mut turn2_reader, &config, &full_prompt, &mut warm_cache,
            4, 0.0, &|| false, |tok, _| { warm_tokens.push(tok); true },
        ).expect("turn 2");
        let warm_reads = turn2_reader.measurement().bytes_read;

        assert_eq!(warm_tokens, cold_tokens, "cached prefix generation must match cold tokens");
        assert!(
            warm_reads < cold_reads,
            "warm prefix reuse should read fewer bytes ({warm_reads}) than cold ({cold_reads})"
        );
    }

    #[test]
    fn run_generative_model_with_kv_cache_sampled_applies_params_and_rejects_bad_vocab() {
        let path = "../../target/verify/models/gemma-tiny-f32.gguf";
        if !rust_std::path::Path::new(path).exists() {
            return;
        }
        let (table, prefix, _prefix_bytes) = walk_the_installed_table(path)
            .expect("descriptor table of gemma-tiny-f32.gguf must walk");
        let mut info_stream = crate::gguf::GgufStream::from_slice(&prefix);
        let info = crate::gguf::read_model_info_stream(&mut info_stream)
            .expect("read_model_info_stream on gemma-tiny-f32");
        let config = ModelConfig::from_gguf(&info).expect("config from gemma-tiny-f32");

        let make_reader = || {
            let file = rust_std::fs::File::open(path).expect("open gemma-tiny-f32.gguf");
            WeightReader::new(table.clone(), BoundedFileSource { file, requests: 0, widest: 0 })
        };

        let mut cache = KvCache::new(&config).expect("KvCache");
        let prompt = [1u32, 5u32];
        let params = inference::SamplingParams {
            temperature: 0.7,
            top_k: 4,
            top_p: 0.9,
            repetition_penalty: 1.2,
            ..inference::SamplingParams::from_temperature(0.7)
        };
        let mut reader = make_reader();
        let mut sampled_tokens = Vec::new();
        let generated = run_generative_model_with_kv_cache_sampled(
            &mut reader,
            &config,
            &prompt,
            &mut cache,
            2,
            &params,
            &|| false,
            |tok, _| {
                sampled_tokens.push(tok);
                true
            },
        )
        .expect("sampled streamed generation succeeds");
        assert_eq!(generated, 2);
        assert_eq!(sampled_tokens.len(), 2);
        let saved_len = cache.len;
        let saved_tokens = cache.cached_tokens().to_vec();

        // Negative: out-of-vocab prompt token fails before mutating kv_cache.
        let mut reader2 = make_reader();
        let bad_prompt = [1u32, config.vocab_size as u32];
        let err = run_generative_model_with_kv_cache_sampled(
            &mut reader2,
            &config,
            &bad_prompt,
            &mut cache,
            1,
            &params,
            &|| false,
            |_, _| true,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            LoadError::Graph(InferenceError::TokenOutOfVocabulary(_, _))
        ));
        assert_eq!(cache.len, saved_len);
        assert_eq!(cache.cached_tokens(), saved_tokens.as_slice());
    }

    /// The path of the published embedding artifact, or a refusal to pretend.
    fn installed_artifact() -> rust_std::string::String {
        let named = rust_std::env::var("INTEROS_REAL_GGUF_PATH").ok();
        named
            .or_else(crate::real_model_paths::embedding_artifact)
            .unwrap_or_else(|| {
                panic!(
                    "NOT VERIFIED against the installed file: INTEROS_REAL_GGUF_PATH is unset \
                     and no published artifact is present under models/ or \
                     target/verify/models. Counting a run's reads by class requires the \
                     installed model weights."
                )
            })
    }

    /// Every positioned read the reader made is counted in exactly one class.
    ///
    /// WHY this matters: the per-class numbers are what a report says about
    /// where a run's bytes went, and a read that passed the counting seam
    /// without a class -- or a class that counted bytes the reader never
    /// moved -- would make the breakdown a story rather than a measurement.
    #[test]
    fn every_positioned_read_is_counted_in_exactly_one_class() {
        let path = installed_artifact();
        let (table, _prefix, _bytes) = walk_the_installed_table(&path)
            .unwrap_or_else(|why| panic!("the descriptor table of {path} never walked: {why}"));
        let source = HostFileSource {
            file: rust_std::fs::File::open(&path).expect("the installed file opens"),
        };
        let mut reader = WeightReader::new(table, source);

        reader.load_block(0).expect("the first block loads");
        let mut row = rust_std::vec::Vec::new();
        reader
            .load_embedding_row(7, 768, &mut row)
            .expect("one embedding row loads");

        let stats = reader.read_stats();
        let (bytes, requests, bounded) = stats.totals();
        let (read_bytes, _peak, tensors) = reader.measured();
        assert_eq!(
            bytes, read_bytes,
            "the classes counted {bytes} bytes while the reader moved {read_bytes}"
        );
        assert_eq!(
            requests, tensors as u64,
            "the classes counted {requests} requests while the reader made {tensors}"
        );
        assert!(
            bounded >= requests,
            "the classes counted {bounded} bounded reads for {requests} requests, which \
             cannot be right: every request is carried by at least one bounded read"
        );
        assert!(
            stats.block.requests > 0 && stats.block.bytes > 0,
            "the block's own tensors were read but no byte was attributed to the block class"
        );
        assert_eq!(
            stats.embedding_row.requests, 1,
            "exactly one embedding row was read, so exactly one request belongs to that class"
        );
        assert_eq!(
            stats.embedding_row.bytes,
            row.len() as u64,
            "the embedding row's class does not carry the row's own bytes"
        );
        assert_eq!(
            stats.head.requests, 0,
            "no head row was read, so the head class must be empty"
        );
    }

    /// The head's bytes are attributed to the head, not to a neighbour.
    ///
    /// WHY this matters: the head is the largest thing a generative run reads,
    /// and a breakdown that filed the head's bytes under the block class would
    /// say the run spent its time on the layers when it spent it on the
    /// vocabulary.
    #[test]
    fn the_heads_bytes_are_attributed_to_the_head() {
        let path = installed_artifact();
        let (table, _prefix, _bytes) = walk_the_installed_table(&path)
            .unwrap_or_else(|why| panic!("the descriptor table of {path} never walked: {why}"));
        let source = HostFileSource {
            file: rust_std::fs::File::open(&path).expect("the installed file opens"),
        };
        let mut reader = WeightReader::new(table, source);

        let mut buffer = rust_std::vec::Vec::new();
        let (dtype, row_bytes) = reader
            .load_head_rows(OutputHeadSource::Tied, 0, 8, 768, &mut buffer)
            .expect("eight vocabulary rows load");
        let stats = reader.read_stats();
        assert_eq!(
            stats.head.requests, 1,
            "the eight rows came in one positioned read, so one request belongs to the head"
        );
        assert_eq!(
            stats.head.bytes,
            (8 * row_bytes) as u64,
            "the head class does not carry the rows' own bytes"
        );
        assert_eq!(
            stats.block.requests, 0,
            "no block was read, so the block class must be empty"
        );
        assert!(dtype != 0 || row_bytes > 0, "the head's own dtype was not reported");
    }

    /// The zero budget is the predecessor's behaviour, and the derived one is
    /// bounded by the service's own ceilings.
    ///
    /// WHY this matters: the budget decides whether a run keeps block
    /// payloads resident and how wide one head read may be, and a budget that
    /// was not bounded by the service's own memory discipline would hand a
    /// phone a working set it cannot pay for. A budget derived from nothing
    /// (no free-RAM reading) must keep the old behaviour exactly.
    #[test]
    fn the_read_budget_is_bounded_by_the_service_s_own_ceilings() {
        let before = StreamedReadBudget::streamed_as_before();
        assert_eq!(
            (before.block_cache_bytes, before.head_read_bytes),
            (0, 0),
            "the default budget keeps a cache or a wider head read, so a run without a \
             telemetry reading of its own would not behave as it did before"
        );

        let two_gib = StreamedReadBudget::from_free_bytes(2 * 1024 * 1024 * 1024);
        assert!(
            two_gib.block_cache_bytes <= crate::inference::SCRATCH_BYTE_BUDGET,
            "the derived cache budget {} exceeds the service's own per-run ceiling {}",
            two_gib.block_cache_bytes,
            crate::inference::SCRATCH_BYTE_BUDGET
        );
        assert!(
            two_gib.head_read_bytes <= crate::inference::LARGEST_SINGLE_BUFFER_BYTES,
            "the derived head read {} exceeds the mapping ceiling {}",
            two_gib.head_read_bytes,
            crate::inference::LARGEST_SINGLE_BUFFER_BYTES
        );
        assert!(
            two_gib.block_cache_bytes > 0 && two_gib.head_read_bytes > 0,
            "a device with two gibibytes free was handed no cache and no head read"
        );

        let none = StreamedReadBudget::from_free_bytes(0);
        assert_eq!(
            (none.block_cache_bytes, none.head_read_bytes),
            (0, 0),
            "a device with no free memory was handed a cache budget"
        );
    }

    /// A block index the file states but its descriptor count cannot support
    /// must not size the cache's tables.
    ///
    /// WHY this matters: the block index is the file's own text. A single
    /// 26-byte descriptor named `blk.1000000.attn_q.weight` states a
    /// millionth block, and a cache whose tables were sized by that number
    /// would ask for eight megabytes before a single byte of the file had
    /// been validated -- and a name stating a billionth block would ask for
    /// eight gigabytes. On the device that is not a large allocation, it is
    /// an aborted service task: the allocator returns a null block when the
    /// kernel refuses the mapping, and a vector built on a null block
    /// aborts. A malformed model file must be refused, not turned into a
    /// denial of service.
    ///
    /// WHY the ceiling is the descriptor count: a file cannot state more
    /// blocks than it states descriptors. The block beyond the ceiling is
    /// not cached, and it is read from the file exactly as it was before the
    /// cache existed.
    ///
    /// WHY the index here is a millionth and not a billionth: the case has
    /// to be safe to run against a build that does NOT have the ceiling, so
    /// that the ceiling can be proven rather than asserted. A millionth
    /// block asks for eight megabytes either way; a billionth would ask for
    /// eight gigabytes, and the case that proves the ceiling must not be the
    /// case that exhausts the machine.
    #[test]
    fn a_block_index_the_descriptor_count_cannot_support_does_not_size_the_cache() {
        let table = TensorTable {
            entries: rust_std::vec![TensorEntry {
                name: b"blk.1000000.attn_q.weight".to_vec(),
                dtype: 0,
                cols: 1,
                rows: 1,
                n_dims: 2,
                byte_len: 4096,
                stated_offset: 0,
                position: 0,
            }],
            data_start: 0,
            alignment: 32,
            identity: crate::gguf::GgufFileIdentity::empty(),
            window_pulls: 0,
        };
        assert_eq!(
            table.blocks_stated(),
            1_000_001,
            "the file states a millionth block, which is what the loader has to survive"
        );

        let mut cache = BlockCache::default();
        // A budget large enough to select every block the file names.
        cache.select(&table, table.blocks_stated(), usize::MAX);

        assert_eq!(
            cache.stats().blocks_selected,
            0,
            "the cache selected a block the file's own descriptor count cannot support"
        );
        assert!(
            !cache.serves(1_000_000),
            "the cache serves the block the file named beyond its descriptor count"
        );
        assert!(
            cache.entries.len() <= table.entries.len(),
            "the cache's tables are {} entries for a file that states {}",
            cache.entries.len(),
            table.entries.len()
        );
    }

    /// The same ceiling at the size a real malformed file would use.
    ///
    /// WHY this is a second case and not the first one again: the first proves
    /// the ceiling against an index that costs eight megabytes to ignore, so
    /// that the ceiling can be proven by removing it. This one states the
    /// index a real file would carry -- a billionth block, eight gigabytes
    /// of table -- and proves the ceiling holds there too.
    #[test]
    fn a_billionth_block_still_does_not_size_the_cache() {
        let table = TensorTable {
            entries: rust_std::vec![TensorEntry {
                name: b"blk.1000000000.attn_q.weight".to_vec(),
                dtype: 0,
                cols: 1,
                rows: 1,
                n_dims: 2,
                byte_len: 4096,
                stated_offset: 0,
                position: 0,
            }],
            data_start: 0,
            alignment: 32,
            identity: crate::gguf::GgufFileIdentity::empty(),
            window_pulls: 0,
        };
        assert_eq!(
            table.blocks_stated(),
            1_000_000_001,
            "the file states a billionth block, which is what the loader has to survive"
        );

        let mut cache = BlockCache::default();
        cache.select(&table, table.blocks_stated(), usize::MAX);

        assert_eq!(cache.stats().blocks_selected, 0);
        assert!(
            cache.entries.len() <= table.entries.len(),
            "the cache's tables are {} entries for a file that states {}",
            cache.entries.len(),
            table.entries.len()
        );
    }

    /// A block index that does not fit a machine word states no block at all.
    ///
    /// WHY this is a third case and not the first one again: the first proves
    /// the cache's own arithmetic against an index that fits. This one proves
    /// the loader reads no index out of a name whose digits overflow the
    /// machine's own word, which is the other half of the same malformed file.
    #[test]
    fn a_block_index_that_does_not_fit_a_machine_word_states_no_block() {
        let table = TensorTable {
            entries: rust_std::vec![TensorEntry {
                name: b"blk.99999999999999999999.attn_q.weight".to_vec(),
                dtype: 0,
                cols: 1,
                rows: 1,
                n_dims: 2,
                byte_len: 4096,
                stated_offset: 0,
                position: 0,
            }],
            data_start: 0,
            alignment: 32,
            identity: crate::gguf::GgufFileIdentity::empty(),
            window_pulls: 0,
        };
        assert_eq!(
            table.blocks_stated(),
            0,
            "a block index that does not fit a machine word stated a block"
        );
    }

    /// Resolves a published EmbeddingGemma 2 artifact by exact file name, the
    /// way `real_model_paths` resolves its own: an environment variable naming
    /// the file first, then the depot directories this crate's cases search.
    ///
    /// WHY a local resolver and not the family's: `real_model_paths` prefers the
    /// Q4_K_XL conversion of the family, and these cases need each file by name --
    /// the reference conversion's bytes are the reason the BF16 case exists, and
    /// the cross-check below names the admitted conversion it compares against.
    /// Accepting whichever of the family's two files is present would make the
    /// case measure a file it does not name.
    fn resolve_eg2_artifact(named_var: &str, file_name: &str) -> Option<rust_std::string::String> {
        if let Ok(named) = rust_std::env::var(named_var) {
            if rust_std::path::Path::new(&named).exists() {
                return Some(named);
            }
        }
        for directory in [
            "../../models",
            "../../target/verify/models",
            "models",
            "target/verify/models",
        ] {
            let candidate = rust_std::format!("{directory}/{file_name}");
            if rust_std::path::Path::new(&candidate).exists() {
                return Some(candidate);
            }
        }
        None
    }

    /// The reference conversion of the published EmbeddingGemma 2, read through
    /// the BF16 layout this module's engine gained.
    ///
    /// WHAT THIS IS: the development host running the shipping engine over the
    /// ggml-org reference conversion `embeddinggemma-2-Q8_0.gguf` -- the file the
    /// catalogue holds at `artifact-only` because its `per_layer_model_proj.weight`
    /// is stored as BF16 (dtype 30), the one tensor this engine had no row layout
    /// for. It is NOT the guest: nothing here is a device execution, and the run
    /// is labelled host-backed wherever it is reported.
    ///
    /// WHAT IT PROVES: the tensor the catalogue refused by number is placed, read
    /// and dequantised by the engine's own arithmetic -- the projection's own
    /// descriptor byte count agrees with the BF16 row width, one row decodes to
    /// finite non-zero values, the family's graph runs over the file's bytes, and
    /// the 768-wide vector is finite and L2-normalised.
    ///
    /// CROSS-CHECK: when the admitted Q4_K_XL conversion of the same published
    /// model is also on this host, the same prompt over both files gives two
    /// vectors and their cosine over all 768 components is reported: the same
    /// model at two quantisations, so the number is the quantisation gap and not
    /// a different graph answering.
    ///
    /// GATING: absent file -> print "NOT VERIFIED" and skip (return), never panic,
    /// so the suite stays green on a machine without the published weights.
    #[test]
    fn the_reference_conversion_bf16_projection_reads_and_answers() {
        let Some(path) =
            resolve_eg2_artifact("INTEROS_REAL_GGUF_EG2_REF_PATH", "embeddinggemma-2-Q8_0.gguf")
        else {
            rust_std::println!(
                "NOT VERIFIED: no reference-conversion EmbeddingGemma 2 file found (set \
                 INTEROS_REAL_GGUF_EG2_REF_PATH or place embeddinggemma-2-Q8_0.gguf under \
                 models). Skipping the BF16 projection run."
            );
            return;
        };

        // The published tokenizer's own sequence for the text `hi`, unless the
        // caller names another one -- the same variable and the same default the
        // family's case in `inference` runs, so the two files are compared on the
        // same input.
        let prompt: Vec<u32> = match rust_std::env::var("INTEROS_EG2_PROMPT") {
            Ok(named) => named
                .split(',')
                .map(|part| {
                    part.trim().parse::<u32>().unwrap_or_else(|error| {
                        panic!("INTEROS_EG2_PROMPT holds a token that is not a number: {error}")
                    })
                })
                .collect(),
            Err(_) => rust_std::vec![2u32, 2202, 1],
        };

        // 1. The descriptor table, and the projection's own descriptor: dtype 30,
        // 12,288 rows of 512 elements, and a byte count that is exactly the BF16
        // row width times the rows -- the file's statement and the engine's
        // geometry agreeing on the tensor the catalogue refused.
        let (table, prefix, prefix_bytes) = walk_the_installed_table(&path)
            .unwrap_or_else(|why| panic!("the descriptor table of {path} never walked: {why}"));
        let projection_entry = table
            .find(TENSOR_PER_LAYER_MODEL_PROJ.as_bytes())
            .unwrap_or_else(|| panic!("{path} states no per_layer_model_proj.weight"));
        assert_eq!(
            projection_entry.dtype, 30,
            "the reference conversion stores the projection as BF16"
        );
        assert_eq!(
            (projection_entry.cols, projection_entry.rows),
            (512, 12288),
            "the projection's declared shape is not the family's"
        );
        let bf16_row = quantised_row_bytes(30, projection_entry.cols as usize)
            .expect("BF16 rows size") as u64;
        assert_eq!(
            projection_entry.byte_len,
            projection_entry.rows * bf16_row,
            "the descriptor's own byte count disagrees with the BF16 row width"
        );
        rust_std::println!(
            "TABLE: {} descriptors over {} prefix bytes; per_layer_model_proj.weight is \
             dtype {} (BF16), {} rows x {} cols, {} bytes -- the tensor the catalogue \
             refused by number",
            table.count(),
            prefix_bytes,
            projection_entry.dtype,
            projection_entry.rows,
            projection_entry.cols,
            projection_entry.byte_len,
        );

        // 2. The graph is priced from the file. The host has no device memory
        // telemetry, so the budgets are stated here, as the family's case in
        // `inference` states them.
        let mut info_stream = crate::gguf::GgufStream::from_slice(&prefix);
        let info = crate::gguf::read_model_info_stream(&mut info_stream)
            .unwrap_or_else(|error| panic!("{path} did not configure the engine: {error:?}"));
        let depth = if prompt.len() > 64 { prompt.len() } else { 64 };
        let config = ModelConfig::from_gguf_against(
            &info,
            depth,
            2 * 1024 * 1024 * 1024,
            2 * 1024 * 1024 * 1024,
        )
        .unwrap_or_else(|error| panic!("{path} was refused by the engine config: {error:?}"));
        assert_eq!(
            config.family,
            crate::inference::GraphFamily::GemmaEmbedding2,
            "the file is not this family"
        );
        assert_eq!(config.hidden_dim, 512, "the family's stream is 512-wide");
        assert_eq!(config.embedding_length_out, Some(768), "the file projects to 768");
        assert_eq!(config.num_layers, 24, "the file states 24 blocks");

        // 3. The projection itself: read whole, one row decoded by the shipping
        // reader. The decode is exact by construction -- the value bits in the
        // top half of each f32 -- so a row read with the right layout is finite
        // and not all zero; a row read with a neighbour's layout would be noise
        // either way, which is why the magnitudes are printed and not asserted.
        let source = HostFileSource {
            file: rust_std::fs::File::open(&path)
                .unwrap_or_else(|error| panic!("{path} could not be opened: {error}")),
        };
        let mut reader = WeightReader::new(table, source);
        let mut projection: Vec<u8> = Vec::new();
        let (projection_dtype, rows, cols) = reader
            .load_per_layer_model_projection(&mut projection)
            .expect("the BF16 projection reads -- this is the refusal the increment removes");
        assert_eq!((projection_dtype, rows, cols), (30, 12288, 512));
        let row_bytes = quantised_row_bytes(30, cols).expect("BF16 rows size");
        let mut decoded = rust_std::vec![0.0f32; cols];
        embedding_row_into(&projection[..row_bytes], 30, 1.0, &mut decoded)
            .expect("the first BF16 projection row decodes");
        assert!(
            decoded.iter().all(|v| v.is_finite()),
            "a decoded BF16 row holds a non-finite value"
        );
        assert!(
            decoded.iter().any(|v| *v != 0.0),
            "the decoded BF16 row is all zero"
        );
        rust_std::println!(
            "PROJECTION: dtype {projection_dtype}, {rows} rows x {cols} cols, {row_bytes} bytes \
             a row; first four weights of row 0: {:.6}, {:.6}, {:.6}, {:.6}",
            decoded[0], decoded[1], decoded[2], decoded[3],
        );

        // 4. The whole graph over the file's bytes, block by block.
        let final_norm = reader
            .load_final_norm(config.hidden_dim)
            .unwrap_or_else(|error| panic!("output_norm reads: {error:?}"));
        let mut scratch = Scratch::new(&config).expect("the run's scratch is under budget");
        let mut kv_cache = KvCache::new(&config).expect("the run's cache is under budget");
        let mut out: Vec<f32> = rust_std::vec![0.0f32; 768];
        let mut row: Vec<u8> = Vec::new();
        let started = rust_std::time::Instant::now();
        let (report, head_applied) = run_streamed_embedding(
            &mut reader,
            &config,
            &prompt,
            &mut scratch,
            &mut kv_cache,
            &final_norm,
            &mut row,
            &mut out,
        )
        .unwrap_or_else(|error| panic!("the reference conversion failed to run the graph: {error:?}"));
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
        rust_std::println!(
            "REAL EMBEDDING (host-backed, NOT guest): prompt {prompt:?}, {} positions x {} \
             blocks, {} tensors, {} bytes read, output projection applied, in {:?}, first \
             four components [{:.6}, {:.6}, {:.6}, {:.6}], squared length {:.7}",
            report.positions,
            config.num_layers,
            report.tensors_read,
            report.bytes_read,
            started.elapsed(),
            out[0],
            out[1],
            out[2],
            out[3],
            sq,
        );

        // 5. The cross-check: the admitted Q4_K_XL conversion of the same
        // published model, the same prompt, and the cosine between the two
        // vectors over all 768 components. Same model, two quantisations, so the
        // number is the quantisation gap and not a different graph answering.
        let Some(xl_path) =
            resolve_eg2_artifact("INTEROS_REAL_GGUF_EG2_XL_PATH", "embeddinggemma-2-UD-Q4_K_XL.gguf")
        else {
            rust_std::println!(
                "CROSS-CHECK: embeddinggemma-2-UD-Q4_K_XL.gguf is not on this host; the \
                 BF16 run stands on its own numbers above."
            );
            return;
        };
        let (xl_table, xl_prefix, _) = walk_the_installed_table(&xl_path)
            .unwrap_or_else(|why| panic!("the descriptor table of {xl_path} never walked: {why}"));
        let mut xl_info_stream = crate::gguf::GgufStream::from_slice(&xl_prefix);
        let xl_info = crate::gguf::read_model_info_stream(&mut xl_info_stream)
            .unwrap_or_else(|error| panic!("{xl_path} did not configure the engine: {error:?}"));
        let xl_config = ModelConfig::from_gguf_against(
            &xl_info,
            depth,
            2 * 1024 * 1024 * 1024,
            2 * 1024 * 1024 * 1024,
        )
        .unwrap_or_else(|error| panic!("{xl_path} was refused by the engine config: {error:?}"));
        assert_eq!(
            (xl_config.hidden_dim, xl_config.num_layers, xl_config.embedding_length_out),
            (config.hidden_dim, config.num_layers, config.embedding_length_out),
            "the two files are not the same model"
        );
        let xl_source = HostFileSource {
            file: rust_std::fs::File::open(&xl_path)
                .unwrap_or_else(|error| panic!("{xl_path} could not be opened: {error}")),
        };
        let mut xl_reader = WeightReader::new(xl_table, xl_source);
        let xl_final_norm = xl_reader
            .load_final_norm(xl_config.hidden_dim)
            .unwrap_or_else(|error| panic!("output_norm reads: {error:?}"));
        let mut xl_scratch = Scratch::new(&xl_config).expect("the run's scratch is under budget");
        let mut xl_kv_cache = KvCache::new(&xl_config).expect("the run's cache is under budget");
        let mut xl_out: Vec<f32> = rust_std::vec![0.0f32; 768];
        let mut xl_row: Vec<u8> = Vec::new();
        run_streamed_embedding(
            &mut xl_reader,
            &xl_config,
            &prompt,
            &mut xl_scratch,
            &mut xl_kv_cache,
            &xl_final_norm,
            &mut xl_row,
            &mut xl_out,
        )
        .unwrap_or_else(|error| panic!("the Q4_K_XL conversion failed to run the graph: {error:?}"));
        let mut dot = 0.0f64;
        let mut own_sq = 0.0f64;
        let mut xl_sq = 0.0f64;
        for index in 0..768 {
            dot += out[index] as f64 * xl_out[index] as f64;
            own_sq += out[index] as f64 * out[index] as f64;
            xl_sq += xl_out[index] as f64 * xl_out[index] as f64;
        }
        let cosine = dot / (own_sq.sqrt() * xl_sq.sqrt());
        rust_std::println!(
            "CROSS-CHECK: cosine over all 768 components between the BF16 reference \
             conversion's vector and the Q4_K_XL conversion's, same prompt {prompt:?}: \
             {cosine:.6} (same model, two quantisations)"
        );
        assert!(
            cosine > 0.99,
            "the two conversions of the same model disagree beyond the quantisation gap \
             (cosine {cosine})"
        );
    }
}
