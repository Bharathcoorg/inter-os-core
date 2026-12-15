# Whisper full-graph gap analysis

**Status of this document:** a gap analysis. Nothing described here as missing is
implemented, and nothing described here as present is planned — it is code that
already exists in this tree. `WHISPER_FULL_GRAPH_IMPLEMENTED` is `false`
(`userspace/system-service/src/whisper.rs:55`) and this document does not change
that.

**What it is for:** a contributor who wants to make Whisper speech recognition
actually run on the device needs to know precisely which parts of the graph are
already written, which are not, what an artifact that satisfies the existing
reader looks like, and which gates — source-level *and* capability-level — have
to be reopened and re-pinned first. This is that list.

**Anchor for the line numbers below** (the two largest files cited here are being
edited in this working tree by other agents, so numbers drift):

| file | SHA-256 at time of writing |
| --- | --- |
| `userspace/system-service/src/whisper.rs` | `4AD3EDB3BD7D5F2AB7A9A432DCB3347CB7D0A12D7E39497B30AC40BA602B358E` |
| `userspace/system-service/src/voice.rs` | `0BF5DFE669ABF0B7FC88BE04DB90DA55FF7C831224D8B6BDE293FC55DCB3F513` |
| `kernel/src/services.rs` | `D9FD06E3D5C764FB429C4EAE5329F561602035A3969EDF97D6805E9FD806EB4F` |

Re-derive any line number with `git grep -n <symbol>` before relying on it. The
**symbol names** are the stable part of this document; the **line numbers** are a
snapshot. `whisper.rs`, `kokoro.rs` and `voice.rs` at these hashes are commit
`cedfa020` ("docs(voice): state the heap the two voice graphs sit behind, where
they state none"), amended by `1301b46d`; `HEAD` was `1301b46d` when this was
written.

**Evidence classes used below**, following the platform's own convention
(`docs/PLATFORM_REALITY_CONTRACT.md`): *source-only* (the code exists and
compiles), *unit-tested* (a host unit test drives it), *QEMU-verified*, and
*not implemented*. Nothing in this document is QEMU-verified or
hardware-verified. No Whisper transcript has ever been produced by this platform.

---

## 1. Where the path stands, in one table

| stage | where | state |
| --- | --- | --- |
| 16 kHz PCM16 → 80-bin log-mel frame streamer | `inference.rs:7001` `WhisperFrameStreamer` | implemented, unit-tested |
| VAD / resampling / capture | `voice.rs`, `sdk/rust/interos-std/src/audio.rs` | implemented, unit-tested |
| AC'97 capture + playback rings | kernel audio | implemented |
| GGUF v3 header / tensor-directory probe | `whisper.rs:566` `probe_whisper_gguf` | implemented, unit-tested |
| F32/F16 tensor streaming reader | `whisper.rs:813` `read_tensor_floats` | implemented, unit-tested |
| Sinusoidal positional embeddings | `whisper.rs:1008` | implemented, unit-tested |
| LayerNorm / linear / GELU / softmax primitives | `whisper.rs:1036`, `1075`, `1139` | implemented, unit-tested |
| Encoder block (pre-norm, bidirectional MHA, FFN) | `whisper.rs:1239`, `1675` | implemented, unit-tested |
| Decoder block (causal self-attn, cross-attn, FFN) | `whisper.rs:1290`, `1724` | implemented, unit-tested |
| Autoregressive greedy decode loop | `whisper.rs:1372`, and inline in `1785` | implemented, unit-tested |
| Streamed conv stem (k=3, s=1 → k=3, s=2) | `whisper.rs:1528` | implemented, unit-tested |
| **The gate** | `whisper.rs:55`, `whisper.rs:1942`, `whisper.rs:2031` | **closed** |
| Full-vocabulary detokenizer (BPE, 51 865 tokens) | — | **not implemented** |
| 30-second (3000-frame) encoder window buffering | — | **not implemented** |
| `head_count` validation in the streamed path | — | **not implemented** (crash vector, see §3.3) |
| A verified Whisper GGUF artifact in the depot | `models/registry.json` | **not present** |
| Reference verification of a transcript against a real model | — | **not implemented** |

The headline: **the transformer is written.** What is missing is the artifact,
the vocabulary, the audio window, one validation, the capability, and the
verification. See §9 for how this differs from the survey this analysis answers.

---

## 2. What the code already does

### 2.1 Which tensor groups the probe expects, and which are actually read

`probe_whisper_gguf` (`whisper.rs:566`) parses the GGUF header, the KV block and
the whole tensor directory in one sequential pass over an 8 KiB buffered cursor
(`whisper.rs:414` `WhisperCursor`, `CURSOR_BUF_BYTES = 8192` at
`whisper.rs:78`), recording a `WhisperTensorSlice` descriptor —
`present`, `rel_offset`, `file_offset` (`= data_start + rel_offset`), `dims`,
`n_dims`, `tensor_type` (`whisper.rs:123`) — for every tensor name it recognises.

Tensor names are matched **exactly** at `whisper.rs:727-763`:

| tensor group | GGUF name matched | declared in | read by | state |
| --- | --- | --- | --- | --- |
| encoder conv1 weight/bias | `encoder.conv1.weight`, `encoder.conv1.bias` | `whisper.rs:396-397` | `whisper.rs:898`, `907`, `1555`, `1558` | read |
| encoder conv2 weight/bias | `encoder.conv2.weight`, `encoder.conv2.bias` | `whisper.rs:398-399` | `whisper.rs:915`, `923`, `1576`, `1579` | read |
| encoder post-norm | `encoder.ln_post.weight`, `encoder.ln_post.bias` | `whisper.rs:400-401` | `whisper.rs:1841-1842` | read only behind the gate |
| decoder positional embedding | `decoder.positional_embedding` | `whisper.rs:403` | `whisper.rs:1861` | read only behind the gate |
| decoder final norm | `decoder.ln.weight`, `decoder.ln.bias` | `whisper.rs:404-405` | `whisper.rs:1879-1880` | read only behind the gate |
| decoder token embedding | `decoder.token_embedding.weight` **or** `token_embd.weight` | `whisper.rs:407` | `whisper.rs:938`, `1860`, `1896` | read |
| encoder block `N` (0 ≤ N < 12) | `encoder.blocks.N.attn_ln.{weight,bias}`, `.attn.{query,key,value,out}.{weight,bias}`, `.mlp_ln.{weight,bias}`, `.mlp.0.{weight,bias}`, `.mlp.2.{weight,bias}` | `WhisperStreamedEncoderBlock` `whisper.rs:218-228`, parsed by `parse_field` `whisper.rs:273` | `whisper.rs:1700-1716` via `encoder_block_streamed` | read only behind the gate |
| decoder block `N` (0 ≤ N < 12) | `decoder.blocks.N.attn_ln.*`, `.attn.*` (self), `.cross_attn_ln.*`, `.cross_attn.*`, `.mlp_ln.*`, `.mlp.0.*`, `.mlp.2.*` | `WhisperStreamedDecoderBlock` `whisper.rs:294-307`, parsed by `parse_field` `whisper.rs:361` | `whisper.rs:1752-1776` via `decoder_block_streamed` | read only behind the gate |
| anything else | — | — | — | **never read** |

Field names follow ggml-org/whisper.cpp's converter, and the element layouts the
reader assumes are the ggml/GGUF `ne[0]`-fastest convention:

* conv1: `ne = {3, 80, d_model}` — the reader strides output channels by
  `mel_bins * 3` (`whisper.rs:1556-1558`) and indexes the tapped input by
  `w_row[m * 3 + k]` (`whisper.rs:1563`).
* conv2: `ne = {3, d_model, d_model}` — stride `d_model * 3`
  (`whisper.rs:1577-1579`).
* token embedding: `ne[0] = d_model` — element offset `token_id * d_model`
  (`whisper.rs:1860`, `1896`, `938`), and the probe *asserts* `dims[0] ==
  embedding_length` (`whisper.rs:805`).

**What is required in order to probe at all** (`whisper.rs:661-668`, `769-784`,
`803-808`):

1. `general.architecture == "whisper"` — anything else is
   `UnsupportedArchitecture`.
2. `encoder_blocks > 0`, `embedding_length > 0`, `mel_bins == 80`,
   `vocab_size > 0`, `embedding_length <= 512` (`MAX_WHISPER_EMBED_DIM`,
   `whisper.rs:79`).
3. At least `tensor_count >= 5` and `kv_count >= 1` (`whisper.rs:583`).
4. All five of `encoder.conv1.{weight,bias}`, `encoder.conv2.{weight,bias}`,
   `decoder.token_embedding.weight` must be present and must be **F32 (0) or
   F16 (1)** — no quantised type is accepted (`whisper.rs:780-782`).
5. `encoder_conv1_b.dims[0]`, `encoder_conv2_b.dims[0]` and
   `decoder_token_embd.dims[0]` must all equal `embedding_length`
   (`whisper.rs:803-808`).
6. `whisper.encoder.block_count` (or `whisper.block_count`) and
   `whisper.decoder.block_count` are each capped at `WHISPER_MAX_LAYERS = 12`
   (`whisper.rs:90`) wherever they are used — a tensor named
   `encoder.blocks.13.*` is silently dropped from the spec
   (`whisper.rs:745`).
7. `general.alignment` must be a power of two ≤ `MAX_TENSOR_ALIGNMENT`
   (`whisper.rs:620-622`); GGUF version must be 1–3 (`whisper.rs:578-580`);
   legacy whisper.cpp GGML magic `0x67676d6c` is rejected as `LegacyGgmlFormat`
   (`whisper.rs:73`, `571-573`).
8. `tokenizer.ggml.tokens` must be an array of strings; only its **first
   `MAX_INLINE_VOCAB_TOKENS = 64` entries** are kept, at
   `MAX_TOKEN_TEXT_BYTES = 16` bytes each (`whisper.rs:80-81`, `643-652`).
   `vocab_size` is the *full* count, so the spec knows the vocabulary is
   51 865 wide while holding text for 64 of them.

**What the probe does not validate, and what the streamed path therefore
assumes:** `head_count` is read from
`whisper.encoder.attention.head_count` or `whisper.attention.head_count`
(`whisper.rs:630-633`) and is **never checked to be non-zero, nor checked
against `embedding_length`**. See §3.3.

Metadata keys are read into a 64-byte buffer and **any key longer than 64 bytes
is skipped whole** (`whisper.rs:599`, `604-611`). Every key Whisper needs today
is shorter than that.

### 2.2 The reachable helper that is *not* transcription

`decode_whisper_mels_with_gguf` (`whisper.rs:873`) is the only model-backed
function reachable without the gate. It:

1. averages every input mel frame into one 80-bin mean frame
   (`whisper.rs:887-894`);
2. runs conv1 and conv2 with only the **centre kernel tap** (`whisper.rs:896-927`)
   — `tap[c1]` where `c1 = k1 / 2`;
3. scores the resulting single vector against each of the (at most 64) inline
   vocabulary rows of `decoder.token_embedding.weight` and copies that token's
   text out (`whisper.rs:929-956`).

It has no positional embedding, no transformer, no sequence and no decode loop.
This is the function the module header's "Platform Truth Contract" bullet is
describing (`whisper.rs:20-25`), and the description is accurate **for that
function**. It is not accurate as a description of the file: the streamed path
below contains all five stages the bullet lists as missing.

### 2.3 The DSP front-end that feeds it

`WhisperFrameStreamer` (`inference.rs:7001`) turns normalised 16 kHz f32
samples into 80-bin log10-mel frames with a 400-point Hann window and a 160
sample hop — 100 frames per second — and `flush()` zero-pads the tail
(`inference.rs:7027-7058`). It runs on `voiced`'s zero-allocation state
(`voice.rs:57`, `64`) and is bounded to `ASR_MEL_FRAMES_MAX = 8` frames per IPC
call (`voice.rs:47`, `1080-1084`).

---

## 3. The unreachable streamed path: what it already does, and what it does not

Two entry points, both behind the gate:

* `transcribe_whisper_mels_streamed` (`whisper.rs:1785`) — the whole pipeline,
  caller-supplied scratch, no allocation.
* `transcribe_whisper_mels_streamed_auto` (`whisper.rs:1984`) — the same, but it
  `alloc::vec!`s its own scratch (`whisper.rs:2005`). This is the **only**
  allocating non-test function in the module, and it is the reason the gate is
  also a capability decision (§4).

Both are linked into the bare-metal build and unreachable while
`WHISPER_FULL_GRAPH_IMPLEMENTED` is `false`.

### 3.1 What it already does

`transcribe_whisper_mels_streamed` performs, in order:

| # | step | code |
| --- | --- | --- |
| 1 | shape checks: layers ≤ 12, `d_model ≤ 512`, prompt non-empty | `whisper.rs:1796-1810` |
| 2 | completeness check: `encoder_ln_post`, `decoder_pos_embd`, `decoder_ln`, and every `encoder_layer_blocks[..enc_layers]` / `decoder_layer_blocks[..dec_layers]` must be `is_complete()`, else `MissingTensor` | `whisper.rs:1811-1820` |
| 3 | scratch sizing (no allocation) | `whisper.rs:1822-1832`, `1960` |
| 4 | **temporal 2× conv stem**: conv1 k=3 s=1 p=1 + GELU → conv2 k=3 s=2 p=1 + GELU, `T_enc = (T_mel + 1) / 2` | `whisper.rs:1528` called at `1834` |
| 5 | **sinusoidal positional embeddings** added to the encoder output | `whisper.rs:1008` called at `1835` |
| 6 | **`enc_layers` encoder transformer blocks** — pre-LN, bidirectional MHA, residual, pre-LN, d→4d GELU d FFN, residual | `whisper.rs:1675` called at `1837` |
| 7 | `encoder.ln_post` LayerNorm, copied back over the encoder output | `whisper.rs:1841-1844` |
| 8 | **autoregressive greedy loop**: token + positional embedding per position, `dec_layers` decoder blocks, `decoder.ln`, argmax over the whole vocabulary against `decoder.token_embedding.weight` | `whisper.rs:1853-1920` |
| 9 | EOT check, inline-token text copy into `text_out`, token appended, `cur_len` grown | `whisper.rs:1906-1919` |

Decoder blocks do **causal** self-attention and **non-causal** cross-attention
into the encoder output (`whisper.rs:1755` with `causal = true`,
`whisper.rs:1763` with `causal = false`); the softmax is a max-subtracted
exp-sum (`whisper.rs:1654-1659`); the attention scale is
`1 / sqrt(d_model / n_heads)` (`whisper.rs:1631-1632`).

The streamed pipeline is exercised end to end against a synthetic full-graph
GGUF by `streamed_whisper_full_transformer_synthetic_gguf`
(`whisper.rs:2711`) and the conv stem by
`temporal_conv_stem_downsamples_2x_and_preserves_order` (`whisper.rs:2686`).
Both build their own fixture in the test module
(`build_full_synthetic_whisper_gguf`, `whisper.rs:2560`), which is *not* a
Whisper model — it is identity-ish matrices and uniform constants that assert
shape, ordering and termination, not accuracy.

### 3.2 What it does not do

1. **It never sees a real artifact.** Every test fixture is synthetic
   (`build_synthetic_whisper_gguf`, `whisper.rs:2092`;
   `build_full_synthetic_whisper_gguf`, `whisper.rs:2560`); the depot holds only
   `models/ggml-tiny.en.bin`, a legacy GGML binary rejected at
   `whisper.rs:571-573`, and catalogued as `refused` in
   `models/registry.json`. No number produced by this path has ever been
   compared with a reference Whisper output.
2. **It cannot transcribe a Whisper window.** It encodes exactly the mel frames
   it is handed. Whisper's reference graph pads or crops the utterance to 30 s
   (3000 frames at 100 fps) and runs a 1500-position encoder. Nothing in
   `whisper.rs` or `voice.rs` accumulates frames to that window: `voiced` holds
   at most `ASR_MEL_FRAMES_MAX = 8` frames per call (`voice.rs:47`), resets its
   streamer on refusal (`voice.rs:1024`), and each accepted call decodes only
   the frames that arrived in it (`voice.rs:1104-1122`).
3. **It cannot say most words.** Only the first 64 vocabulary entries have text
   (`whisper.rs:643-652`); `whisper.rs:1911` copies text only when
   `best_tok < spec.inline_token_count`, so any token id ≥ 64 decodes to an
   empty piece even though the argmax itself is taken over all `vocab_size`
   entries (`whisper.rs:1895`). There is no BPE merge pass, no byte packing and
   no Unicode handling: `MAX_TOKEN_TEXT_BYTES = 16` and a raw byte copy into a
   40-byte IPC field (`VOICE_ASR_INLINE_TEXT_MAX`, `audio.rs:336`).
4. **The prompt is one token.** `transcribe_whisper_mels_streamed_auto` prompts
   with `[SOT]` alone (`whisper.rs:1994`, `2011`). It carries no language, task
   or timestamp tokens, so the decode header is not the reference header.
5. **The `flushed` flag is ignored.** `vfs_decode_whisper_mels` takes
   `_flushed` (`whisper.rs:2028`) and never reads it; nothing distinguishes
   "partial utterance" from "end of utterance".
6. **It re-reads the whole vocabulary at every step.** The argmax streams
   `decoder.token_embedding.weight` from VFS one row at a time, once per
   candidate token, per generated token (`whisper.rs:1895-1905`). For a real
   51 865-token tiny model at `d_model = 384`, F32, that is
   51 865 × 384 × 4 B ≈ **79.7 MB of file reads per generated token** and, at
   `max_tokens = 32`, ≈ **2.5 GB per utterance**. That figure is arithmetic from
   the code, not a measurement — but it is the arithmetic the code performs.
7. **It has no notion of which file it opened.** `probe_vfs_whisper_gguf`
   (`whisper.rs:1928-1939`) walks `WHISPER_GGUF_PATHS` (`whisper.rs:64`) and
   returns the first path that probes; there is no digest, no size and no
   identity check, so a mismatched artifact is admitted on header shape alone.

### 3.3 One defect that is not a missing stage: `head_count` is unchecked

`mha_streamed` divides by `n_heads` (`whisper.rs:1631`:
`let head_dim = d_model / n_heads;`) without an `n_heads == 0` or
`d_model % n_heads != 0` check, and neither `encoder_block_streamed`
(`whisper.rs:1675`) nor `decoder_block_streamed` (`whisper.rs:1724`) validates
it either. The in-memory variants *do* check it
(`multi_head_attention`, `whisper.rs:1152-1161`), so the two formulations of the
same layer disagree.

`probe_whisper_gguf` does not require `head_count` to be present (§2.1): it
defaults to `0` and the probe's required-field list never mentions it. So a
GGUF whose KV names the field differently than
`whisper.encoder.attention.head_count` / `whisper.attention.head_count`
probes successfully, and the first attention division divides by zero. On a
`no_std` service task that is a panic, not a `STATUS_UNAVAILABLE`.

This must be fixed **before** the gate is lifted, not after: it is the one
place in the streamed path where untrusted artifact metadata reaches a division.

### 3.4 What the scratch would cost

`transcribe_whisper_mels_scratch_len` (`whisper.rs:1961-1973`) returns
`enc_need + dec_need + max(blk_need, t_mel * d_model)` f32 elements, with
`enc_need = ((t_mel + 1) / 2) * d_model`, `dec_need = min(1 + max_tokens, 64) *
d_model` and
`blk_need = 4·max(enc_need, dec_need) + 2·(dec_need + enc_need) + max(dec_need,
enc_need) + 4·d_model`.

| input | arithmetic | scratch |
| --- | --- | --- |
| the 8 frames `voiced` can pass today (`d_model = 384`, `max_tokens = 32`) | 1 536 + 12 672 + 93 312 | **107 520 f32 ≈ 420 KiB** |
| one full 30 s Whisper window (3000 frames, `d_model = 384`) | 576 000 + 12 672 + 4 058 880 | **4 647 552 f32 ≈ 17.7 MiB** |

`WhisperModelSpec` itself is about 32 KiB — 480 `WhisperTensorSlice`
descriptors (each 64 B) plus the 64-entry inline vocabulary — and
`probe_vfs_whisper_gguf` / `vfs_decode_whisper_mels` hold it **by value**
(`whisper.rs:1928`, `2037-2038`), so that is stack, not heap.

Both numbers matter: the first says the 8-frame path is affordable as a
caller-supplied buffer; the second says a real 30-second transcription cannot
happen inside `voiced`'s current zero-allocation discipline.

---

## 4. What it would take to enable the graph

In dependency order. Steps 1–6 are code and capability decisions; step 2 is the
acceptance criterion, because the graph is not trustworthy without a reference
number to compare it against.

1. **A verified Whisper GGUF artifact**, matching the format contract in §5,
   pinned by digest in `tools/download_model_weights.py`'s `ARTIFACTS` table
   (which currently lists three Gemma/embedding artifacts and no Whisper file)
   and catalogued in `models/registry.json`, and provisioned to a path in
   `WHISPER_GGUF_PATHS` (`whisper.rs:64-71`) via
   `tools/model_provisioning.py`'s `MODEL_NAMESPACE = "/data/models/"`
   (`tools/model_provisioning.py:161`) or
   `MODEL_STORAGE_NAMESPACE = "/storage/models/"`
   (`tools/model_provisioning.py:166`). Note today's leaf is refused precisely
   because it is the wrong format: `models/registry.json`'s
   `whisper-tiny-en-ggml` entry carries `"format": "ggml"`,
   `"admission": "refused"` and the reason *"The file is a legacy GGML binary.
   The reader this platform ships reads GGUF, so no speech recognition route
   exists for these bytes yet."*
2. **Reference verification.** One fixed 16 kHz clip, one expected transcript,
   produced by an independent Whisper implementation and checked into the test
   suite as data, run on the host. Until a number produced by this code matches
   a reference number, the gate stays closed — this is the acceptance criterion,
   not a nice-to-have.
3. **A capability decision.** `voiced` holds read-only `FileSystemRead` already
   (`kernel/src/services.rs:508`, granted *because* "voiced streams verified
   Kokoro/Whisper GGUF weights from /data/models/"), so the VFS read path is
   authorized. What `voiced` does **not** hold is `MemoryHeap`
   (`kernel/src/services.rs:502-511`), and `transcribe_whisper_mels_streamed_auto`
   allocates (`whisper.rs:2005`). Either the service is granted `MemoryHeap` in
   `service_capability_policy`, or — better, and what the 30-second arithmetic
   in §3.4 argues for — the decode is driven from a service that already holds
   it, with `voiced` handing over caller-supplied scratch as
   `transcribe_whisper_mels_streamed` already supports.
4. **Fix §3.3** (`head_count` validation, in both formulations) and add a unit
   test for a GGUF that omits the head count.
5. **Decide the audio window.** Either accumulate mel frames in `voiced` to the
   30 s / 3000-frame boundary before calling the decoder, or state in the
   product surface that only bounded windows are transcribed. Leaving it as-is
   means each ≤8-frame IPC call is decoded independently, which produces
   fragments, not utterances.
6. **Decide the vocabulary.** Full-vocabulary detokenisation (BPE merges or
   byte packing) with a real test, or an explicit "prefix-only" limit in the
   docs. Today the 64-entry prefix silently limits what can be said.
7. **Re-pin the truth contract** (see §6) and the module headers, which must
   stop describing implemented stages as missing and start describing the
   limits that actually remain.

None of this is started by this document.

---

## 5. The artifact needed, and its exact format

A single GGUF file, v1–v3, that `probe_whisper_gguf` will accept:

| requirement | value | enforced at |
| --- | --- | --- |
| magic | `GGUF` (not `0x67676d6c`) | `whisper.rs:571-576` |
| version | 1, 2 or 3 | `whisper.rs:578-580` |
| `general.architecture` | `"whisper"` | `whisper.rs:615-617`, `658-660` |
| `whisper.encoder.block_count` or `whisper.block_count` | 1 ≤ N ≤ 12 (tiny = 4) | `whisper.rs:624-625`, `661` |
| `whisper.decoder.block_count` | 1 ≤ N ≤ 12 (tiny = 4) | `whisper.rs:626-627` |
| `whisper.encoder.embedding_length` or `whisper.embedding_length` | 1 ≤ d ≤ 512 (tiny = 384) | `whisper.rs:628-629`, `663` |
| `whisper.encoder.attention.head_count` or `whisper.attention.head_count` | d_model / n_heads integer; **currently unchecked** | `whisper.rs:630-633`, §3.3 |
| `whisper.mel_bins` or `whisper.n_mels` | exactly `80` | `whisper.rs:634-635`, `664` |
| `tokenizer.ggml.tokens` | array of strings, count = the real vocabulary | `whisper.rs:636-652` |
| tensor count | ≥ 5, and every block the graph needs | `whisper.rs:583`, `769-784` |
| tensor dtype | F32 or F16 **only** | `whisper.rs:780-782`, `867` |
| tensor names | as in §2.1, at most 64 bytes each | `whisper.rs:727-763`, `700-707` |
| `general.alignment` | power of two, ≤ `MAX_TENSOR_ALIGNMENT` | `whisper.rs:618-623` |

Consequences worth spelling out, because they rule out otherwise reasonable
choices: a **F16** tiny model is fine (the reader converts, `whisper.rs:844-865`),
but a **Q5_0/Q8_0/K-quant** Whisper GGUF is rejected outright — the probe
refuses any of the five required tensors whose `tensor_type` is not 0 or 1, and
`read_tensor_floats` returns `InvalidTensorShape` for every other type
(`whisper.rs:867`). Whisper **base** (`d_model = 512`, 6 layers) fits the bounds;
**small** (`d_model = 768`) is rejected by `MAX_WHISPER_EMBED_DIM = 512`
(`whisper.rs:79`); **medium** (24 layers) is rejected by
`WHISPER_MAX_LAYERS = 12` (`whisper.rs:90`).

What the repository has today, and why none of it qualifies:

| file | what it is | usable here |
| --- | --- | --- |
| `models/ggml-tiny.en.bin` | legacy whisper.cpp GGML binary, `"admission": "refused"` | no — `LegacyGgmlFormat` |
| `models/kokoro-82m.gguf`, `models/mmproj-Kokoro-82M-F16.gguf` | a different model (TTS) | no |
| `models/*.gguf` (Gemma 4, EmbeddingGemma) | a different architecture | no |
| `tools/download_model_weights.py` | fetches the three Gemma/embedding GGUF artifacts, digest-pinned | has no Whisper entry to add to — one must be added |
| `tools/download_official_gemma4.py` | Gemma 4 / EmbeddingGemma 2 only | no Whisper entry |

So the artifact must come from outside the repo, be digest-pinned like the
existing entries, and be added to both the download table and the registry.
There is no tool in this repository that can fetch one today.

---

## 6. Tests that would have to change, and tests that would pin it

### 6.1 Existing tests that change if the gate is lifted

Python:

* `tests/test_voice_graph_gate_truth_contract.py` — the voice-graph truth
  contract. At least five of its cases would fail by construction:
  `test_voiced_holds_no_memory_heap_capability` (asserts `MemoryHeap` never
  appears in the `ServiceId::Voice` policy), `test_both_full_graph_gates_are_declared_and_false`
  (regexes `pub const WHISPER_FULL_GRAPH_IMPLEMENTED: bool = false;`),
  `test_no_allocating_call_is_reachable_before_its_gate` (asserts the gate's
  guard textually precedes `transcribe_whisper_mels_streamed_auto` in
  `vfs_decode_whisper_mels`), `test_whisper_header_documents_its_allocating_path`
  (asserts the header still names the allocating function *and* the gate), and
  `test_no_undocumented_alloc_site_outside_the_test_modules` (asserts the
  allocating set outside the tests is exactly
  `{transcribe_whisper_mels_streamed_auto}`). This contract is deliberate — its
  own docstring explains that it is not a deletion gate and that the coupling it
  asserts must be re-argued, not silently dropped. It is a tracked file as of
  commit `cedfa020` and was amended by `1301b46d` while this analysis was being
  written, so treat its line numbers as provisional and re-run it after any
  edit.
* `tests/run_all_contracts.py` — if the above suite is ever pinned in
  `PINNED_FRAMEWORK_COLLECTED_CASES`, changing its case count means
  re-measuring and saying so in the commit message, as that table's own comment
  requires. It is not pinned at the time of writing.

Rust:

* `whisper.rs` `whisper_fails_closed_until_full_graph_implemented` — asserts
  `!WHISPER_FULL_GRAPH_IMPLEMENTED`, `!supports_full_transcription()`,
  `!vfs_whisper_provisioned()`.
* `whisper.rs` `whisper_probe_rejects_missing_corrupt_and_legacy_ggml_binary` —
  asserts host-side `vfs_whisper_provisioned()` is `false` and that
  `vfs_decode_whisper_mels` answers `STATUS_UNAVAILABLE` (the latter holds on
  the host regardless of the gate, so only the former breaks).
* `voice.rs` `kernel_voice_platform_fails_closed_when_full_graphs_unimplemented`
  — asserts both gates are `false`, that `whisper_provisioned()` is `false`, and
  that the fail-closed path leaves a `0xAA`-filled `text_out` untouched.
* `voice.rs` `malformed_payloads_and_unprovisioned_models_or_devices_fail_closed`
  — has the case "Unprovisioned Whisper model returns STATUS_UNAVAILABLE with
  empty transcript", which depends on `voice.rs:1023-1028` refusing before
  dispatch. That refusal stays correct only if it is re-expressed as
  "not provisioned **or** not implemented", not deleted.

### 6.2 New tests that would pin it

Host-side, in `whisper.rs`'s `#[cfg(test)] mod tests` alongside the existing
synthetic-fixture cases:

1. **Real-artifact probe.** Open a digest-pinned real Whisper GGUF and assert
   the spec: `encoder_blocks`, `decoder_blocks`, `embedding_length`,
   `head_count`, `mel_bins == 80`, `vocab_size`, and
   `encoder_layer_blocks[..n].iter().all(|b| b.is_complete())` and the same for
   the decoder. This is what pins "the artifact the reader expects is the
   artifact we ship".
2. **Reference transcript.** A fixed PCM clip plus its expected transcript from
   an independent Whisper implementation, asserted on the host. The gate stays
   `false` until this passes.
3. **Per-stage numeric equivalence**: conv stem output, sinusoidal embeddings,
   one encoder block, one decoder block, and the logits at step 0, each compared
   against a reference computation rather than against self-consistency.
4. **`head_count` guard**: a GGUF that omits the head-count key probes and then
   fails closed with `MissingTensor`/`InvalidTensorShape` instead of dividing by
   zero (§3.3).
5. **Resource pin**: the §3.4 scratch numbers asserted as constants, so the
   budget is a checked number.
6. **Vocabulary pin**: either a full-vocabulary detokenisation test, or a test
   that states the prefix limit and asserts text for a token id ≥ 64 is empty.

Kernel-side, if `MemoryHeap` is granted to `ServiceId::Voice`:

7. A service-capability case beside the existing policy tests asserting the new
   grant, and the deliberate re-argument of
   `test_voiced_holds_no_memory_heap_capability`.

---

## 7. The honest refusal string until then

The IPC answer is already correct and should not change shape: `STATUS_UNAVAILABLE`
with `text_len = 0` and `mel_frames_emitted = 0` (`voice.rs:1023-1028`), with the
caller's `text_out` untouched (pinned by
`kernel_voice_platform_fails_closed_when_full_graphs_unimplemented`).

What any human-readable surface (Settings, a Voice app, a launcher search
result, a support note) must say is the reason, and it is not
"speech recognition is unavailable" — that reads as a hardware fault. The honest
string is:

> Whisper transcription is not implemented on this device. The GGUF probe, the
> conv stem and the encoder/decoder transformer are written and unit-tested
> against synthetic fixtures, but no verified Whisper GGUF is provisioned in
> VFS, the graph has never been run against a real model, and only the first 64
> vocabulary entries can be turned into text. Requests fail closed with
> `STATUS_UNAVAILABLE` and no transcript is produced.

Two things that string must never be shortened to: *"speech recognition is
unavailable"* (claims a hardware or provisioning fault) and *"coming soon"*
(claims a schedule nobody has set).

---

## 8. What no one may claim

* That any transcript on this platform was produced by Whisper. None has been.
* That the graph is "nearly done" because the transformer is written. Written
  and unverified is not nearly done; the reference number does not exist yet.
* That `decode_whisper_mels_with_gguf` is a Whisper implementation. It averages
  the input to one frame and takes a centre tap (§2.2).
* That the synthetic-GGUF suites prove correctness. They prove shape, ordering
  and termination on fixtures built to satisfy the reader.
* That the missing `head_count` check is cosmetic. It is a division by zero on
  service metadata (§3.3).
* That `voiced` cannot read a model file. It can — it holds read-only
  `FileSystemRead` (`kernel/src/services.rs:508`). What it cannot do is
  allocate.

---

## 9. Where this analysis differs from the survey it answers

The survey this work was scoped from reported the missing stages as "full
temporal 2x conv1d, encoder transformer layers, decoder transformer layers with
causal self-attention + cross-attention, autoregressive decoding loop", and
reported that "the only thing standing between it and execution is the const".

Both statements need correcting, and the correction makes the work *larger*,
not smaller:

1. **All five of those stages exist in code**, in
   `transcribe_whisper_mels_streamed` and its helpers, and two host tests drive
   the whole streamed path against a synthetic full-graph GGUF
   (`streamed_whisper_full_transformer_synthetic_gguf`,
   `temporal_conv_stem_downsamples_2x_and_preserves_order`). The const is *not*
   the only thing standing between them and execution. What also stands there
   is: no artifact, no reference verification, no full-vocabulary
   detokenisation, no 30-second audio window, an unchecked `head_count`, a
   missing `MemoryHeap` capability, and a truth contract that fails the moment
   the const is flipped.
2. The const is not a one-line change in isolation: `whisper.rs:55` is read by
   `vfs_whisper_provisioned` (`whisper.rs:1942`), `vfs_decode_whisper_mels`
   (`whisper.rs:2031`) and twice in `voice.rs` (`voice.rs:533`, `561`), and its
   value is pinned by three separate test bodies plus a source-reading Python
   contract.
3. `voiced`'s capability set is stated incorrectly in `voice.rs`'s module
   header: `voice.rs:6-7` says the service holds neither `MemoryHeap` nor
   `FileSystemRead`. The `MemoryHeap` half is true
   (`kernel/src/services.rs:502-511`); the `FileSystemRead` half is not — the
   kernel grants it at `kernel/src/services.rs:508`, with a comment saying it is
   granted exactly so `voiced` can stream these GGUF weights. That header
   sentence should be corrected to name only `MemoryHeap`.

---

## 10. What was actually run while writing this

Commands run in this tree, with their real results. Nothing here is a projection.

| command | result |
| --- | --- |
| `python -X utf8 -m pytest tests/test_voice_graph_gate_truth_contract.py -q` | **9 passed** in 0.41 s |
| `python -X utf8 -m pytest tests/test_platform_reality.py -q` | **74 passed** in 0.69 s |
| `python -X utf8 -m pytest tests/test_bringup_checklist_contract.py -q` | **2 passed** in 0.17 s |
| `cargo check -p interos-system-service` | succeeds, exit 0, 3 pre-existing warnings (none in `whisper.rs`) |
| `cargo test -p interos-system-service --lib -- whisper` | **16 passed, 0 failed** in 0.16 s |

The 16 Rust cases include the two that matter for §3.1 —
`voice::whisper::tests::streamed_whisper_full_transformer_synthetic_gguf` and
`voice::whisper::tests::temporal_conv_stem_downsamples_2x_and_preserves_order`
— so the statement "the streamed pipeline runs today, on a synthetic fixture" is
a measured fact, not an inference from reading the source. The same run includes
`voice::whisper::tests::whisper_fails_closed_until_full_graph_implemented`, which
is why §7 says the refusal answer is already correct.

No QEMU boot, no `python tools/interos.py contracts`, and no
`python tests/run_all_contracts.py` were run for this document: it changes no
code, and a doc-only change does not justify a full boot verification cycle.
Those remain the required gates for any change that *does* move the const.

---

## 11. How to check every claim in this document

```sh
# the gate, and everything that reads it
git grep -n 'WHISPER_FULL_GRAPH_IMPLEMENTED' -- userspace kernel

# the pipeline and its helpers
git grep -n 'transcribe_whisper_mels_streamed\|encoder_conv_stem_streamed\|encoder_block_streamed\|decoder_block_streamed\|mha_streamed\|whisper_greedy_decode' -- userspace/system-service/src/whisper.rs

# the format contract
git grep -n 'GGML_TYPE_F32\|GGML_TYPE_F16\|MAX_WHISPER_EMBED_DIM\|WHISPER_MAX_LAYERS\|MAX_INLINE_VOCAB_TOKENS\|MAX_TOKEN_TEXT_BYTES' -- userspace/system-service/src/whisper.rs

# the capability policy
git grep -n 'ServiceId::Voice =>' -- kernel/src/services.rs

# what the depot actually holds, and under which admission
python -c "import json;m={x['id']:x for x in json.load(open('models/registry.json'))['models']};print(m['whisper-tiny-en-ggml']['admission'], m['whisper-tiny-en-ggml']['format'])"

# the tests that pin the current state
python -X utf8 -m pytest tests/test_voice_graph_gate_truth_contract.py -q
cargo test -p interos-system-service -- whisper
```