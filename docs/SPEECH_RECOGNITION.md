# On-device speech recognition

InterOS Core is an open-source research prototype of a smartphone operating system, running in QEMU only. It is not a commercial product. External contributions are not accepted at this stage and will open after the first stable release.

This document is the platform's own account of its on-device speech recognition path (`audio in -> text out`): what it can do today, what it cannot, and the single constant that separates the two, `WHISPER_FULL_GRAPH_IMPLEMENTED` in `userspace/system-service/src/whisper.rs`, which is `false`. It is the reference for the path's stages, its open gaps, and the claims a contributor may and may not make about it.

Verification classes follow the platform's own convention (`docs/PLATFORM_REALITY_CONTRACT.md`): *source-only*, *unit-tested*, *QEMU-verified*, *hardware-verified*. Nothing on the Whisper path is QEMU-verified or hardware-verified. No transcript has ever been produced by this platform.

Line numbers below are the current tree's; the **symbol names** are the stable part of this document, the line numbers are a snapshot. Re-derive one with `git grep -n <symbol>` before relying on it.

---

## 1. The path, stage by stage

| Stage | Code | State today | Verified |
| :--- | :--- | :--- | :--- |
| Microphone PCM16 capture transport | `voice.rs` `KernelVoicePlatform::read_capture_pcm16` -> `kernel_read_capture_pcm16_with`, AC'97 capture syscalls in `sdk/rust/interos-std/src/audio.rs` | implemented; no ASR journey exercises it in the guest | unit-tested |
| 16 kHz PCM16 -> 80-bin log-mel frame streamer | `inference.rs` `WhisperFrameStreamer::push_samples` / `flush` (`WHISPER_N_FFT = 400`, `WHISPER_HOP_LENGTH = 160`, `WHISPER_N_MELS = 80`) | implemented | unit-tested |
| Voice-activity detection, resampling, normalization | `inference.rs` `detect_voice_activity`, `resample_linear`, `pcm16_to_f32_normalized` | implemented | unit-tested |
| Capability-checked ASR IPC dispatch | `voice.rs` `handle_voice_asr_ipc` | implemented; refuses an ASR request before dispatch (Section 2.5) | unit-tested |
| GGUF v3 probe / verifier | `whisper.rs` `probe_whisper_gguf`, `probe_whisper_slice` | implemented | unit-tested |
| F32 / F16 tensor streaming reader | `whisper.rs` `read_tensor_floats` | implemented | unit-tested |
| Conv-stem + token-embedding projection helper | `whisper.rs` `decode_whisper_mels_with_gguf` | implemented; **not transcription** (Section 2.2) | unit-tested |
| Full encoder-decoder transformer graph | `whisper.rs` `transcribe_whisper_mels_streamed` and helpers (Section 2.4) | written; unit-tested against synthetic fixtures; **unreachable** while the gate is `false` | unit-tested (synthetic) |
| VFS entry point | `whisper.rs` `vfs_decode_whisper_mels` | fails closed with `STATUS_UNAVAILABLE` | unit-tested |
| Kernel platform binding | `voice.rs` `KernelVoicePlatform::whisper_provisioned` / `decode_whisper_mels` | returns `false` / `STATUS_UNAVAILABLE` on the gate | unit-tested |
| Verified Whisper GGUF artifact in the model depot | `models/` | **not present** — see gap 1 | — |
| A transcript from a real model | — | **never produced** — see gap 2 | — |

The `voiced` daemon itself is real: `userspace/system-service/src/bin/voiced.rs` enters `voice.rs` `run_voice()`, `tools/build_userspace.py` builds it as a Ring-3 `voiced` ELF, and `ServiceId::Voice` (15) is declared in the default `agents` boot profile (`kernel/src/services.rs`). What that daemon does with a speech recognition request is answer `STATUS_UNAVAILABLE`.

---

## 2. What works today

### 2.1 The front end: audio in, mel frames out

`inference.rs` implements the Whisper signal front end with no allocation: `WhisperFrameStreamer` (`inference.rs:7010`) converts normalized 16 kHz f32 samples into 80-bin log-mel frames with a 400-point Hann window and a 160-sample hop (`push_samples`, `inference.rs:7041`), and `flush` (`inference.rs:7065`) zero-pads the tail. `detect_voice_activity`, `resample_linear` and `pcm16_to_f32_normalized` run the VAD and rate bridge around it.

`voice.rs` owns this as fixed-size state (`VoiceServiceState`, `voice.rs:60`): `asr_streamer`, `asr_pcm_scratch` (`ASR_PCM_SCRATCH_MAX = 640` samples = 40 ms), `asr_f32_scratch`, and `asr_mel_frames` (`ASR_MEL_FRAMES_MAX = 8` frames per IPC call). `handle_voice_asr_ipc` (`voice.rs:942`) reads a bounded batch, normalizes it, gates it on VAD when the caller sets `VOICE_FLAG_VAD_REQUIRED`, pushes it through the streamer, and collects at most 8 frames (gap 3).

Host tests that drive it: `inference::speech::tests::whisper_frame_streamer_flushes_partial_tail_and_sanitizes_non_finite`, `inference::speech::tests::whisper_frame_streamer_matches_single_frame_log_mel_across_chunked_pushes`, `inference::speech::tests::whisper_vad_distinguishes_silence_from_speech_and_handles_edge_inputs`, `inference::speech::tests::resample_linear_and_peak_normalize_bridge_kokoro_to_whisper_rates`.

### 2.2 The reachable model-backed helper is not transcription

`decode_whisper_mels_with_gguf` (`whisper.rs:873`) is the only model-backed function reachable without the gate. It:

1. averages every input mel frame into one 80-bin mean frame (`whisper.rs:887-894`);
2. runs conv1 and conv2 taking only the **centre kernel tap** (`whisper.rs:896-927`) — `tap[c1]` where `c1 = k1 / 2`;
3. scores that single vector against the first `min(inline_token_count, vocab_size)` rows of `decoder.token_embedding.weight` and copies the best token's text out (`whisper.rs:929-956`).

No positional embedding, no transformer, no sequence, no decode loop. The module header's Platform Truth Contract bullet is an accurate description **of this function**; read Section 2.4 for what else is in the file.

### 2.3 The verifier: `probe_whisper_gguf`

`probe_whisper_gguf` (`whisper.rs:566`) parses the GGUF header, KV block and tensor directory in one sequential pass over an 8 KiB buffered cursor (`CURSOR_BUF_BYTES = 8192`) and records a `WhisperTensorSlice` (`present`, `rel_offset`, `file_offset`, `dims`, `n_dims`, `tensor_type`) per recognized tensor. It rejects:

- legacy whisper.cpp GGML binaries (`LEGACY_GGML_MAGIC = 0x67676d6c`) as `LegacyGgmlFormat` — distinct from a corrupt header (`InvalidMagic`);
- GGUF versions above 3, `tensor_count < 5`, `kv_count == 0`;
- `general.architecture != "whisper"` (`UnsupportedArchitecture`);
- `encoder_blocks == 0`, `embedding_length == 0`, `embedding_length > 512` (`MAX_WHISPER_EMBED_DIM`), `vocab_size == 0`, `mel_bins != 80`;
- any of the five required tensors (`encoder.conv1.weight/bias`, `encoder.conv2.weight/bias`, `decoder.token_embedding.weight`) that is absent, or whose type is neither F32 (0) nor F16 (1) — every quantized type is refused (`whisper.rs:769-784`);
- a conv-bias or token-embedding row whose `dims[0]` disagrees with `embedding_length` (`whisper.rs:803-808`);
- a `general.alignment` that is zero, not a power of two, or above `MAX_TENSOR_ALIGNMENT`.

Test: `voice::whisper::tests::whisper_probe_rejects_missing_corrupt_and_legacy_ggml_binary`.

The probe checks `head_count` as well: it refuses a head count of zero, a head count wider than the residual width, and a residual width the head count does not divide (`whisper.rs:695-700`). Test: `voice::whisper::tests::whisper_probe_refuses_a_head_count_the_residual_width_cannot_split`.

### 2.4 The graph that is written but unreachable

The full streamed pipeline exists in `whisper.rs` and is unit-tested end to end against a synthetic full-graph GGUF fixture:

| piece | function |
| :--- | :--- |
| temporal conv stem (k=3 s=1 -> k=3 s=2, `T_enc = (T_mel + 1) / 2`) | `encoder_conv_stem_streamed` (`whisper.rs:1528`) |
| sinusoidal positional embeddings | `add_sinusoidal_pos_emb` (`whisper.rs:1008`) |
| pre-LN encoder block | `encoder_block_streamed` (`whisper.rs:1675`) over `mha_streamed` (`whisper.rs:1632`) |
| decoder block, causal self-attention + non-causal cross-attention | `decoder_block_streamed` (`whisper.rs:1724`) |
| autoregressive greedy decode, argmax over the whole vocabulary (row-batched, gap 8) | inline in `transcribe_whisper_mels_streamed` (`whisper.rs:1933`, decode loop at `whisper.rs:2009-2160`), plus the in-memory `whisper_greedy_decode` (`whisper.rs:1503`) |
| scratch sizing | `transcribe_whisper_mels_scratch_len` (`whisper.rs:2188`) |
| entry points | `transcribe_whisper_mels_streamed` (`whisper.rs:1933`, caller-supplied scratch) and `transcribe_whisper_mels_streamed_auto` (`whisper.rs:2211`, allocates its own scratch) |

Tests: `streamed_whisper_full_transformer_synthetic_gguf`, `temporal_conv_stem_downsamples_2x_and_preserves_order`, `whisper_encoder_and_decoder_preserve_temporal_order`, `whisper_causal_mask_prevents_future_leakage`, `whisper_greedy_decode_terminates_on_eot_and_respects_max_tokens`, `whisper_sinusoidal_pos_emb_matches_formula_and_tiny_dims`, `partial_conv_stem_probe_synthetic_whisper_gguf`, `decode_truncates_at_the_documented_caps_and_ids_beyond_inline_vocab_decode_empty` (gap 7), `row_batched_vocab_reads_keep_the_volume_and_cut_the_syscalls` (gap 8).

Two facts bound what "written and unit-tested" means here:

- The fixtures are built by the test module (`build_full_synthetic_whisper_gguf`). They assert shape, ordering and termination on identity-ish weights and uniform constants. They are not Whisper outputs, and no number this path computes has been compared with a reference implementation.
- `vfs_decode_whisper_mels` never runs it. It checks the gate first (`whisper.rs:2031`), opens no reader, allocates no scratch, and returns `STATUS_UNAVAILABLE` leaving `text_out` exactly as the caller held it.

### 2.5 The fail-closed behaviour that is itself verified

`handle_voice_asr_ipc` refuses an ASR request at `voice.rs:1023` when `platform.whisper_provisioned()` is false — before any model code, after resetting the streamer — and `KernelVoicePlatform::whisper_provisioned`/`decode_whisper_mels` (`voice.rs:532`, `voice.rs:555`) each check `whisper::WHISPER_FULL_GRAPH_IMPLEMENTED` themselves. Pinned by:

- `voice::tests::kernel_voice_platform_fails_closed_when_full_graphs_unimplemented` (poison-pattern `text_out` proves the buffer is untouched);
- `whisper::tests::whisper_fails_closed_until_full_graph_implemented` also pins the dropped `_flushed` flag: the fail-closed answer is byte-identical for flushed true and false, and the caller's buffer is untouched either way (gap 7);
- `voice::tests::asr_stream_stores_at_most_one_window_per_call_and_flush_flag_reaches_the_platform` pins the bounded-window surface and the wire-to-platform flush plumbing (gap 3);
- `tests/test_voice_graph_gate_truth_contract.py`, the voice-graph truth contract: both gates exist and are `false`, each gate's fail-closed return precedes its allocating call, `voiced` refuses before either VFS entry point, each module header names its allocating functions, no third allocating function appears undocumented, and `MemoryHeap` never appears in the `ServiceId::Voice` policy.

---

## 3. The gaps

What is missing for a real `audio in -> text out` path, in the order a contributor meets them.

### Gap 1 — There is no verified Whisper GGUF artifact to run

**Lands in:** nothing new — `whisper.rs::vfs_whisper_provisioned` (`whisper.rs:1941`) walks `WHISPER_GGUF_PATHS` (`whisper.rs:64`) through `probe_vfs_whisper_gguf` and finds nothing today. The depot holds `models/ggml-tiny.en.bin`, a legacy GGML binary rejected at `whisper.rs:571`, catalogued in `models/registry.json` as `whisper-tiny-en-ggml` with `"admission": "refused"` and the reason *"The file is a legacy GGML binary. The reader this platform ships reads GGUF, so no speech recognition route exists for these bytes yet."* The other GGUF files in `models/` are Gemma / EmbeddingGemma / Kokoro — a different architecture or a different task.

**What must exist first:**

1. An upstream GGUF conversion of a Whisper model that satisfies the probe: F32 or F16 tensors only, `mel_bins == 80`, `embedding_length <= 512` (tiny = 384 fits, small = 768 does not), at most `WHISPER_MAX_LAYERS = 12` transformer blocks, tensor names the directory matcher recognizes.
2. A digest-pinned entry in `tools/download_model_weights.py`'s `ARTIFACTS` table (it currently pins three Gemma / embedding artifacts and has no Whisper entry).
3. A `models/registry.json` catalogue entry with `"admission": "admitted"`, role `speech-recognition`, and a digest and byte count measured from the file.
4. Provisioning to a path inside `WHISPER_GGUF_PATHS` — `/data/models/` or `/storage/models/` (`tools/model_provisioning.py`, `MODEL_NAMESPACE` / `MODEL_STORAGE_NAMESPACE`).

### Gap 2 — There is no reference verification, and that is the acceptance criterion

**Lands in:** `whisper.rs` `#[cfg(test)] mod tests`.

**What must exist first:** gap 1, plus a fixed 16 kHz reference clip and its expected transcript produced by an independent Whisper implementation, checked in as data and asserted on the host; and per-stage numeric equivalence (conv stem output, sinusoidal embeddings, one encoder block, one decoder block, step-0 logits) against a reference computation rather than self-consistency. Until a number this code produces matches a reference number, the gate stays `false`. The synthetic suites prove the code runs, not that it is correct.

### Gap 3 — The audio window is 8 frames, not an utterance

**Lands in:** `voice.rs` `handle_voice_asr_ipc` and `VoiceServiceState` (`voice.rs:60`), with `whisper.rs::transcribe_whisper_mels_streamed` as the consumer.

Whisper's reference graph pads or crops an utterance to 30 s — 3000 mel frames at 100 fps — and runs a 1500-position encoder (`WHISPER_MAX_AUDIO_CTX = 1500`, `whisper.rs:119`). `voiced` holds at most `ASR_MEL_FRAMES_MAX = 8` frames per IPC call (`voice.rs:51`), resets the streamer on refusal, and each accepted call decodes only the frames that arrived in it. **The surface statement, plainly: only bounded windows are transcribed.** Consecutive calls are independent fragments — the streamer carries audio samples across calls, but the decoded set is per call and is never accumulated into an utterance.

The per-call bound is enforced by the collection closure (`voice.rs:1084` on the push path, `voice.rs:1097` on the flush path): frames emitted past the 8th are silently dropped. The response's `mel_frames_emitted` counts every frame the streamer emitted in the call, while the decoder only ever sees the stored subset — the two counters can diverge by construction. Today they cannot: a call pushes at most `ASR_PCM_SCRATCH_MAX = 640` samples, which the 400-sample/160-hop streamer turns into at most 4 frames, plus at most 1 from `flush` — so a call emits at most 5 of the 8 slots, the drop guard is latent rather than active, and the response counter equals the decoder's input frame for frame. If either bound grows, the response would start counting frames the decoder never saw. Pinned by `voice::tests::asr_stream_stores_at_most_one_window_per_call_and_flush_flag_reaches_the_platform`: five 640-sample calls plus a flush emit `[2, 4, 4, 4, 4, 1]` frames per call — 19 in aggregate, more than one window, with no call's decode batch above 4 and nothing dropped.

**What must exist first:** a decision, taken as a product statement and not a code detail — either accumulate mel frames in `voiced` to the 30 s boundary (and the scratch arithmetic in gap 6's table says a 30-second window needs about 17.7 MiB of f32 scratch, which cannot be a caller-supplied stack buffer on this service), or keep the bounded-window surface above and state it in every user-facing place that implies otherwise. The bounded-window half of that decision is now written down here; the accumulate half remains open.

### Gap 4 — Detokenisation covers 64 vocabulary entries

**Lands in:** `whisper.rs::probe_whisper_gguf` and the text copy in `transcribe_whisper_mels_streamed`.

`probe_whisper_gguf` keeps only the first `MAX_INLINE_VOCAB_TOKENS = 64` entries of `tokenizer.ggml.tokens`, at `MAX_TOKEN_TEXT_BYTES = 16` bytes each (`whisper.rs:643-652`) — `vocab_size` is the full count, so the spec knows the vocabulary is ~51 865 wide while holding text for 64 of it. The streamed loop copies text only when `best_tok < spec.inline_token_count` (`whisper.rs:1911`), so any token id >= 64 decodes to an empty piece even though the argmax itself runs over all `vocab_size` entries. There is no BPE merge pass, no byte packing and no Unicode handling, and the IPC channel is `VOICE_ASR_INLINE_TEXT_MAX = 40` bytes (`sdk/rust/interos-std/src/audio.rs:336`).

**What must exist first:** a detokeniser (BPE merges or byte packing) over the full vocabulary, a place in `WhisperModelSpec` to hold what it needs without heap, and either a wider text channel in `VoiceAsrResponse` or fragment reassembly across calls — with a real test.

### Gap 5 — CLOSED: `head_count` is validated in the streamed path

**Lands in:** `whisper.rs::mha_streamed` (`whisper.rs:1632`) and `whisper.rs::probe_whisper_gguf`.

**This gap was closed** in commit `3cda5787` ("fix(voice): refuse a Whisper head count the residual width cannot split"). Both formulations now apply the same rule, so they cannot disagree about the same file: `multi_head_attention` (`whisper.rs:1187-1188`) and `mha_streamed` (`whisper.rs:1655-1656`) each refuse `n_heads == 0` and a `d_model` the head count does not divide, and the probe refuses the same shapes before the graph is configured (`whisper.rs:695-700`). The gap text that used to live here described a division by zero on service metadata; that division is now refused, and the artifact it would have come from is refused at the probe with `WhisperError::InvalidMetadata` instead of panicking a `no_std` service task.

Regression tests: `voice::whisper::tests::whisper_probe_refuses_a_head_count_the_residual_width_cannot_split` (`whisper.rs:2366`) and `voice::whisper::tests::whisper_mha_streamed_refuses_a_head_count_it_cannot_split` (`whisper.rs:2389`).

**What is still missing:** nothing for this gap. The gap is recorded here so a contributor reading the gap list does not go looking for a missing check that is present.

### Gap 6 — The graph allocates, and `voiced` holds no `MemoryHeap`

**Lands in:** `whisper.rs::transcribe_whisper_mels_streamed_auto` (`whisper.rs:1984`) — the one allocating non-test function in the module, `alloc::vec!`-ing its scratch at `whisper.rs:2005` — and the `ServiceId::Voice` capability policy in `kernel/src/services.rs`.

The kernel grants `ServiceId::Voice`: `AudioStream` READ|WRITE, `AudioCapture` READ|INVOKE, `VoiceService` READ|WRITE|INVOKE, `IpcSend` WRITE, `IpcReceive` READ, read-only `FileSystemRead` (granted precisely so `voiced` can stream these GGUF weights), and the common `TimerTickRead` / `EventPoll`. It denies `MemoryHeap` — pinned by `kernel/src/services.rs` `voice_service_holds_minimal_least_privilege_capabilities` and by `tests/test_voice_graph_gate_truth_contract.py::test_voiced_holds_no_memory_heap_capability`. (The `voice.rs` module header used to name both `MemoryHeap` and `FileSystemRead` as absent; the `FileSystemRead` half was never what the kernel does. The header now states the true split: no `MemoryHeap` — a pending capability decision — and read-only `FileSystemRead` granted for the model-artifact path. Read the policy and its test as the authority either way.)

The caller-supplied-scratch entry point already exists: `transcribe_whisper_mels_streamed` takes its scratch as `&mut [f32]`. What it costs:

| input | scratch (f32) | bytes |
| :--- | :--- | :--- |
| the 8 frames `voiced` can pass today (`d_model = 384`, 32 tokens) | 107 520 | ~420 KiB |
| one full 30 s window (3000 frames, `d_model = 384`) | 4 647 552 | ~17.7 MiB |

Both are arithmetic from `transcribe_whisper_mels_scratch_len`, not measurements. `WhisperModelSpec` is about 31 KiB of its own — 478 `WhisperTensorSlice` descriptors at 64 B each plus the inline vocabulary — and `vfs_decode_whisper_mels` holds it by value, which is stack.

**What must exist first:** a capability decision with the security reasoning written down — either grant `MemoryHeap` to `ServiceId::Voice` (which requires deliberately re-arguing the contract case that pins its absence, and adding a kernel test beside `voice_service_holds_minimal_least_privilege_capabilities`), or drive the decode from a service that already holds a heap with `voiced` handing over caller-supplied scratch. The second option is what the 30-second arithmetic argues for.

### Gap 7 — Decode limits: prompt, flush, sequence length

**Lands in:** `whisper.rs::transcribe_whisper_mels_streamed_auto` and `whisper.rs::vfs_decode_whisper_mels`.

The current limits, and where each is pinned:

- The automatic prompt is `[SOT]` alone (`whisper.rs:2221`, the `sot`/`eot`/`max_tokens` selection in `transcribe_whisper_mels_streamed_auto`): no language, task or timestamp tokens, so the decode header is not a reference header.
- `vfs_decode_whisper_mels` takes `_flushed` (`whisper.rs:2255`) and never reads it — the flag is dropped at the VFS entry. The wire does carry it: `handle_voice_asr_ipc` derives `do_flush` from `VoiceOp::AsrFlush` (2) or the `VOICE_FLAG_FLUSH` bit (`voice.rs:1092`) and forwards it through `VoicePlatform::decode_whisper_mels`. The fail-closed answer is byte-identical for flushed true and false, with the caller's buffer untouched either way — pinned as observed behaviour, not as flush semantics, by `whisper::tests::whisper_fails_closed_until_full_graph_implemented`, and the wire-to-platform plumbing by `voice::tests::asr_stream_stores_at_most_one_window_per_call_and_flush_flag_reaches_the_platform`. Nothing distinguishes a partial utterance from the end of one, and that is deliberate: flush semantics are not implemented.
- The sequence is capped at 64 positions (`tok_buf: [0u32; 64]`, `cur_len < 64`, `whisper.rs:1994` / `whisper.rs:2009`), `max_tokens` at `32.min(max_ctx)` on the automatic path (`whisper.rs:2230`), and the caller's `out_tokens` length bounds the generated count again. A long utterance truncates at exactly those numbers — no longer silently: `whisper::tests::decode_truncates_at_the_documented_caps_and_ids_beyond_inline_vocab_decode_empty` drives each cap to its boundary (63 generated under a 70-token request, 10 under `max_tokens = 10`, 32 under a 32-slot buffer) and pins that token ids at or above the inline-vocabulary window (64) decode to empty text while in-window ids concatenate exactly.

**What must exist first:** the prompt-token and flush decisions made explicit in the request/response contract — what a flush means (end-of-utterance marker? partial-result boundary?), whether the prompt carries language/task tokens, and how truncation is reported to the caller — and tests for both. These are maintainer contract decisions, not code details; nothing in this document or the code pretends they have been taken.

### Gap 8 — Per-token cost and artifact identity

**Lands in:** the greedy loop in `transcribe_whisper_mels_streamed` and `whisper.rs::probe_vfs_whisper_gguf`.

The argmax streams `decoder.token_embedding.weight` from VFS row by row, once per candidate token, per generated token — now in row-batched tiles: `WHISPER_VOCAB_TILE_ROWS = 4` rows per `read_at` (`whisper.rs:2095`), a fixed 8 KiB stack tile, no heap; the decoder-input embeddings and the positional rows are batched the same way (`whisper.rs:2018`). Batching moved the syscall count, not the byte volume: exact argmax over the vocabulary must read every row, so for a 51 865-token model at `d_model = 384` F32 the sweep still reads ~76 MiB per generated token, ~2.4 GiB per 32-token utterance — arithmetic the code performs, not a measurement. What fell is the read count: `ceil(51 865 / 4) = 12 967` `read_at` calls per generated token instead of `51 865 × 6 = 311 190` under the old one-row-per-256-byte-chunk pattern, at identical volume. Pinned on the synthetic fixture by `whisper::tests::row_batched_vocab_reads_keep_the_volume_and_cut_the_syscalls`: the token-embedding byte volume equals the one-row arithmetic exactly, the `read_at` count equals the batched schedule exactly (1293 vs 1797 on the fixture), and the outputs are bit-identical to an uncounted run. A resident vocab table — the option that would move the bytes, not just the reads — remains open.

Separately, `probe_vfs_whisper_gguf` returns the first path that probes: no digest, no size, no identity check, so a mismatched artifact is admitted on header shape alone.

**What must exist first:** an artifact identity check against the pinned digest from gap 1; and, if the per-token read volume itself must fall, a resident vocab table or an F16 artifact — a batched read cannot reduce the volume, because exact argmax reads every row.

---

## 4. Architectural constraints a contributor must respect

- **`no_std`, no heap on `voiced`'s paths today.** `voice.rs` is strictly `#![no_std]` with zero heap allocation on every path the service runs. The heap that exists in `whisper.rs` and `kokoro.rs` sits behind gates that are `false`, and the kernel's `ServiceId::Voice` policy grants no `MemoryHeap` (`kernel/src/services.rs`; the kernel comment at `kernel/src/services.rs:505` states the read-only `FileSystemRead` grant exists exactly so `voiced` can stream the verified GGUF weights without heap authority).
- **A new allocating function is a documented decision, not a private one.** `tests/test_voice_graph_gate_truth_contract.py::test_no_undocumented_alloc_site_outside_the_test_modules` asserts the allocating functions in each module's non-test region are exactly the documented set, and the header tests assert the module headers name them. Adding one requires naming it in the header and in its own doc.
- **Fixed-size, bounded buffers.** `ASR_PCM_SCRATCH_MAX = 640` samples, `ASR_MEL_FRAMES_MAX = 8` mel frames per call, `VOICE_ASR_INLINE_TEXT_MAX = 40` bytes of text, `MAX_WHISPER_EMBED_DIM = 512`, `WHISPER_MAX_LAYERS = 12`, `WHISPER_MAX_AUDIO_CTX = 1500`. Growth is a capability and memory-budget decision (Section 3, gaps 3 and 6), not a constant change.
- **Zero ambient authority.** Every ASR request carries a `VoiceService` capability handle (plus `AudioCapture` when `VOICE_FLAG_CAPTURE_MIC` is set) and is authenticated against the kernel-reported sender through `interos_std::audio::authorize_voice_service_sender`; `validate_voice_asr_request` is the gate. The model file is read through a capability the service already holds; there is no route by which this path acquires new hardware, network or process authority, and none may be added to make transcription work.
- **The artifact is data, not code.** A Whisper file arrives through the model depot: digest-pinned, catalogued in `models/registry.json`, admitted by the platform's own decision, provisioned to a path the probe walks. A model that the catalogue refuses does not become runnable by being present.
- **Failure is an answer.** Every unavailable stage — missing artifact, unprovisioned backend, unimplemented graph — reports `STATUS_UNAVAILABLE` (or the module's `WhisperError`) without fabricating audio, text or progress.
- **Honesty is enforced mechanically.** The voice-graph truth contract reads the source rather than a build log; a header that promises a heap the module does not deliver, or an allocating call placed above its gate, fails the gate.

---

## 5. What must not be claimed

- That InterOS Core performs on-device speech recognition, or that any transcript shown anywhere was produced by this platform. None has been.
- That the graph is "nearly done" because `transcribe_whisper_mels_streamed` is written. Written and unverified is not nearly done; the reference number does not exist yet.
- That `decode_whisper_mels_with_gguf` is a Whisper implementation. It averages the input to one frame, takes a centre kernel tap and projects against at most 64 vocabulary rows.
- That the synthetic-GGUF suites prove correctness. They prove shape, ordering and termination on fixtures built to satisfy the reader.
- That flipping `WHISPER_FULL_GRAPH_IMPLEMENTED` is a one-line change. It is read by `vfs_whisper_provisioned` (`whisper.rs:2169`), `vfs_decode_whisper_mels` (`whisper.rs:2258`) and twice in `voice.rs` (`voice.rs:537`, `voice.rs:565`), and its value is pinned by Rust tests, by the voice-graph truth contract and, through it, by `tests/run_all_contracts.py`.
- That the row-batched vocabulary reads made transcription cheaper per token in bytes. They cut the `read_at` count, not the read volume: exact argmax reads every vocabulary row, so the ~76 MiB-per-generated-token arithmetic for a 51 865-row, 384-wide F32 vocabulary is unchanged (gap 8). What changed is the number of reads, and that is what is pinned.
- That a 30-second utterance, or a token id >= 64, is handled. Neither is.
- That the `head_count` check is missing. It is present (gap 5, closed), and the shape it refuses is refused at the probe rather than at a division.
- That `voiced` cannot read a model file. It can — it holds read-only `FileSystemRead`. What it cannot do is allocate.
- Any hardware verification. There is no physical device, no microphone silicon and no hardware-verified speech result; execution is QEMU-only, and the Whisper path has not been exercised in a guest at all.

---

## 6. How to verify the gap yourself

Every command below exists in this repository. Run them from the repository root.

```sh
# The gate, and everything that reads it.
git grep -n "WHISPER_FULL_GRAPH_IMPLEMENTED" -- userspace kernel

# The voice-graph truth contract: the gates are false, the fail-closed arms
# precede their allocating calls, voiced refuses before either VFS entry
# point, the headers name their allocating functions, and the kernel grants
# ServiceId::Voice no MemoryHeap.
python -X utf8 -m pytest tests/test_voice_graph_gate_truth_contract.py -q

# ...or through the repository's own contract gate, which discovers the same
# file by glob alongside every other suite.
python tests/run_all_contracts.py

# The crate's unit tests. The Whisper-named cases are the front end, the
# probe, the partial helper and the synthetic full-graph suites; the
# kernel_voice_platform cases are the fail-closed IPC paths.
cargo test -p interos-system-service -- whisper
cargo test -p interos-system-service -- voice::tests::kernel_voice_platform

# The kernel capability policy the graph would have to ask for authority.
cargo test --manifest-path kernel/Cargo.toml \
  voice_service_holds_minimal_least_privilege_capabilities

# What the depot actually holds, and under which admission.
python -c "import json; m = {x['id']: x for x in json.load(open('models/registry.json'))['models']}; print(m['whisper-tiny-en-ggml']['admission'], m['whisper-tiny-en-ggml']['format'])"

# The demo image and the guest boot: the build embeds the catalogue above, and
# this is the only execution environment this platform has.
python tools/interos.py build demo
python tests/verify_x86_boot.py
```

What each result should say, if the gap described in this document is still open: the contract suite passes with both gates `false`; the Rust cases pass with `whisper_fails_closed_until_full_graph_implemented` green; the registry command prints `refused ggml`; and nothing in a booted guest returns a transcript, because `voiced` answers `STATUS_UNAVAILABLE` before the model code is reached.