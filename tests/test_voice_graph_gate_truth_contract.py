# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Truth contract for the `voiced` full-graph gates and the heap they sit behind.

WHAT THIS FILE IS FOR: `whisper.rs` and `kokoro.rs` in the system service both
declared, in their module headers, "strictly `#![no_std]` and zero heap
allocation" while carrying allocating code. The allocating code was not fake and
not dead weight: it is the complete Whisper encoder-decoder wrapper
(`transcribe_whisper_mels_streamed_auto`) and the complete Kokoro utterance
pipeline (`synthesize_kokoro_utterance` plus the `KokoroUtteranceCache`), each
reached only through a `*_FULL_GRAPH_IMPLEMENTED` gate that is `false`, with
`voice.rs` refusing the request before either entry point and the kernel
granting `voiced` no `MemoryHeap` capability.

WHY this is the shape of the contract, and not a deletion gate: the code is real
and tested (the synthetic-GGUF suites drive both paths end to end), so deleting
it would delete a capability rather than clean one up. What a reader must not be
allowed to do is trust the header. So this contract pins four things:

1. Both gates exist, are `false`, and their entry points fail closed before any
   call that would allocate, without overwriting the caller's buffers.
2. Each module header names the allocating functions it contains, so the header
   no longer promises a heap the module does not universally deliver.
3. Each allocating function carries its own heap-and-gate doc, so the API-level
   truth is visible at the call site and not only in the file header.
4. No third allocating function appears in either module's non-test region that
   the header does not document, so adding one cannot be silent.

A regression in any of the four is a truthfulness failure about the platform,
which is why the gate reads the source rather than a build log.
"""

from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]

WHISPER = "userspace/system-service/src/whisper.rs"
KOKORO = "userspace/system-service/src/kokoro.rs"
VOICE = "userspace/system-service/src/voice.rs"
KERNEL_SERVICES = "kernel/src/services.rs"


def test_voiced_holds_no_memory_heap_capability():
    """The kernel gives `voiced` no `MemoryHeap` capability.

    WHY this is the load-bearing half of the fix: the allocating code is kept
    because it is real and tested, and it is safe to keep *only* because the
    service whose backend holds it was never granted heap authority. If a
    `MemoryHeap` capability is ever added to the `ServiceId::Voice` policy
    without the graph gate being lifted at the same time, the two facts the
    headers state as coupled (`voiced` cannot allocate; the gated code would)
    have quietly come apart, and this contract says so.
    """
    services = code_only(read(KERNEL_SERVICES))
    policy = services[services.find("ServiceId::Voice => {") :]
    policy = policy[: policy.find("ServiceId::Keystore")]
    assert "MemoryHeap" not in policy, (
        "voiced must hold no MemoryHeap capability while the full-graph gates "
        "are false; a heap-holding voice service makes every gated allocation "
        "reachable and the module headers wrong."
    )


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def code_only(source: str) -> str:
    """Strips `//` line comments, block comments and doc comments from Rust source.

    WHY: several of these gates assert on what the *program* does. A doc comment
    that quotes `alloc::` or a gate constant is prose about the answer, not the
    answer, and a gate that matched its own explanation would never fail.
    """
    without_block = re.sub(r"/\*.*?\*/", " ", source, flags=re.S)
    return re.sub(r"//[^\n]*", " ", without_block)


def module_header(source: str) -> str:
    """The leading `//!` block of a module, before the first real item."""
    lines = []
    for line in source.split("\n"):
        stripped = line.strip()
        if stripped.startswith("//!"):
            lines.append(stripped[3:].strip())
        elif stripped == "" or stripped.startswith("//"):
            # A leading `//` comment or a blank line ends the module doc block.
            if lines:
                break
        else:
            break
    return "\n".join(lines)


def non_test_region(source: str) -> str:
    """The source before the module's `#[cfg(test)] mod tests` block.

    WHY the split: every service module here builds fixtures on the host heap
    inside its test module, and that is the same in all of them. The heap a
    caller of the module can reach is the heap above this line.
    """
    at = re.search(r"#\[cfg\(test\)\]\s*\nmod tests", source)
    assert at is not None, "the module no longer has a `#[cfg(test)] mod tests` block"
    return source[: at.start()]


def _brace_body_end(source: str, open_brace: int) -> int:
    """Index just past the `}` that closes the brace at `open_brace`.

    Rust bodies contain braces inside string literals, char literals, `'a`
    lifetimes and comments, and a naive counter that miscounts once silently
    re-scopes every later function. So the scan tracks literal and comment state
    rather than counting.
    """
    depth = 0
    index = open_brace
    length = len(source)
    while index < length:
        char = source[index]
        if char == '"':
            index += 1
            while index < length and source[index] != '"':
                index += 2 if source[index] == "\\" else 1
        elif char == "'":
            # A char literal or a lifetime; lifetimes never contain a brace.
            index += 1
            while index < length and source[index] != "'":
                index += 2 if source[index] == "\\" else 1
        elif char == "/" and index + 1 < length and source[index + 1] == "/":
            index = source.find("\n", index)
            if index < 0:
                return length
        elif char == "/" and index + 1 < length and source[index + 1] == "*":
            close = source.find("*/", index + 2)
            if close < 0:
                return length
            index = close + 1
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    return length


def fn_chunks(region: str) -> dict:
    """{fn_name: body_text} for every function in `region`.

    WHY braces are matched instead of splitting on the next `fn`: a function
    whose body calls another function is the common case here
    (`vfs_kokoro_provisioned` looking provisioned, `synthesize_kokoro_utterance`
    called from `vfs_generate_kokoro_frame`), and splitting on the next keyword
    attributes the callee's allocations to the caller. That makes a contract
    about "which functions allocate" answer about the wrong ones.
    """
    chunks = {}
    for match in re.finditer(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?=\(|<)", region):
        brace = region.find("{", match.end())
        if brace < 0:
            continue
        chunks.setdefault(match.group(1), region[match.start(): _brace_body_end(region, brace)])
    return chunks


def preceding_doc(source: str, position: int) -> list:
    """The `///` block attached to the item at `position`.

    An attribute such as `#[cfg(target_os = "none")]` sits between the doc and
    the item in this codebase, so attribute lines are walked through; a blank
    line or real code still ends the block, as it would for rustdoc.
    """
    doc = []
    for line in reversed(source[:position].rstrip().split("\n")):
        stripped = line.strip()
        if stripped.startswith("///"):
            doc.append(stripped[3:].strip())
        elif stripped.startswith("#["):
            continue
        else:
            break
    return doc


def doc_of_fn(source: str, name: str) -> str:
    """The doc attached to function `name`, in file order, as one string."""
    for match in re.finditer(r"\bfn\s+" + re.escape(name) + r"\s*(?=\(|<)", source):
        # Start from the beginning of the `fn`'s own line, not the keyword, or
        # the `pub ` that precedes it reads as an end to the attached doc block.
        line_start = source.rfind("\n", 0, match.start()) + 1
        lines = preceding_doc(source, line_start)
        if lines:
            return "\n".join(reversed(lines))
    return ""


def test_both_full_graph_gates_are_declared_and_false():
    """The gates exist as compile-time booleans, and both read `false`."""
    whisper = read(WHISPER)
    kokoro = read(KOKORO)

    assert re.search(
        r"pub const WHISPER_FULL_GRAPH_IMPLEMENTED: bool = false;", whisper
    ), "the Whisper full-graph gate must exist and must be false"
    assert re.search(
        r"pub const KOKORO_FULL_GRAPH_IMPLEMENTED: bool = false;", kokoro
    ), "the Kokoro full-graph gate must exist and must be false"

    # A gate nothing reads is decoration; the service's own entry points read them.
    voice_code = code_only(read(VOICE))
    assert "whisper::WHISPER_FULL_GRAPH_IMPLEMENTED" in voice_code, (
        "voiced must consult the Whisper gate itself, not assume it"
    )
    assert "kokoro::KOKORO_FULL_GRAPH_IMPLEMENTED" in voice_code, (
        "voiced must consult the Kokoro gate itself, not assume it"
    )


def test_no_allocating_call_is_reachable_before_its_gate():
    """Each allocating call sits behind its gate's fail-closed return.

    This is the assertion that keeps the gated allocation gated. It reads the
    order of two positions in one function body: the guard that returns
    `STATUS_UNAVAILABLE` when the gate is off, and the call that would allocate.
    If the call ever moves above the guard, a request for an unimplemented graph
    starts allocating on a service that holds no `MemoryHeap` capability.
    """
    whisper_region = non_test_region(read(WHISPER))
    kokoro_region = non_test_region(read(KOKORO))

    # Whisper: the guard precedes the allocating wrapper.
    whisper_decode = fn_chunks(whisper_region)["vfs_decode_whisper_mels"]
    assert (
        "!WHISPER_FULL_GRAPH_IMPLEMENTED" in code_only(whisper_decode)
    ), "vfs_decode_whisper_mels must check its own gate, not rely on the caller"
    guard = code_only(whisper_decode).find("!WHISPER_FULL_GRAPH_IMPLEMENTED")
    call = code_only(whisper_decode).find("transcribe_whisper_mels_streamed_auto")
    assert call >= 0, "the allocating Whisper wrapper is no longer called from the VFS entry"
    assert guard < call, (
        "the allocating Whisper call must sit after the gate's fail-closed return"
    )

    # Kokoro: the guard precedes both the cache and the utterance pipeline.
    kokoro_frame = fn_chunks(kokoro_region)["vfs_generate_kokoro_frame"]
    assert (
        "!KOKORO_FULL_GRAPH_IMPLEMENTED" in code_only(kokoro_frame)
    ), "vfs_generate_kokoro_frame must check its own gate, not rely on the caller"
    guard = code_only(kokoro_frame).find("!KOKORO_FULL_GRAPH_IMPLEMENTED")
    for call_site in (
        "KOKORO_UTTERANCE_CACHE.lock()",
        "synthesize_kokoro_utterance",
    ):
        call = code_only(kokoro_frame).find(call_site)
        assert call >= 0, f"{call_site} is no longer present in vfs_generate_kokoro_frame"
        assert guard < call, (
            f"{call_site} must sit after the gate's fail-closed return"
        )


def test_fail_closed_paths_leave_the_callers_buffers_alone():
    """The fail-closed returns answer UNAVAILABLE without writing caller buffers.

    The buffer-untouched half of the promise is asserted at runtime by the
    modules' own Rust tests (`kernel_voice_platform_fails_closed_when_full_graphs_unimplemented`
    and friends); here it is read out of the source so that a fail-closed arm
    which starts zeroing the output buffer is a contract failure too, and so the
    `mel_frames`/`text_out`/`mag_out`/`phase_out` parameters of both entry points
    stay named and stay un-written on the unavailable path.
    """
    entries = (
        (
            WHISPER,
            "vfs_decode_whisper_mels",
            "WHISPER_FULL_GRAPH_IMPLEMENTED",
            ("mel_frames", "text_out"),
        ),
        (
            KOKORO,
            "vfs_generate_kokoro_frame",
            "KOKORO_FULL_GRAPH_IMPLEMENTED",
            ("text", "mag_out", "phase_out"),
        ),
    )
    for path, fn_name, gate, out_params in entries:
        body = fn_chunks(non_test_region(read(path)))[fn_name]
        code = code_only(body)
        guard = code.find("!" + gate)
        assert guard >= 0, f"{fn_name} must be gated on {gate}"

        # The arm that answers UNAVAILABLE must not write through any output
        # parameter: an index write, a copy, a fill or a method call on it.
        guarded = code[guard : guard + 400]
        for param in out_params:
            for write in (param + "[", param + "]", "copy_from", "as_mut", "fill"):
                assert write not in guarded, (
                    f"{fn_name}'s fail-closed arm touches {param!r} via {write!r}, "
                    "which is a caller-visible side effect on an UNAVAILABLE answer"
                )
        assert "STATUS_UNAVAILABLE" in guarded, (
            f"{fn_name}'s Gated arm must answer STATUS_UNAVAILABLE"
        )


def test_voiced_refuses_before_either_vfs_entry_point_is_called():
    """`voiced` itself refuses a request before the allocating path exists.

    The gate inside each module is the second line of defence. The first is the
    IPC loop in `voice.rs`, which answers `STATUS_UNAVAILABLE` on an unprovisioned
    backend without dispatching into the model code at all. If the loop ever stops
    consulting `*_provisioned()`, the modules' own gates become the only thing
    standing between an unimplemented graph and the first allocation.
    """
    voice_code = code_only(read(VOICE))

    assert "if !platform.whisper_provisioned() {" in voice_code, (
        "voiced must refuse ASR when Whisper is not provisioned, before dispatching"
    )
    assert "if !platform.kokoro_provisioned() {" in voice_code, (
        "voiced must refuse TTS when Kokoro is not provisioned, before dispatching"
    )
    # And each dispatch calls into the gating entry points, not the raw pipelines.
    assert "whisper::vfs_decode_whisper_mels(" in voice_code, (
        "voiced's ASR path must dispatch through the gating vfs_decode_whisper_mels"
    )
    assert "kokoro::vfs_generate_kokoro_frame(" in voice_code, (
        "voiced's TTS path must dispatch through the gating vfs_generate_kokoro_frame"
    )


def test_whisper_header_documents_its_allocating_path():
    """The Whisper module header names the allocating function it carries.

    The old header promised zero heap allocation for the module as a whole. The
    heap is real, gated and kept, so the promise has to be the true one: zero
    heap on every path `voiced` runs, with the gated allocating function named.
    """
    header = module_header(read(WHISPER))

    assert "allocating" in header.lower(), (
        "the Whisper module header must say that it contains allocating code"
    )
    assert "transcribe_whisper_mels_streamed_auto" in header, (
        "the Whisper module header must name the allocating function, "
        "so a reader does not have to find it"
    )
    assert "WHISPER_FULL_GRAPH_IMPLEMENTED" in header, (
        "the Whisper module header must name the gate that keeps the allocation unreachable"
    )

    # The unqualified whole-module promise must be gone.
    assert not re.search(r"strictly\s+#!\s*\[no_std\]\s+and zero heap allocation\.", header), (
        "the Whisper module header still promises module-wide zero heap allocation"
    )
    assert not re.search(r"^zero-allocation\s", header, re.I), (
        "the Whisper module header still opens as 'Zero-allocation ...'"
    )


def test_kokoro_header_documents_its_allocating_path():
    """The Kokoro module header names the allocating functions it carries."""
    header = module_header(read(KOKORO))

    assert "allocating" in header.lower(), (
        "the Kokoro module header must say that it contains allocating code"
    )
    assert "synthesize_kokoro_utterance" in header, (
        "the Kokoro module header must name the heap-allocating utterance pipeline"
    )
    assert "vfs_generate_kokoro_frame" in header, (
        "the Kokoro module header must name the caching entry point that allocates"
    )
    assert "KOKORO_FULL_GRAPH_IMPLEMENTED" in header, (
        "the Kokoro module header must name the gate that keeps the allocation unreachable"
    )

    assert not re.search(r"strictly\s+#!\s*\[no_std\]\s+and zero heap allocation\.", header), (
        "the Kokoro module header still promises module-wide zero heap allocation"
    )
    assert not re.search(r"^zero-allocation\s", header, re.I), (
        "the Kokoro module header still opens as 'Zero-allocation ...'"
    )


def test_allocating_functions_document_their_own_heap_and_gate():
    """Each allocating function carries its own heap-and-gate doc.

    WHY on the function and not only in the header: the caller who debugs an
    OOM reads the call site, not the file header, and a `Vec`-returning function
    with no heap in its own doc is how the header drifted in the first place.
    """
    documented = {
        (WHISPER, "transcribe_whisper_mels_streamed_auto"): "WHISPER_FULL_GRAPH_IMPLEMENTED",
        (KOKORO, "synthesize_kokoro_utterance"): "KOKORO_FULL_GRAPH_IMPLEMENTED",
    }
    for (path, fn_name), gate in documented.items():
        source = read(path)
        doc = doc_of_fn(source, fn_name)
        assert f"pub fn {fn_name}" in source, f"{fn_name} is no longer a public function"
        assert "heap" in doc.lower(), (
            f"{fn_name} allocates but its own doc says nothing about the heap"
        )
        assert gate in doc, (
            f"{fn_name} allocates but its own doc does not name {gate}"
        )

    # The second allocating region: the cache the VFS entry point owns.
    kokoro = read(KOKORO)
    cache_doc = doc_of_fn(kokoro, "KokoroUtteranceCache") or ""
    struct_at = kokoro.find("struct KokoroUtteranceCache")
    assert struct_at >= 0, "KokoroUtteranceCache is no longer in kokoro.rs"
    attached = "\n".join(preceding_doc(kokoro, struct_at))
    assert "heap" in attached.lower(), (
        "KokoroUtteranceCache holds a heap String and Vec but carries no heap doc"
    )
    assert "KOKORO_FULL_GRAPH_IMPLEMENTED" in attached, (
        "KokoroUtteranceCache's doc must name the gate that keeps it unwritten"
    )
    assert cache_doc == "" or "heap" in cache_doc.lower(), (
        "an unrelated fn named KokoroUtteranceCache exists"
    )


def test_no_undocumented_alloc_site_outside_the_test_modules():
    """Every allocating function outside the test modules is a documented one.

    This is the guard against the drift recurring. The set of allocating
    functions in the non-test region must be exactly the set the contract and
    the module headers describe -- a new one is allowed, but only once the
    headers and the docs have said so.
    """
    expected = {
        WHISPER: {"transcribe_whisper_mels_streamed_auto"},
        KOKORO: {"synthesize_kokoro_utterance", "vfs_generate_kokoro_frame"},
    }
    for path, names in expected.items():
        source = read(path)
        region = non_test_region(source)
        allocating = sorted(
            name
            for name, body in fn_chunks(region).items()
            if "alloc::" in code_only(body)
        )
        assert allocating, (
            f"{path} has no allocating function outside its tests, so this "
            "contract's premise is stale and must be re-argued"
        )
        assert set(allocating) == names, (
            "the allocating functions of {path} are no longer the documented set."
            f" found {allocating}, expected {sorted(names)}). A new allocating "
            "function must be named in its module header and in its own doc "
            "before it can pass."
        )