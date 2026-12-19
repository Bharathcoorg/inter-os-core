#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Pins the runtime constraints every application under `apps/` has to keep.

WHAT THIS FILE IS FOR: the platform's applications run in Ring 3 on a kernel
that gives them a bounded stack and no heap. That is not a preference: an app
that allocates has nowhere to allocate from, and the failure it produces is a
silent corruption rather than a refusal. The repository's own rules say all
eighteen applications stay `#![no_std]` and `#![no_main]` with zero heap
allocation in interactive rendering and event loops, and until now that rule
was a sentence in a document rather than something a reader could run.

HOW THE CONTRACT CAN FAIL: each check below is a detector over an app's own
source, and `test_the_contract_can_fail` runs every detector over a
synthetic source carrying the fault it exists to catch. A contract that
cannot fail is a comment.

WHAT IS CHECKED, and what each check is for:

  1. The platform has exactly the applications it claims -- eighteen of
     them, named. An app added or removed on the quiet changes the surface
     the platform advertises and the evidence the rest of the repository
     gathers about it.
  2. Every application ships a manifest the host can read, with an id, a
     version and an entry point.
  3. Every application's crate root is `#![no_std]` and its entry module is
     `#![no_std]` and `#![no_main]`.
  4. No application links the allocator, and none of them reaches for the
     standard library outside a host test module. A `no_std` crate can only
     allocate if it declares `extern crate alloc`, so that declaration is
     the whole of the heap question, and it is checked by name.

DELIBERATE SCOPE: this contract says nothing about what an application draws
or which capabilities it asks for. The capability side of the same question
is held by `tests/test_capability_namespace_contract.py` and
`tests/test_app_capability_declaration_contract.py`, and this file stays on
the side that decides whether an allocation is possible at all.
"""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APPS = ROOT / "apps"

# The applications the platform ships.
#
# WHY the names are written down: a rule that counts directories also accepts
# a directory that is not an application and rejects an application that was
# renamed, and neither failure is a fact anybody is told. The list is the
# platform's own claim about what runs on the device.
EXPECTED_APPS = (
    "agent_manager",
    "agent_store",
    "browser",
    "calculator",
    "calendar",
    "camera",
    "compositor",
    "dialer",
    "file_manager",
    "gallery",
    "launcher",
    "messages",
    "music",
    "notes",
    "settings",
    "vault",
    "video_player",
    "webview_demo",
)

# The ways an application's guest code can reach for a heap.
#
# WHY `extern crate alloc` is the whole of the question: a `#![no_std]` crate
# has no allocator until it declares one, so a crate that never declares the
# allocator cannot allocate even by accident. The other two patterns are
# listed because a crate can reach `alloc` through a `use` without the
# `extern crate` line ever appearing.
ALLOCATOR_PATTERNS = (
    (re.compile(r"\bextern\s+crate\s+alloc\b"), "an `extern crate alloc` declaration"),
    (re.compile(r"\buse\s+alloc(::|\s*;|\s)"), "a `use alloc` import"),
    (re.compile(r"\balloc::"), "an `alloc::` path"),
    (re.compile(r"#\[\s*global_allocator\s*\]"), "a global allocator"),
)

# The standard library, which a guest application has no business naming.
#
# WHY only the declaration is a fault: the platform's own SDK is imported as
# `std` in every application (`use interos_std as std;`), so a `std::` path
# is how an application names the platform's design system. What cannot be
# allowed is a module that links the Rust standard library itself, and the
# only way a `#![no_std]` crate gets one is by declaring it.
STD_PATTERNS = (
    (re.compile(r"\bextern\s+crate\s+std\b"), "an `extern crate std` declaration"),
)

# The import that makes `std::` mean the platform's SDK rather than Rust's.
SDK_ALIAS = re.compile(r"\buse\s+interos_std\s+as\s+std\s*;")

# The patterns that only bite in a module that does not import the SDK under
# the name `std`.
BARE_STD_PATTERNS = (
    (re.compile(r"(?<![\w:])use\s+std(::|\s*;|\s)"), "a `use std` import"),
    (re.compile(r"(?<![\w:])std::"), "a `std::` path"),
)


def app_dirs() -> list:
    """Every application directory under `apps/`."""
    return sorted(
        path for path in APPS.iterdir() if path.is_dir() and not path.name.startswith(".")
    )


def _code_only(source: str) -> str:
    """The source with its comments and its literals blanked out.

    WHY the literals are blanked and not the comments alone: a doc comment
    that names `std::tcp_connect` is a sentence about the platform's SDK, and
    a test fixture that holds a brace is data. A detector that reads either
    as code reports a fault that is not there.

    WHY the blanks keep the length and the newlines: the test modules are cut
    out of the result by brace matching, and a blank of a different length
    would move every line after it.
    """
    out = []
    index = 0
    length = len(source)
    while index < length:
        char = source[index]
        if char == "/" and source.startswith("//", index):
            end = source.find("\n", index)
            end = length if end < 0 else end
            out.append(" " * (end - index))
            index = end
            continue
        if char == "/" and source.startswith("/*", index):
            depth = 1
            cursor = index + 2
            while cursor < length and depth:
                if source.startswith("/*", cursor):
                    depth += 1
                    cursor += 2
                elif source.startswith("*/", cursor):
                    depth -= 1
                    cursor += 2
                else:
                    cursor += 1
            out.append(_blank(source[index:cursor]))
            index = cursor
            continue
        if char == "r" and index + 1 < length and source[index + 1] in '"#':
            raw = re.match(r'r(#*)"', source[index:])
            if raw:
                closing = '"' + raw.group(1)
                end = source.find(closing, index + len(raw.group(0)))
                end = length if end < 0 else end + len(closing)
                out.append(_blank(source[index:end]))
                index = end
                continue
        if char == '"':
            cursor = index + 1
            while cursor < length:
                if source[cursor] == "\\":
                    cursor += 2
                    continue
                if source[cursor] == '"':
                    cursor += 1
                    break
                cursor += 1
            out.append(_blank(source[index:cursor]))
            index = cursor
            continue
        if char == "'":
            if source.startswith("'\\", index):
                cursor = index + 2
                while cursor < length and source[cursor] != "'":
                    cursor += 1
                cursor = min(cursor + 1, length)
            elif index + 2 < length and source[index + 2] == "'":
                cursor = index + 3
            else:
                out.append(char)
                index += 1
                continue
            out.append(_blank(source[index:cursor]))
            index = cursor
            continue
        out.append(char)
        index += 1
    return "".join(out)


def _blank(text: str) -> str:
    """The text with everything but its newlines replaced by spaces."""
    return "".join("\n" if char == "\n" else " " for char in text)


def _strip_test_modules(source: str) -> str:
    """The source with its host test code removed.

    WHY the test code is cut out rather than the whole file: a host test
    runs on the developer machine, where the standard library and a heap are
    both available and expected. What the contract holds is the guest's own
    code, which is the code the kernel loads onto the device.

    WHY the source is blanked first: the module's end is found by matching
    braces, and a brace inside a string or a comment is not a brace that
    closes anything. Blanking first means the match cannot end early, and
    cannot end late either.

    WHY a gated item is cut as well as a gated module: the common shape is a
    crate-root `#[cfg(test)] extern crate std;` beside the test module. A
    gated item has no braces of its own, so it is cut through its own
    semicolon instead.
    """
    code = _code_only(source)
    kept = []
    index = 0
    length = len(code)
    while index < length:
        attribute = code.find("#[cfg(test)]", index)
        if attribute < 0:
            kept.append(code[index:])
            break
        kept.append(code[index:attribute])
        following = code[attribute + len("#[cfg(test)]") :].lstrip()
        if following.startswith("mod "):
            brace = code.find("{", attribute)
            if brace < 0:
                kept.append(code[attribute:])
                break
            depth = 0
            cursor = brace
            while cursor < length:
                char = code[cursor]
                if char == "{":
                    depth += 1
                elif char == "}":
                    depth -= 1
                    if depth == 0:
                        cursor += 1
                        break
                cursor += 1
            index = cursor
            continue
        end = code.find(";", attribute)
        index = length if end < 0 else end + 1
    return "\n".join(kept)


def _test_only_modules(sources: list) -> set:
    """The module names a crate declares under `#[cfg(test)]` as files.

    WHY the names are collected across the crate: a test module declared as
    `#[cfg(test)] mod tests;` lives in its own file, and that file is host
    code even though nothing in it says so.
    """
    names = set()
    for source in sources:
        code = _code_only(source)
        for match in re.finditer(
            r"#\[cfg\(test\)\]\s*(?:#\[[^\]]*\]\s*)*mod\s+(\w+)\s*;", code
        ):
            names.add(match.group(1))
    return names


def _guest_files(app: Path) -> list:
    """An application's guest code, one entry per source file.

    WHY a file that is only a test module is left out entirely: a module
    declared as `#[cfg(test)] mod tests;` is host code, and the file it
    names is host code however it is written.
    """
    paths = sorted((app / "src").glob("*.rs"))
    sources = [path.read_text(encoding="utf-8") for path in paths]
    test_only = _test_only_modules(sources)
    files = []
    for path, source in zip(paths, sources):
        if path.stem in test_only:
            continue
        files.append((path, _strip_test_modules(source)))
    return files


def _allocator_faults(source: str) -> list:
    """Every way the source reaches for a heap."""
    faults = []
    for pattern, label in ALLOCATOR_PATTERNS:
        for match in pattern.finditer(source):
            faults.append(f"{label} ({match.group(0).strip()})")
    return faults


def _std_faults(source: str) -> list:
    """Every way the source reaches for the Rust standard library.

    WHY the bare patterns are conditional: a module that imports the
    platform's SDK under the name `std` is naming the platform's own design
    system, and a module that does not is naming Rust's standard library --
    which a `#![no_std]` crate cannot reach without declaring it.
    """
    faults = []
    patterns = list(STD_PATTERNS)
    if not SDK_ALIAS.search(source):
        patterns.extend(BARE_STD_PATTERNS)
    for pattern, label in patterns:
        for match in pattern.finditer(source):
            faults.append(f"{label} ({match.group(0).strip()})")
    return faults


def test_the_platform_ships_the_applications_it_claims():
    """The set of applications is the platform's claim, and it is written down.

    WHY this matters: the rest of the repository's evidence -- the capability
    matrix, the launch journeys, the no-heap rule itself -- is gathered per
    application. An application that arrives without anyone noticing leaves
    every one of those statements quietly incomplete.
    """
    found = tuple(path.name for path in app_dirs())
    assert found == EXPECTED_APPS, (
        f"the platform's applications are {found}, not {EXPECTED_APPS}"
    )


def test_every_application_ships_a_manifest_the_host_can_read():
    """An application without a manifest is an application the host cannot package."""
    for path in app_dirs():
        manifest = path / "manifest.json"
        assert manifest.is_file(), f"{path.name} has no manifest.json"
        data = json.loads(manifest.read_text(encoding="utf-8"))
        for field in ("id", "name", "version", "entrypoint", "permissions"):
            assert field in data, f"{path.name}'s manifest has no {field}"
        assert data["id"], f"{path.name}'s manifest carries an empty id"
        assert data["version"], f"{path.name}'s manifest carries an empty version"
        entrypoint = data["entrypoint"]
        assert isinstance(entrypoint, dict) and entrypoint.get("backend"), (
            f"{path.name}'s manifest names no backend"
        )


def test_every_application_is_a_no_std_no_main_crate():
    """The crate root is `#![no_std]` and the entry module is `#![no_std]` and `#![no_main]`.

    WHY both attributes and not one: `#![no_std]` is what removes the
    standard library, and `#![no_main]` is what says the crate supplies its
    own entry point instead of linking the Rust runtime's. An application
    with the first and not the second still links a runtime the kernel's
    loader does not provide.
    """
    for path in app_dirs():
        root = path / "src" / "lib.rs"
        entry = path / "src" / "main.rs"
        assert root.is_file(), f"{path.name} has no src/lib.rs"
        assert entry.is_file(), f"{path.name} has no src/main.rs"
        root_text = root.read_text(encoding="utf-8")
        entry_text = entry.read_text(encoding="utf-8")
        assert "#![no_std]" in root_text, f"{path.name}'s crate root is not no_std"
        assert "#![no_main]" in entry_text, f"{path.name}'s entry module is not no_main"
        assert "#![no_std]" in entry_text, f"{path.name}'s entry module is not no_std"


def test_no_application_links_the_allocator():
    """No application's guest code can allocate.

    WHY this is the heap rule stated as a fact: an application that declares
    the allocator has a heap to write into on a kernel that offers none, and
    the write it makes is not a refusal but a corruption. Host test modules
    are exempt because they run on the developer machine.
    """
    for path in app_dirs():
        faults = []
        for source_path, source in _guest_files(path):
            for fault in _allocator_faults(source):
                faults.append(f"{source_path.name}: {fault}")
        assert not faults, f"{path.name} can allocate: {faults}"


def test_no_application_reaches_for_the_standard_library():
    """Guest code that names `std` is guest code that expects a host.

    WHY this is separate from the allocator: `std` carries more than a heap.
    A guest module that reaches for it is asking for a runtime the device
    does not have, and the answer would be a link failure at boot rather than
    a refusal the application could handle.
    """
    for path in app_dirs():
        faults = []
        for source_path, source in _guest_files(path):
            for fault in _std_faults(source):
                faults.append(f"{source_path.name}: {fault}")
        assert not faults, f"{path.name} reaches for the standard library: {faults}"


def test_the_contract_can_fail():
    """A contract that cannot fail is a comment.

    Every detector is run here against a source that carries the fault it
    exists to catch, and the detector has to catch it. The same detectors
    are then run over the applications as they stand, and none of them may
    fire.
    """
    allocating = (
        "extern crate alloc;\n"
        "use alloc::vec::Vec;\n"
        "#[global_allocator]\n"
        "static A: Global = Global;\n"
    )
    faults = _allocator_faults(allocating)
    assert len(faults) >= 3, f"the allocator detector found only {faults}"

    hosting = "use std::collections::HashMap;\n"
    faults = _std_faults(hosting)
    assert faults, "the standard-library detector does not catch a `use std`"

    # The platform's SDK is imported as `std`, and that is not the Rust
    # standard library.
    sdk_alias = "use interos_std as std;\nuse std::design::font;\n"
    assert not _std_faults(sdk_alias), (
        "the detector reads the platform's own SDK import as the Rust standard "
        "library"
    )

    # The detectors over a real application's own source, with the fault
    # injected into it. A detector that only catches a synthetic snippet is
    # a detector that has never been near the code it holds.
    app = APPS / "agent_manager"
    files = _guest_files(app)
    assert files, "the contract has no application source to check"
    _path, source = files[0]
    assert _allocator_faults("extern crate alloc;\n" + source), (
        "the allocator detector does not fire on an application's own source"
    )
    assert _std_faults(source + "\nextern crate std;\n"), (
        "the standard-library detector does not fire on an application's own "
        "source"
    )

    # A host test module may name the standard library: it runs on the
    # developer's machine, and cutting it out is what lets the detectors
    # above hold the guest code alone.
    scoped = "#[cfg(test)]\nmod tests {\n    extern crate std;\n}\n"
    assert not _std_faults(_strip_test_modules(scoped)), (
        "the detector reads a host test module as guest code"
    )
    assert _std_faults(scoped), (
        "the detector does not catch a standard library named in guest code"
    )
