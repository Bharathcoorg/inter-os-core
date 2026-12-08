#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Pins the browser's cookie jar to a file that survives a restart.

WHAT THIS FILE IS FOR: the guest browser keeps its cookie jar in
`apps/browser/src/http.rs` and makes its requests in `apps/browser/src/main.rs`.
The jar used to live only in a process-wide static, so every cookie the
browser was given was gone the next time the browser was opened. The jar now
has a versioned, bounded file of its own in the browser's app-private
storage, and the browser reads it at start-up and writes it wherever the jar
changes.

HOW THE CONTRACT CAN FAIL: each check below is a detector over the browser's
own source, and `test_the_contract_can_fail` runs every detector over the
production source with the fault it exists to catch injected into it. A
contract that cannot fail is a comment.

WHAT IS CHECKED, and what each check is for:

  1. The jar has a file of its own, in the browser's private area, and it is
     not the storage's file. Two pieces of private state sharing one file
     are two pieces of state that overwrite each other.
  2. The file is read at start-up, beside the storage's own read, so a
     browser that comes back comes back with what the person left behind.
  3. The file is written wherever the jar changes -- a cookie the origin
     set, a cookie the origin deleted, and a cookie that has run out -- so
     the file never describes a jar the browser no longer holds.
  4. A file the browser cannot read leaves the browser with an empty jar.
     A jar that kept half of a refused file would send cookies the person
     never agreed to keep.
  5. The persisted frame is checked for its magic, its version, its record
     count and every field's range, so a damaged or foreign file is refused
     whole rather than half read.
  6. A cookie with no expiry is a session cookie. It belongs to the session
     that received it, so it is not written to the file and not read back
     from one.
  7. A restored cookie travels only with the domain it was stored for, and
     the domain a file names is checked again before the cookie is accepted.

DELIBERATE SCOPE: this contract says nothing about the cookie jar's
`SameSite` policy, the public-suffix seed, or the WebStorage file beside
this one. Those are held by `tests/test_browser_same_site_contract.py` and
`tests/test_browser_cookie_policy_contract.py`.
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HTTP_SOURCE = ROOT / "apps/browser/src/http.rs"
MAIN_SOURCE = ROOT / "apps/browser/src/main.rs"

# The file the persisted jar is written to.
#
# WHY the name is written down: a browser that renames its private file
# silently forgets every cookie it had, and the person who signed in again
# has no way to tell that from a server that forgot them.
EXPECTED_COOKIE_FILE = "cookies.bin"

# The file the browser's storage is written to.
#
# WHY it is named here as well: the two files live in the same private area,
# and a name that is the same for both would make one of them unreadable.
EXPECTED_STORAGE_FILE = "webstorage.bin"


def _blank(text: str) -> str:
    """The text with everything but its newlines replaced by spaces."""
    return "".join("\n" if char == "\n" else " " for char in text)


def code_only(source: str) -> str:
    """The source with its comments and its literals blanked out.

    WHY the literals are blanked and not the comments alone: a doc comment
    that names `cookies.bin` is a sentence about the browser, and a string
    literal that carries `//` is not a comment. A detector that reads either
    as code reports a fault that is not there.

    WHY the blanks keep the length and the newlines: the slices below are
    taken by brace matching, and a blank of a different length would move
    every line after it.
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


def function_body(code: str, name: str) -> str:
    """The body of the function named `name`, sliced by brace balance.

    WHY brace balance and not indentation: the browser's handlers are a mix
    of methods on `BrowserApp` and free functions in the same file, and a
    slice that ends at the next function of the same indent cuts a handler
    in half when it holds a nested block.
    """
    match = re.search(r"\bfn\s+%s\b" % re.escape(name), code)
    if match is None:
        return ""
    brace = code.find("{", match.end())
    if brace < 0:
        return ""
    depth = 0
    for index in range(brace, len(code)):
        char = code[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return code[brace : index + 1]
    return code[brace:]


def segments(code: str, marker: str, stop: str) -> list:
    """Every span that starts at `marker` and ends at the next `stop`.

    WHY this shape: the question the persist detector asks is "is the jar
    written after it changed", and the answer is a span rather than a
    single line. The span runs from one change to the next, so a jar that
    is stored and never written has no write in its span.
    """
    found = []
    index = 0
    while True:
        at = code.find(marker, index)
        if at < 0:
            break
        end = code.find(stop, at + len(marker))
        found.append(code[at:] if end < 0 else code[at:end])
        index = at + len(marker)
    return found


def http_code_of(source: str) -> str:
    """The jar's own program, without the host test module.

    WHY the cut: the tests name suffix examples to prove the rules, and a
    scan that cannot tell a fixture from a shipped list would fail against
    the very tests that pin the rule.
    """
    marker = source.find("#[cfg(test)]")
    assert marker != -1, "the browser's HTTP module has no test module to cut at"
    return code_only(source[:marker])


@pytest.fixture(scope="module")
def main_source() -> str:
    return MAIN_SOURCE.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def main_code(main_source: str) -> str:
    return code_only(main_source)


@pytest.fixture(scope="module")
def http_source() -> str:
    return HTTP_SOURCE.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def http_code(http_source: str) -> str:
    return http_code_of(http_source)


def file_name_faults(main_source: str) -> list:
    """Every way the persisted jar can stop being the browser's own file."""
    faults = []
    match = re.search(
        r'const\s+COOKIE_JAR_FILE\s*:\s*&str\s*=\s*"([^"]*)"', main_source
    )
    if match is None:
        faults.append("the browser does not name an app-private file for the cookie jar")
        return faults
    name = match.group(1)
    if name != EXPECTED_COOKIE_FILE:
        faults.append(
            "the persisted cookie file is named %r, not %r" % (name, EXPECTED_COOKIE_FILE)
        )
    storage = re.search(
        r'const\s+WEB_STORAGE_FILE\s*:\s*&str\s*=\s*"([^"]*)"', main_source
    )
    if storage is None:
        faults.append("the browser does not name an app-private file for its storage")
    elif storage.group(1) == name:
        faults.append("the cookie jar and the web storage are written to one file")
    elif storage.group(1) != EXPECTED_STORAGE_FILE:
        faults.append(
            "the storage file is named %r, not %r"
            % (storage.group(1), EXPECTED_STORAGE_FILE)
        )
    return faults


def startup_load_faults(main_code: str) -> list:
    """Every way the browser can come back without the cookies it had."""
    faults = []
    start = function_body(main_code, "new")
    if not start:
        faults.append("the browser has no start-up path of its own")
        return faults
    if "load_cookie_jar(" not in start:
        faults.append("the browser does not read the cookie file at start-up")
    if "load_web_storage(" not in start:
        faults.append("the browser does not read its storage at start-up any more")
    loader = function_body(main_code, "load_cookie_jar")
    if not loader:
        faults.append("the browser has no path that reads the cookie file back")
        return faults
    if "app_storage_open(" not in loader:
        faults.append("the cookie file is not read from the browser's private storage")
    if "COOKIE_JAR_FILE" not in loader:
        faults.append("the cookie file that is read is not the browser's own")
    if "deserialize_into(" not in loader:
        faults.append("the load path does not ask the jar to read the file")
    return faults


def persist_call_site_faults(main_code: str) -> list:
    """Every way the jar can change without the file being written."""
    faults = []
    stores = segments(main_code, "jar.store(", "jar.store(")
    if not stores:
        faults.append("the browser never stores a cookie")
    for index, span in enumerate(stores):
        if "persist_cookie_jar(jar);" not in span:
            faults.append(
                "cookie change %d of %d is never written to the browser's own file"
                % (index + 1, len(stores))
            )
    expired = segments(main_code, "remove_expired(", "jar.store(")
    if not expired:
        faults.append("the browser never removes a cookie that has run out")
    for span in expired:
        if "persist_cookie_jar(jar);" not in span:
            faults.append(
                "a cookie that has run out is removed and never written to the file"
            )
    writer = function_body(main_code, "persist_cookie_jar")
    if not writer:
        faults.append("the browser has no path that writes the cookie file")
        return faults
    if "app_storage_open(" not in writer:
        faults.append("the cookie file is not written to the browser's private storage")
    if "COOKIE_JAR_FILE" not in writer:
        faults.append("the cookie file that is written is not the browser's own")
    return faults


def corruption_refusal_faults(main_code: str, http_code: str) -> list:
    """Every way a damaged or foreign file can reach a cookie jar."""
    faults = []
    loader = function_body(main_code, "load_cookie_jar")
    if loader:
        if "jar.clear()" not in loader:
            faults.append("the load path does not empty the jar before it reads")
        if "deserialize_into(" in loader:
            after = loader[loader.index("deserialize_into(") :]
            if "jar.clear()" not in after:
                faults.append("a refused cookie file leaves the jar as it was")
    reader = function_body(http_code, "deserialize_into")
    if not reader:
        faults.append("the jar has no path that reads a persisted jar")
    elif "self.clear()" not in reader:
        faults.append("a refused cookie file does not empty the jar")
    frame = function_body(http_code, "load_cookie_frame")
    if not frame:
        faults.append("the jar does not validate a persisted frame")
        return faults
    if "COOKIE_JAR_MAGIC" not in frame:
        faults.append("the persisted jar is not checked for its magic")
    if "COOKIE_JAR_VERSION" not in frame:
        faults.append("the persisted jar is not checked for its version")
    if "cursor != payload_end" not in frame:
        faults.append("the persisted jar does not check that the records fill the frame")
    if "count > MAX_COOKIES" not in frame:
        faults.append("the persisted jar does not bound the record count")
    for bound in (
        "COOKIE_NAME_MAX",
        "COOKIE_VALUE_MAX",
        "COOKIE_DOMAIN_MAX",
        "COOKIE_PATH_MAX",
    ):
        if bound not in frame:
            faults.append("the persisted jar does not bound %s" % bound)
    return faults


def session_cookie_faults(http_code: str) -> list:
    """Every way a session cookie can outlive the session that received it."""
    faults = []
    writer = function_body(http_code, "serialize")
    if not writer:
        faults.append("the jar has no path that writes a persisted jar")
        return faults
    if "expires == u64::MAX" not in writer:
        faults.append("the persisted jar writes a cookie that has no expiry")
    reader = function_body(http_code, "load_cookie_frame")
    if reader and "expires == u64::MAX" not in reader:
        faults.append("the persisted jar restores a cookie that has no expiry")
    return faults


def origin_isolation_faults(http_code: str) -> list:
    """Every way a restored cookie can travel further than it was given."""
    faults = []
    builder = function_body(http_code, "header_for_request")
    if not builder:
        faults.append("the jar has no header builder")
    else:
        if "domain_matches(" not in builder:
            faults.append(
                "the jar does not match the request host against the cookie's domain"
            )
        if "cookie.host_only" not in builder:
            faults.append("the jar does not keep a host-only cookie to its own host")
    if "domain_may_hold_a_cookie" not in http_code:
        faults.append("a restored cookie's domain is not checked before it is accepted")
    return faults


def test_the_cookie_jar_has_a_file_of_its_own(main_source: str) -> None:
    """The jar is written to the browser's private area under a known name.

    WHY this matters: the file is the only thing that carries a cookie
    across a restart, and a browser that renames it or shares it with the
    storage either forgets every cookie or overwrites one set with the
    other.
    """
    faults = file_name_faults(main_source)
    assert not faults, f"the persisted cookie file is not the browser's own: {faults}"


def test_the_cookie_file_is_read_at_start_up(main_code: str) -> None:
    """The browser reads the file before it shows anything.

    WHY this matters: a file that is written but never read is a file that
    records the cookies and never gives them back.
    """
    faults = startup_load_faults(main_code)
    assert not faults, f"the browser does not come back with its cookies: {faults}"


def test_the_cookie_file_is_written_wherever_the_jar_changes(main_code: str) -> None:
    """Every change to the jar is written out.

    WHY this matters: the file that describes the jar has to describe the
    jar the browser actually holds. A cookie the origin set and the browser
    kept, but never wrote, is a cookie the browser forgets at the next
    start-up.
    """
    faults = persist_call_site_faults(main_code)
    assert not faults, f"the browser's cookie file can fall behind: {faults}"


def test_a_damaged_cookie_file_leaves_the_browser_with_no_cookies(
    main_code: str, http_code: str
) -> None:
    """A file the browser cannot read is refused whole.

    WHY this matters: a jar that kept half of a file it could not read
    would send cookies the person never agreed to keep. The refusal has to
    reach the magic, the version, the record count and every field's range,
    because a file can be damaged in any of them.
    """
    faults = corruption_refusal_faults(main_code, http_code)
    assert not faults, f"a damaged cookie file is not refused: {faults}"


def test_a_session_cookie_does_not_outlive_the_session(
    http_code: str,
) -> None:
    """A cookie with no expiry is not written and is not read back.

    WHY this matters: the jar keeps `u64::MAX` for a cookie the origin
    gave no expiry to. Such a cookie belongs to the browsing session that
    received it, and a file that carried it would hand it back after the
    process that was meant to end it.
    """
    faults = session_cookie_faults(http_code)
    assert not faults, f"a session cookie can outlive the session: {faults}"


def test_a_restored_cookie_travels_only_with_its_own_domain(
    http_code: str,
) -> None:
    """A restored cookie keeps the scope it was stored with.

    WHY this matters: the domain a cookie carries is the scope it travels
    in, and a file that named a public suffix or an address would hand the
    cookie a wider scope than any origin was allowed to give it.
    """
    faults = origin_isolation_faults(http_code)
    assert not faults, f"a restored cookie can travel too far: {faults}"


def test_the_contract_can_fail(
    main_source: str, main_code: str, http_source: str, http_code: str
) -> None:
    """A contract that cannot fail is a comment.

    Every detector is run here against the browser's own source with the
    fault it exists to catch injected into it, and the detector has to catch
    it. The same detectors are then run over the source as it stands, and
    none of them may fire.
    """
    assert not file_name_faults(main_source), (
        "the file-name detector fires on the browser's own source"
    )
    assert not startup_load_faults(main_code), (
        "the start-up detector fires on the browser's own source"
    )
    assert not persist_call_site_faults(main_code), (
        "the persist-call-site detector fires on the browser's own source"
    )
    assert not corruption_refusal_faults(main_code, http_code), (
        "the corruption-refusal detector fires on the browser's own source"
    )
    assert not session_cookie_faults(http_code), (
        "the session-cookie detector fires on the browser's own source"
    )
    assert not origin_isolation_faults(http_code), (
        "the origin-isolation detector fires on the browser's own source"
    )

    # The cookie file is renamed.
    renamed = main_source.replace(
        '"%s"' % EXPECTED_COOKIE_FILE, '"cookies.dat"'
    )
    assert file_name_faults(renamed), (
        "the file-name detector does not catch a renamed cookie file"
    )

    # The cookie file is never read at start-up.
    no_load = main_source.replace("load_cookie_jar(jar);", "")
    assert startup_load_faults(code_only(no_load)), (
        "the start-up detector does not catch a jar that is never read back"
    )

    # The jar is stored into and never written out.
    no_persist = main_source.replace("persist_cookie_jar(jar);", "")
    assert persist_call_site_faults(code_only(no_persist)), (
        "the persist-call-site detector does not catch a jar that is never written"
    )

    # A refused file leaves the jar as it was.
    keeps_jar = http_source.replace(
        "        self.clear();\n        false\n    }",
        "        false\n    }",
    )
    assert corruption_refusal_faults(main_code, http_code_of(keeps_jar)), (
        "the corruption-refusal detector does not catch a jar that keeps a "
        "refused file"
    )

    # The magic is no longer checked.
    no_magic = http_source.replace(
        "if data[0..4] != COOKIE_JAR_MAGIC {", "if false {"
    )
    assert corruption_refusal_faults(main_code, http_code_of(no_magic)), (
        "the corruption-refusal detector does not catch a file with no magic check"
    )

    # The version is no longer checked.
    no_version = http_source.replace(
        "if version != COOKIE_JAR_VERSION {", "if false {"
    )
    assert corruption_refusal_faults(main_code, http_code_of(no_version)), (
        "the corruption-refusal detector does not catch a file with no version check"
    )

    # The record count is no longer checked against the bytes.
    no_count = http_source.replace("if cursor != payload_end {", "if false {")
    assert corruption_refusal_faults(main_code, http_code_of(no_count)), (
        "the corruption-refusal detector does not catch a record count that "
        "does not match the bytes"
    )

    # A field is no longer bounded.
    unbounded = http_source.replace("|| value_len > COOKIE_VALUE_MAX", "")
    assert corruption_refusal_faults(main_code, http_code_of(unbounded)), (
        "the corruption-refusal detector does not catch an unbounded field"
    )

    # A session cookie is written to the file.
    writes_sessions = http_source.replace(
        "if cookie.expires == u64::MAX {\n                continue;\n            }",
        "",
    )
    assert session_cookie_faults(http_code_of(writes_sessions)), (
        "the session-cookie detector does not catch a session cookie written "
        "to the file"
    )

    # A restored cookie is no longer matched against its own domain.
    no_domain = http_source.replace("if cookie.host_only {", "if false {")
    assert origin_isolation_faults(http_code_of(no_domain)), (
        "the origin-isolation detector does not catch a cookie that is no "
        "longer matched to its domain"
    )
