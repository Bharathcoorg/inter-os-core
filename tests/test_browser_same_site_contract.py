#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Pins the browser's SameSite enforcement to the request's real context.

WHAT THIS FILE IS FOR: the guest browser keeps its cookie jar in
`apps/browser/src/http.rs` and makes its requests in `apps/browser/src/main.rs`.
A `SameSite` cookie may only travel with a request whose site matches the
site that asked for it, and that question cannot be answered from an address
alone. The jar used to be asked with `is_cross_site` hardcoded to false, so
every policy was decided as if every request were same-site, and the
production path that does know the answer still had three page-initiated
routes that never recorded the page that asked.

HOW THE CONTRACT CAN FAIL: each check below is a detector over the browser's
own source, and `test_the_contract_can_fail` runs every detector over the
production source with the fault it exists to catch injected into it. A
contract that cannot fail is a comment.

WHAT IS CHECKED, and what each check is for:

  1. A navigation the person started names no page, and a navigation a page
     started names that page. The two are different requests with different
     cookie rules, and the browser has to keep them apart.
  2. Every page-initiated route -- a followed link, a form submitted with
     GET, a form submitted with POST, and a link tapped in the reader --
     reaches the network through the route that records the page.
  3. The navigation asks the jar for its cookies with the request's own
     context: the hop's site against the initiator's site, and the method's
     safety. A constant answer decides every cookie's fate without reading
     the request at all.
  4. The initiator is read once and forgotten, so a navigation that was
     refused cannot leave a page behind that a later navigation is judged
     against.
  5. The jar enforces what it is told: `Strict` never leaves its site, `Lax`
     leaves it only on a top-level navigation with a safe method, `None`
     needs `Secure`, and the site comparison runs through the registrable
     domain.
  6. The public-suffix comment describes what the bundled seed actually
     does. A comment that claims a refusal the seed never makes is a false
     account of the browser's own policy.

DELIBERATE SCOPE: this contract says nothing about subresource requests,
cookie persistence, or the Public Suffix List's own completeness. The
bundled seed is a seed and not the PSL, and the contract says so rather than
pretending otherwise.
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HTTP_SOURCE = ROOT / "apps/browser/src/http.rs"
MAIN_SOURCE = ROOT / "apps/browser/src/main.rs"


def _blank(text: str) -> str:
    """The text with everything but its newlines replaced by spaces."""
    return "".join("\n" if char == "\n" else " " for char in text)


def code_only(source: str) -> str:
    """The source with its comments and its literals blanked out.

    WHY the literals are blanked and not the comments alone: a doc comment
    that names `https://example.com` is a sentence about the browser, and a
    string literal that carries `//` is not a comment. A detector that reads
    either as code reports a fault that is not there.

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


def block_after(code: str, marker: str) -> str:
    """The brace-balanced block that follows `marker`.

    WHY this shape: some of the routes are one arm of a match inside a
    handler rather than a function of their own, and the arm is the thing
    that starts the request.
    """
    at = code.find(marker)
    if at < 0:
        return ""
    brace = code.find("{", at)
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


@pytest.fixture(scope="module")
def main_code() -> str:
    return code_only(MAIN_SOURCE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def main_source() -> str:
    return MAIN_SOURCE.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def http_source() -> str:
    return HTTP_SOURCE.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def http_code(http_source: str) -> str:
    """The jar's own program, without the host test module.

    WHY the cut: the tests name suffix examples to prove the rules, and a
    scan that cannot tell a fixture from a shipped list would fail against
    the very tests that pin the rule.
    """
    marker = http_source.find("#[cfg(test)]")
    assert marker != -1, "the browser's HTTP module has no test module to cut at"
    return code_only(http_source[:marker])


def initiator_faults(main_code: str) -> list:
    """Every way the browser can start a request without knowing who asked."""
    faults = []

    page_entry = function_body(main_code, "navigate_from_page")
    if not page_entry:
        faults.append(
            "the browser has no entry point for a navigation a page asked for"
        )
    else:
        if "set_current_page_as_initiator(" not in page_entry:
            faults.append(
                "a page-initiated navigation does not record the page that asked"
            )
        if "initiator_armed = false" in page_entry:
            faults.append(
                "a page-initiated navigation forgets the initiator it just recorded"
            )

    own = function_body(main_code, "navigate")
    if "set_current_page_as_initiator(" in own:
        faults.append(
            "an address the person typed is judged as if a page had asked for it"
        )
    if "initiator_armed = false" not in own:
        faults.append(
            "an address the person typed keeps the previous page's initiator"
        )

    href = function_body(main_code, "navigate_href")
    if "navigate_from_page(" not in href:
        faults.append("a followed link does not name the page that carried it")
    if re.search(r"self\.navigate\(", href):
        faults.append(
            "a followed link navigates without the page that carried it"
        )

    post = function_body(main_code, "navigate_post")
    if "set_current_page_as_initiator(" not in post:
        faults.append("a submitted form does not name the page that carried it")

    submit = function_body(main_code, "submit_form")
    get_arm = block_after(submit, "FormMethod::Get => {")
    if "navigate_from_page(" not in get_arm:
        faults.append(
            "a form submitted with GET does not name the page that carried it"
        )
    if re.search(r"self\.navigate\(", get_arm):
        faults.append(
            "a form submitted with GET navigates without the page that carried it"
        )

    reader = block_after(main_code, "clicked_target {")
    if "navigate_from_page(" not in reader:
        faults.append(
            "a link tapped in the reader does not name the page that carried it"
        )
    if re.search(r"app\.navigate\(", reader):
        faults.append(
            "a link tapped in the reader navigates without the page that carried it"
        )

    return faults


def request_context_faults(main_code: str) -> list:
    """Every way the navigation can answer the jar without the request."""
    faults = []
    navigation = function_body(main_code, "navigate_again")
    if "header_for_request(" not in navigation:
        faults.append(
            "the navigation does not ask the jar for its cookies with the "
            "request's context"
        )
    if re.search(r"jar\.header_for\(", navigation):
        faults.append(
            "the navigation asks the jar for its cookies without any request "
            "context"
        )
    if "is_cross_site(" not in navigation:
        faults.append("the navigation does not decide whether its hop is cross-site")
    if "header_for_request(" in navigation:
        call = navigation[navigation.index("header_for_request(") :]
        arguments = call[: call.index(");")]
        if re.search(r"\bfalse\b", arguments):
            faults.append(
                "the navigation answers the cross-site question with a constant"
            )
        if "HttpMethod::Get" not in arguments:
            faults.append(
                "the navigation does not tell the jar whether the request's "
                "method is safe"
            )
    return faults


def initiator_lifetime_faults(main_code: str) -> list:
    """Every way an initiator can outlive the navigation that recorded it."""
    faults = []
    navigation = function_body(main_code, "navigate_again")
    if "initiator_armed = false" not in navigation:
        faults.append("the navigation does not forget the initiator it read")
    elif "header_for_request(" in navigation:
        forgotten = navigation.index("initiator_armed = false")
        used = navigation.index("header_for_request(")
        if forgotten > used:
            faults.append(
                "the navigation forgets the initiator after it has already used it"
            )
    requested = function_body(main_code, "navigate_requested")
    if "initiator_armed = false" not in requested:
        faults.append("a refused navigation leaves the page's initiator behind")
    return faults


def jar_faults(http_code: str) -> list:
    """Every way the jar stops enforcing what it is told."""
    faults = []
    if "pub fn header_for_request(" not in http_code:
        faults.append(
            "the cookie jar has no entry point that knows the request's context"
        )
    for flag in ("is_cross_site: bool", "is_top_level_navigation: bool", "is_safe_method: bool"):
        if flag not in http_code:
            faults.append(
                "the cookie jar is not told %s" % flag.split(":")[0]
            )
    if "SameSitePolicy::Strict => continue," not in http_code:
        faults.append(
            "a Strict cookie is no longer withheld from a cross-site request"
        )
    if "is_top_level_navigation && is_safe_method" not in http_code:
        faults.append(
            "a Lax cookie is no longer held to a top-level navigation with a "
            "safe method"
        )
    if "same_site == SameSitePolicy::None && !secure" not in http_code:
        faults.append("a SameSite=None cookie is accepted without Secure")
    comparison = function_body(http_code, "is_cross_site")
    if "registrable_domain" not in comparison:
        faults.append(
            "the site comparison does not consult the registrable domain"
        )
    return faults


def suffix_comment_faults(http_source: str) -> list:
    """Whether the cookie section still describes a behaviour it does not have."""
    faults = []
    start = http_source.find("// Cookies (RFC 6265 subset)")
    if start < 0:
        return ["the cookie section has no header to describe"]
    end = http_source.find("pub const MAX_COOKIES", start)
    section = http_source[start : end if end > 0 else len(http_source)]
    if "last label" not in section:
        faults.append(
            "the cookie section does not say how an unlisted suffix is answered"
        )
    if "answers `None` when it cannot establish a suffix" in section:
        faults.append(
            "the cookie section still claims the source answers `None` for an "
            "unlisted suffix"
        )
    return faults


def test_a_navigation_the_person_started_names_no_page(main_code: str) -> None:
    """The address the person typed has no initiator.

    WHY this matters: the request belongs to the site the address names, and
    a `Strict` cookie of that site does travel with it. A browser that
    treated a typed address as a cross-site request would withhold the
    person's own site's cookies from the person's own address bar.
    """
    own = function_body(main_code, "navigate")
    assert "set_current_page_as_initiator(" not in own, (
        "an address the person typed is judged as if a page had asked for it"
    )
    assert "initiator_armed = false" in own, (
        "an address the person typed keeps the previous page's initiator"
    )


def test_a_navigation_a_page_started_names_that_page(main_code: str) -> None:
    """A page-initiated navigation records the page that asked.

    WHY this matters: the request belongs to the document that asked for
    it, so a link that crosses a site boundary must not carry the target
    site's `Strict` cookie.
    """
    page_entry = function_body(main_code, "navigate_from_page")
    assert page_entry, (
        "the browser has no entry point for a navigation a page asked for"
    )
    assert "set_current_page_as_initiator(" in page_entry, (
        "a page-initiated navigation does not record the page that asked"
    )
    assert "initiator_armed = false" not in page_entry, (
        "a page-initiated navigation forgets the initiator it just recorded"
    )


def test_every_page_initiated_route_records_the_page(main_code: str) -> None:
    """Every route a page can start reaches the network the same way.

    WHY this matters: the reader's link tap, a form submitted with GET, and
    a followed link are three different handlers, and a handler that starts
    a request without naming the page is a cross-site request that the jar
    is told is same-site.
    """
    faults = initiator_faults(main_code)
    assert not faults, f"the browser starts requests without their context: {faults}"


def test_the_navigation_asks_the_jar_with_the_requests_context(
    main_code: str,
) -> None:
    """The jar is told the request's own site and the request's own method.

    WHY this matters: the jar enforces `SameSite` only from the answer it
    is given, so a call that passes a constant decides every cookie's fate
    without reading the request at all.
    """
    faults = request_context_faults(main_code)
    assert not faults, f"the navigation does not carry the request's context: {faults}"


def test_the_initiator_does_not_outlive_its_navigation(main_code: str) -> None:
    """A navigation reads the initiator once and forgets it.

    WHY this matters: a page that asked for a navigation that was refused
    has asked for nothing, and a later navigation the person started must
    not be judged against it.
    """
    faults = initiator_lifetime_faults(main_code)
    assert not faults, f"an initiator outlives the navigation that made it: {faults}"


def test_the_jar_enforces_the_context_it_is_given(http_code: str) -> None:
    """`Strict` never leaves its site, `Lax` only on a safe navigation, and
    `None` only with `Secure`.

    WHY this matters: these are the three rules the jar exists to hold. A
    jar that parses `SameSite` and then ignores it is a jar that reports a
    policy it does not have.
    """
    faults = jar_faults(http_code)
    assert not faults, f"the cookie jar does not enforce what it is told: {faults}"


def test_the_public_suffix_comment_describes_the_seed(http_source: str) -> None:
    """The comment says what the bundled seed does.

    WHY this matters: the seed answers an unlisted suffix with the host's
    last label, and a comment that claims it refuses such a host instead is
    a false account of the browser's own policy.
    """
    faults = suffix_comment_faults(http_source)
    assert not faults, f"the cookie section misdescribes the seed: {faults}"


def test_the_contract_can_fail(
    main_code: str, main_source: str, http_code: str, http_source: str
) -> None:
    """A contract that cannot fail is a comment.

    Every detector is run here against the browser's own source with the
    fault it exists to catch injected into it, and the detector has to catch
    it. The same detectors are then run over the source as it stands, and
    none of them may fire.
    """
    assert not initiator_faults(main_code), (
        "the initiator detector fires on the browser's own source"
    )
    assert not request_context_faults(main_code), (
        "the request-context detector fires on the browser's own source"
    )
    assert not initiator_lifetime_faults(main_code), (
        "the initiator-lifetime detector fires on the browser's own source"
    )
    assert not jar_faults(http_code), (
        "the jar detector fires on the browser's own source"
    )
    assert not suffix_comment_faults(http_source), (
        "the public-suffix comment detector fires on the browser's own source"
    )

    # A page-initiated route stops naming the page that carried it.
    assert initiator_faults(main_code.replace("app.navigate_from_page(", "app.navigate(")), (
        "the initiator detector does not catch a reader link that lost its page"
    )
    assert initiator_faults(main_code.replace("self.navigate_from_page(", "self.navigate(")), (
        "the initiator detector does not catch a form or link that lost its page"
    )

    # The cross-site question is answered with a constant again.
    assert request_context_faults(main_code.replace("hop_cross_site,", "false,")), (
        "the request-context detector does not catch a constant cross-site answer"
    )

    # The initiator is never forgotten.
    assert initiator_lifetime_faults(
        main_code.replace("self.initiator_armed = false;", "")
    ), "the initiator-lifetime detector does not catch an initiator that is kept"

    # The jar stops withholding a Strict cookie from a cross-site request.
    assert jar_faults(
        http_code.replace(
            "SameSitePolicy::Strict => continue,", "SameSitePolicy::Strict => {}"
        )
    ), "the jar detector does not catch a Strict cookie that crosses a site"

    # The stale claim about the suffix source comes back.
    stale = http_source.replace(
        "with the last label of the host", "with no answer at all"
    )
    assert suffix_comment_faults(stale), (
        "the public-suffix comment detector does not catch the stale claim"
    )
