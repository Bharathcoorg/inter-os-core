#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Pins the browser's cookie jar to fail closed on a public suffix it does not know.

WHAT THIS FILE IS FOR: the guest browser keeps its cookie jar in
`apps/browser/src/http.rs`. The jar decides which hosts share a site from the
public suffix of a host, and it keeps that decision behind the
`PublicSuffixSource` seam so a deployment can install a maintained Public
Suffix List without rewriting the jar's call sites. The bundled source is a
seed and not the Public Suffix List, so it falls back to the Public Suffix
List's own default rule -- the host's last label -- for every suffix it does
not carry.

The fallback used to be indistinguishable from a listed answer. The jar
therefore treated `co.ke` as the public suffix of `bank.co.ke`, which made
every host under `co.ke` one site: a cookie scoped to `co.ke` was sent to
every host beneath it, and two unrelated hosts under it were treated as
same-site. That is the supercookie and cookie-tossing exposure the Public
Suffix List exists to prevent, and the browser cannot tell whether a
two-label prefix it has never heard of is a public suffix.

HOW THE CONTRACT CAN FAIL: each check below is a detector over the browser's
own source, and `test_the_contract_can_fail` runs every detector over the
production source with the fault it exists to catch injected into it. A
contract that cannot fail is a comment.

WHAT IS CHECKED, and what each check is for:

  1. The suffix source can say where its answer came from. A listed rule and
     the default rule are the same bytes and different facts, and a source
     that cannot tell them apart leaves the jar guessing.
  2. The bundled seed tells a listed rule from the default rule, and the
     seed still carries the boundaries it always carried.
  3. The jar fails closed on a default-rule answer: a host of three or more
     labels under a suffix the browser does not know is its own site, and a
     `Domain=` attribute may never widen a cookie past the host.
  4. The cookie section says the policy the browser actually has. A comment
     that still calls an unlisted multi-label suffix a non-boundary is a
     false account of the browser's own policy.
  5. The crate's own tests are named after the rule they pin, so a test
     cannot go on carrying the old behaviour in its name.

DELIBERATE SCOPE: this contract says nothing about the `SameSite` policy
itself, the cookie file, or the Public Suffix List's own completeness. The
bundled seed is a seed and not the PSL, and the contract says so rather than
pretending otherwise.
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HTTP_SOURCE = ROOT / "apps/browser/src/http.rs"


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


def brace_block(code: str, brace: int) -> str:
    """The brace-balanced block that starts at `brace`.

    WHY brace balance and not indentation: the rule the jar follows is a
    `match` with an arm per answer, and a slice that ends at the next line
    of the same indent cuts an arm in half.
    """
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
    """The brace-balanced block that follows `marker`."""
    at = code.find(marker)
    if at < 0:
        return ""
    return brace_block(code, code.find("{", at))


def method_body(code: str, name: str) -> str:
    """The body of the method named `name` that takes `&self`."""
    match = re.search(r"\bfn\s+%s\s*\(\s*&self\b" % re.escape(name), code)
    if match is None:
        return ""
    return brace_block(code, code.find("{", match.end()))


def mut_method_body(code: str, name: str) -> str:
    """The body of the method named `name` that takes `&mut self`."""
    match = re.search(r"\bfn\s+%s\s*\(\s*&mut self\b" % re.escape(name), code)
    if match is None:
        return ""
    return brace_block(code, code.find("{", match.end()))


def answer_arm(code: str, variant: str) -> str:
    """The arm of the registrable-domain rule that answers `variant`.

    WHY the arm and not the whole rule: the rule answers three ways, and
    only one of them has to fail closed.
    """
    match = re.search(
        r"PublicSuffixAnswer::%s\s*\{[^}]*\}\s*=>\s*\{" % re.escape(variant),
        code,
    )
    if match is None:
        return ""
    return brace_block(code, code.rfind("{", match.start(), match.end()))


def seed_table(source: str) -> str:
    """The bundled seed's own table.

    WHY the raw source and not the blanked one: the entries are byte-string
    literals, and a detector that cannot read them cannot tell whether the
    seed still carries a boundary.
    """
    start = source.find("pub const PUBLIC_SUFFIX_SEED")
    if start < 0:
        return ""
    end = source.find("];", start)
    return source[start:end] if end > 0 else ""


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


def suffix_source_faults(http_code: str) -> list:
    """Every way the suffix source stops being able to say where it answered."""
    faults = []
    if "pub trait PublicSuffixSource" not in http_code:
        faults.append("the jar has no replaceable public-suffix source")
    if "pub enum PublicSuffixAnswer" not in http_code:
        faults.append("the suffix source cannot say where its answer came from")
    for answer in ("Listed", "DefaultRule", "Unavailable"):
        if answer not in http_code:
            faults.append("the answer enum has no %s answer" % answer)
    trait = block_after(http_code, "pub trait PublicSuffixSource")
    if not trait:
        faults.append("the public-suffix trait has no body to read")
    elif "PublicSuffixAnswer" not in trait:
        faults.append(
            "the trait does not return an answer that names where the suffix "
            "came from"
        )
    if "pub const fn with_suffix_source(" not in http_code:
        faults.append("the jar cannot be built with a different suffix source")
    if "pub fn set_suffix_source(" not in http_code:
        faults.append("the jar's suffix source cannot be replaced")
    if "self.suffix_source.public_suffix(" not in http_code:
        faults.append("the jar does not consult its suffix source")
    return faults


def seed_faults(http_code: str, http_source: str) -> list:
    """Every way the bundled seed stops telling a listed rule from the default."""
    faults = []
    table = seed_table(http_source)
    if not table:
        faults.append("the bundled suffix data is not a bounded table")
    else:
        for suffix in ('b"co.uk"', 'b"github.io"'):
            if suffix not in table:
                faults.append("the bounded seed does not carry %s" % suffix)
    source = block_after(
        http_code, "impl PublicSuffixSource for BuiltInPublicSuffixSeed"
    )
    if not source:
        faults.append("the bundled seed has no source of its own")
    else:
        if "PublicSuffixAnswer::Listed" not in source:
            faults.append("the bundled seed does not report a listed rule")
        if "PublicSuffixAnswer::DefaultRule" not in source:
            faults.append("the bundled seed does not report the default rule")
        if "PublicSuffixAnswer::Unavailable" not in source:
            faults.append(
                "the bundled seed does not refuse a host it cannot place"
            )
    return faults


def fail_closed_faults(http_code: str) -> list:
    """Every way the jar stops failing closed on a suffix it does not know."""
    faults = []
    rule = method_body(http_code, "registrable_domain")
    if not rule:
        faults.append("the jar has no registrable-domain rule of its own")
    else:
        if "public_suffix(" not in rule:
            faults.append("the jar does not ask its suffix source for an answer")
        if "answer" not in rule:
            faults.append("the jar does not pass the answer on to the rule")
    signature = re.search(
        r"\bfn\s+registrable_domain\b\s*(?:<'\w+>\s*)?\(([^)]*)\)", http_code
    )
    if signature is None:
        faults.append("the jar has no registrable-domain rule to read")
    elif "PublicSuffixAnswer" not in signature.group(1):
        faults.append(
            "the registrable-domain rule does not read where the suffix came from"
        )

    default = answer_arm(http_code, "DefaultRule")
    if not default:
        faults.append("the registrable-domain rule has no arm for the default rule")
    else:
        if "host_label_count(host) >= 2" not in default:
            faults.append(
                "the default rule does not ask how many labels the host has"
            )
        if "Some(host)" not in default:
            faults.append(
                "the default rule does not give a host under an unknown suffix "
                "its own site"
            )
    listed = answer_arm(http_code, "Listed")
    if not listed:
        faults.append("the registrable-domain rule has no arm for a listed suffix")
    elif "listed_registrable_domain(" not in listed:
        faults.append(
            "a listed suffix no longer gives the second-to-last label as the "
            "registrable domain"
        )

    store = block_after(http_code, "pub fn store(")
    if not store:
        faults.append("the jar has no path that stores a cookie")
    elif "registrable[..registrable_len]" not in store:
        faults.append(
            "a Domain attribute is no longer held to the host or its "
            "registrable domain"
        )
    return faults


def store_default_arm(code: str) -> str:
    """The arm of the store path that handles a default-rule answer.

    WHY the arm and not the whole method: the arm is the one place where the
    jar decides whether a `Domain=` attribute widens the cookie, and a
    detector that reads the whole method cannot tell that decision from the
    rest of the path.
    """
    store = block_after(code, "pub fn store(")
    match = re.search(
        r"PublicSuffixAnswer::DefaultRule[^{]*\{[^}]*\}\s*=>\s*\{", store
    )
    if match is None:
        return ""
    return brace_block(store, store.rfind("{", match.start(), match.end()))


def widening_faults(http_code: str) -> list:
    """Every way a cookie widens past the host under a suffix the browser does not know."""
    faults = []
    arm = store_default_arm(http_code)
    if not arm:
        faults.append(
            "the store path has no arm for a suffix that came from the default rule"
        )
    else:
        if "host_only = false" in arm or "domain = candidate" in arm:
            faults.append(
                "a Domain attribute may widen a cookie under a suffix the "
                "browser does not know"
            )
    loader = mut_method_body(http_code, "load_cookie_frame")
    if not loader:
        faults.append("the jar has no path that reads a persisted cookie file")
    else:
        if "COOKIE_FLAG_HOST_ONLY" not in loader:
            faults.append("a restored cookie's scope is not read")
        if "suffix_came_from_the_default_rule" not in loader:
            faults.append(
                "a restored cookie may claim a wider scope under a suffix the "
                "browser does not know"
            )
    return faults


def policy_comment_faults(http_source: str) -> list:
    """Whether the cookie section still describes a policy it does not have."""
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
    if "fails closed" not in section and "fail closed" not in section:
        faults.append(
            "the cookie section does not say that an unknown suffix fails closed"
        )
    if "is therefore not a boundary" in section:
        faults.append(
            "the cookie section still says that an unlisted multi-label suffix "
            "is not a boundary"
        )
    if "every host beneath it is one site" in section:
        faults.append(
            "the cookie section still says that every host under an unlisted "
            "suffix is one site"
        )
    if "Domain=" not in section or "widen" not in section:
        faults.append(
            "the cookie section does not say that a Domain attribute may not "
            "widen a cookie past its host"
        )
    return faults


def crate_test_name_faults(http_source: str) -> list:
    """Every way the crate's own tests stop naming the rule they pin."""
    faults = []
    if "an_unlisted_multi_label_suffix_is_not_a_boundary" in http_source:
        faults.append("the crate still names a test after the old behaviour")
    for name in (
        "an_unlisted_multi_label_suffix_leaves_each_host_its_own_site",
        "an_unlisted_multi_label_suffix_leaves_the_host_its_own_site",
        "a_domain_attribute_naming_an_unknown_boundary_is_refused",
        "a_domain_attribute_naming_the_host_itself_is_accepted",
        "a_listed_multi_label_suffix_is_still_a_boundary",
        "a_listed_tld_keeps_the_hosts_under_it_in_one_site",
        "a_two_label_host_under_an_unlisted_tld_is_its_own_site",
    ):
        if name not in http_source:
            faults.append("the crate has no test named %s" % name)
    return faults


def test_the_source_can_say_where_its_answer_came_from(http_code: str) -> None:
    """The suffix source tells a listed rule from the default rule.

    WHY this matters: the two answers are the same bytes and different
    facts. A source that cannot tell them apart leaves the jar guessing
    where the public suffix ends, and a guess there widens cookies.
    """
    faults = suffix_source_faults(http_code)
    assert not faults, f"the suffix source cannot say where it answered: {faults}"


def test_the_bundled_seed_tells_its_rules_apart(
    http_code: str, http_source: str
) -> None:
    """The bundled seed reports which rule it used.

    WHY this matters: the seed is a seed and not the Public Suffix List, so
    it falls back to the default rule for every suffix it does not carry.
    The jar can only fail closed on that fallback if the seed says so.
    """
    faults = seed_faults(http_code, http_source)
    assert not faults, f"the bundled seed does not tell its rules apart: {faults}"


def test_the_jar_fails_closed_on_a_suffix_it_does_not_know(http_code: str) -> None:
    """A host under an unknown suffix is its own site.

    WHY this matters: the two labels in front of an unknown suffix may be a
    public suffix the browser has never heard of. A cookie scoped to them
    would travel to every host beneath, and two unrelated hosts under them
    would be one site, so the jar has to refuse the widening instead.
    """
    faults = fail_closed_faults(http_code)
    assert not faults, f"the jar does not fail closed on an unknown suffix: {faults}"


def test_a_cookie_under_an_unknown_suffix_never_widens(http_code: str) -> None:
    """A cookie under a suffix the browser does not know stays with its host.

    WHY this matters: the browser cannot tell whether the host it is looking
    at is itself a public suffix, so a cookie that widens past the host would
    reach sites the person never chose, and a file that claims such a scope
    would hand the same widening back after a restart.
    """
    faults = widening_faults(http_code)
    assert not faults, f"a cookie may widen under an unknown suffix: {faults}"


def test_the_cookie_section_states_the_policy(http_source: str) -> None:
    """The comment says what the browser does with a suffix it does not know.

    WHY this matters: the seed answers an unlisted suffix with the host's
    last label, and a comment that claims it refuses such a host instead is
    a false account of the browser's own policy.
    """
    faults = policy_comment_faults(http_source)
    assert not faults, f"the cookie section misdescribes the seed: {faults}"


def test_the_crates_tests_are_named_after_the_rule(http_source: str) -> None:
    """The crate's tests name the rule they pin.

    WHY this matters: a test called after the behaviour it replaced reads
    as an account of the browser's policy, and a reader who trusts the name
    trusts a rule the browser no longer has.
    """
    faults = crate_test_name_faults(http_source)
    assert not faults, f"the crate's tests do not name the rule: {faults}"


def test_the_contract_can_fail(
    http_code: str, http_source: str
) -> None:
    """A contract that cannot fail is a comment.

    Every detector is run here against the browser's own source with the
    fault it exists to catch injected into it, and the detector has to catch
    it. The same detectors are then run over the source as it stands, and
    none of them may fire.
    """
    assert not suffix_source_faults(http_code), (
        "the suffix-source detector fires on the browser's own source"
    )
    assert not seed_faults(http_code, http_source), (
        "the seed detector fires on the browser's own source"
    )
    assert not fail_closed_faults(http_code), (
        "the fail-closed detector fires on the browser's own source"
    )
    assert not policy_comment_faults(http_source), (
        "the policy-comment detector fires on the browser's own source"
    )
    assert not widening_faults(http_code), (
        "the widening detector fires on the browser's own source"
    )
    assert not crate_test_name_faults(http_source), (
        "the test-name detector fires on the browser's own source"
    )

    # The trait stops saying where its answer came from.
    blind = http_code.replace("-> PublicSuffixAnswer;", "-> usize;")
    assert suffix_source_faults(blind), (
        "the suffix-source detector does not catch a source that cannot say "
        "where its answer came from"
    )

    # The answer enum loses the answers that carry the provenance.
    nameless = http_code.replace("pub enum PublicSuffixAnswer", "pub enum PublicSuffix")
    assert suffix_source_faults(nameless), (
        "the suffix-source detector does not catch an answer enum that says "
        "nothing about the rule"
    )

    # The seed reports its fallback as a listed rule.
    seed = block_after(
        http_source, "impl PublicSuffixSource for BuiltInPublicSuffixSeed"
    )
    confused = http_source.replace(
        seed, seed.replace("PublicSuffixAnswer::DefaultRule", "PublicSuffixAnswer::Listed")
    )
    assert seed_faults(code_only(confused), confused), (
        "the seed detector does not catch a seed that reports its fallback as "
        "a listed rule"
    )

    # The default rule stops giving the host its own site.
    shared = http_code.replace(
        "Some(host)", "listed_registrable_domain(host, &suffix[..len])"
    )
    assert fail_closed_faults(shared), (
        "the fail-closed detector does not catch a host that shares a site it "
        "never chose"
    )

    # The default rule stops asking how many labels the host has.
    unlabelled = http_code.replace("host_label_count(host) >= 2", "true")
    assert fail_closed_faults(unlabelled), (
        "the fail-closed detector does not catch a rule that never asks how "
        "many labels the host has"
    )

    # A Domain attribute may widen past the host again.
    widened = http_code.replace("registrable[..registrable_len]", "host")
    assert fail_closed_faults(widened), (
        "the fail-closed detector does not catch a Domain attribute that may "
        "widen past the host"
    )

    # The section says the old thing again.
    stale = http_source.replace(
        "WHY the jar fails closed on the default rule",
        "An unlisted multi-label suffix is therefore not a boundary",
    )
    assert policy_comment_faults(stale), (
        "the policy-comment detector does not catch the stale claim"
    )

    # A test goes back to the name of the old behaviour.
    renamed = http_source.replace(
        "an_unlisted_multi_label_suffix_leaves_each_host_its_own_site",
        "an_unlisted_multi_label_suffix_is_not_a_boundary",
    )
    assert crate_test_name_faults(renamed), (
        "the test-name detector does not catch a test named after the old "
        "behaviour"
    )

    # The store path widens a cookie under a suffix the browser does not know.
    widened_store = http_code.replace(
        "PublicSuffixAnswer::DefaultRule { .. } => {}",
        "PublicSuffixAnswer::DefaultRule { .. } => { domain = candidate; host_only = false; }",
    )
    assert widening_faults(widened_store), (
        "the widening detector does not catch a store path that widens a "
        "cookie under an unknown suffix"
    )

    # A restored cookie is trusted with a scope the jar would not give it.
    trusted = http_code.replace(
        "suffix_came_from_the_default_rule(domain)", "false"
    )
    assert widening_faults(trusted), (
        "the widening detector does not catch a restored cookie that claims a "
        "wider scope under an unknown suffix"
    )
