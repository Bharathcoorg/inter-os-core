# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Truth contracts for the browser's cookie site policy.

The guest browser keeps its cookie jar, and the rules that decide whether a
cookie may travel with a request live in `apps/browser/src/http.rs` while the
request's own context lives in `apps/browser/src/main.rs`. The Rust app runs
on the guest and cannot be executed here, so the assertions below are static
and name the module that owns each claim.

WHY these contracts exist: the jar used to be asked for its cookies with
`is_cross_site` hardcoded to false, so every `SameSite` policy was decided as
if every request were same-site. The jar now keeps the small suffix seed
behind a replaceable source, and these contracts pin that seam and the
fail-closed path that consumes it.
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HTTP_SOURCE = ROOT / "apps/browser/src/http.rs"
MAIN_SOURCE = ROOT / "apps/browser/src/main.rs"


def code_only(source: str) -> str:
    """Strips comments so a rule is asserted against the program."""
    without_block = re.sub(r"/\*.*?\*/", " ", source, flags=re.S)
    return re.sub(r"//[^\n]*", " ", without_block)


def method_body(code: str, name: str) -> str:
    """One method inside an `impl` block, sliced by indentation.

    WHY this shape: the cookie header is written inside `impl BrowserApp`, so
    a contract about where the call happens needs the indented form and needs
    it to end at the next method of the same indent.
    """
    lines = code.splitlines()
    start = next(
        index
        for index, line in enumerate(lines)
        if re.match(r"[ \t]+(pub )?fn %s\b" % re.escape(name), line)
    )
    indent = len(lines[start]) - len(lines[start].lstrip())
    end = next(
        (
            index
            for index in range(start + 1, len(lines))
            if len(lines[index]) - len(lines[index].lstrip()) == indent
            and re.match(r"(pub )?fn \w", lines[index].strip())
        ),
        len(lines),
    )
    return "\n".join(lines[start:end])


@pytest.fixture(scope="module")
def http_code() -> str:
    return code_only(HTTP_SOURCE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def http_production_code() -> str:
    """The jar's own program, without the test module.

    WHY the cut: the tests name suffix examples to prove the rules, and a
    scan that cannot tell a fixture from a shipped list would fail against
    the very tests that pin the rule.
    """
    source = code_only(HTTP_SOURCE.read_text(encoding="utf-8"))
    marker = source.find("#[cfg(test)]")
    assert marker != -1, "the browser's HTTP module has no test module to cut at"
    return source[:marker]


@pytest.fixture(scope="module")
def main_code() -> str:
    return code_only(MAIN_SOURCE.read_text(encoding="utf-8"))


def test_the_jar_asks_whether_the_request_is_cross_site(http_code: str) -> None:
    """The jar has to be able to answer the question, and the answer has to be
    the request's own.

    WHY the signature is pinned: a jar that is asked only for a URL cannot
    enforce `SameSite`, because whether a request is same-site depends on the
    page that asked for it and not on the address alone.
    """
    assert "pub fn header_for_request(" in http_code, (
        "the cookie jar has no entry point that knows the request's context"
    )
    assert "is_cross_site: bool" in http_code, (
        "the cookie jar is not told whether the request is cross-site"
    )
    assert "is_top_level_navigation: bool" in http_code, (
        "the cookie jar is not told whether the request is a navigation the "
        "person started"
    )
    assert "is_safe_method: bool" in http_code, (
        "the cookie jar is not told whether the request's method is safe"
    )


def test_a_lax_cookie_needs_a_navigation_the_person_started(http_code: str) -> None:
    """`Lax` is a navigation policy, not a method policy.

    WHY this matters: a page that loads a picture from another site would
    otherwise send the site's `Lax` cookie to that other site, which is the
    leak the policy exists to prevent.
    """
    assert "SameSitePolicy::Lax => {" in http_code, (
        "the `Lax` policy is no longer decided on its own"
    )
    assert "is_top_level_navigation && is_safe_method" in http_code, (
        "a `Lax` cookie is no longer held to a top-level navigation with a "
        "safe method"
    )


def test_a_samesite_none_cookie_has_to_be_secure(http_code: str) -> None:
    """A `SameSite=None` cookie without `Secure` is refused.

    WHY: a `None` cookie is sent on every cross-site request, so without
    `Secure` a site could set one that also travels over plaintext.
    """
    assert "same_site == SameSitePolicy::None && !secure" in http_code, (
        "a `SameSite=None` cookie is accepted without `Secure`"
    )


def test_suffix_rules_are_behind_a_replaceable_fail_closed_source(
    http_production_code: str,
) -> None:
    """The bundled seed is explicit, replaceable, and never widens scope by
    guesswork.

    WHY the seam is pinned: a deployment needs to install a maintained PSL
    without rewriting cookie call sites. A source that cannot answer must
    refuse the cookie rather than leave the jar guessing which domains are
    registrable.
    """
    assert "pub trait PublicSuffixSource" in http_production_code, (
        "the jar has no replaceable public-suffix source"
    )
    assert "pub const fn with_suffix_source(" in http_production_code, (
        "the jar cannot be built with a different suffix source"
    )
    assert "pub fn set_suffix_source(" in http_production_code, (
        "the jar's suffix source cannot be replaced"
    )
    assert "pub const PUBLIC_SUFFIX_SEED" in http_production_code, (
        "the bundled suffix data is not marked as a seed"
    )
    assert "suffix_source.public_suffix(" in http_production_code, (
        "the jar does not consult its suffix source"
    )
    assert "self.registrable_domain(host, &mut registrable)" in http_production_code, (
        "the jar does not establish a registrable domain before storing"
    )
    assert "let Some((registrable_len, answer)) =" in http_production_code, (
        "the jar does not keep the suffix answer that says where the suffix "
        "came from"
    )
    assert "return CookieOutcome::Rejected;" in http_production_code, (
        "the jar has no fail-closed refusal for an unknown suffix"
    )
    for suffix in ("co.uk", "github.io"):
        assert suffix in http_production_code, (
            f"the bounded seed does not carry the required suffix {suffix!r}"
        )


def test_registrable_domains_decide_which_hosts_share_a_site(http_code: str) -> None:
    """The suffix source decides the registrable domain used by `SameSite`.

    WHY: `www.example.com` and `shop.example.com` are one site, while
    `example.com` and `example.co.uk` are not. A whole-host comparison cannot
    express either distinction.
    """
    assert "pub fn is_cross_site(&self" in http_code, (
        "the browser has no rule for deciding whether a request is cross-site"
    )
    body = method_body(http_code, "is_cross_site")
    assert "self.registrable_domain" in body, (
        "the site comparison does not consult the registrable domain"
    )
    assert "eq_ignore_ascii_case(&request[..request_len])" in body, (
        "the site comparison is not case-insensitive"
    )


def test_the_navigation_decides_the_request_context_itself(main_code: str) -> None:
    """The production path may not answer "cross-site" with a constant.

    WHY this is pinned: the jar enforces `SameSite` only from the answer it
    is given, so a call that passes a constant decides every cookie's fate
    without reading the request at all.
    """
    navigate = method_body(main_code, "navigate_again")
    assert "header_for_request(" in navigate, (
        "the navigation does not ask the jar for its cookies with the "
        "request's context"
    )
    assert "is_cross_site(" in navigate, (
        "the navigation does not decide whether its hop is cross-site"
    )
    assert "jar.header_for(" not in navigate, (
        "the navigation still asks the jar for cookies without any request "
        "context"
    )
    # No constant may stand in for the decision.
    call = navigate[navigate.index("header_for_request("):]
    call = call[: call.index(");")]
    assert "false," not in call, (
        "the navigation passes a constant for the cross-site decision"
    )


def test_a_redirect_becomes_the_initiator_of_the_next_hop(main_code: str) -> None:
    """The hop that redirected is what asked for the next one.

    WHY: a redirect to another site is a cross-site request, and the cookies
    that travel with it have to be judged against the site that redirected,
    not against the site the person started from.
    """
    navigate = method_body(main_code, "navigate_again")
    assert "initiator" in navigate, (
        "the navigation keeps no initiator for the request's context"
    )
    redirect = navigate[navigate.index("status_is_redirect(status)"):]
    redirect = redirect[: redirect.index("continue;")]
    assert "initiator" in redirect, (
        "a redirect does not hand the next hop its initiator"
    )
