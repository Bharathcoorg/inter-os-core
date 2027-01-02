#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Pins the RAPP manifest capability namespace against the kernel's own types.

WHY this parses the kernel instead of hardcoding a copy of the table: the bug
this exists to catch is two descriptions of the same namespace drifting apart.
The kernel's raw capability type space and the manifest id space were once
different tables, so a signed container could ask for a capability the kernel
had no way to name, and the kernel could mint an authority no container could
ask for. Closing that gap made the two tables one table, and a table that is
one table only stays one table if something checks it.

THE DECLARABLE SET IS NOT EVERY TYPE THE KERNEL KNOWS. A signed manifest may
declare ids 1..=32 plus 40, 41 and 42. Ids 33..=39 and 43 are deliberately
absent, because each of them is authority the kernel hands out itself -- per
audited built-in client, per a person's consent, or to nobody at all -- and a
manifest that could name one would be a second route to it. The reasons are
recorded per id in `EXCLUDED_CAPABILITY_IDS` below, and the three contracts
that refuse the entropy, trust and update grants are named there too.

WHAT IS CHECKED, and what each check is for:

  1. The kernel states one declarable set: the contiguous ladder ends at 32
     and the extension list holds 40, 41 and 42.
  2. Both package readers enforce exactly that set, from a bound that is
     visible in the source.
  3. Every declarable id is projected by the manifest-to-capability minter,
     and the minter reaches no capability type the kernel does not have.
  4. Every excluded id is refused by the parser, has no minter arm, and its
     capability type is one the kernel mints for itself.
  5. Every scoped SystemControl id (19..=23) names a consent permission, so a
     package that asks for the power object does not describe itself as
     harmless.
  6. The consent projection knows the whole declarable id space and names no
     id outside it.
  7. The platform-publisher gate names only declarable ids.
  8. The host ladder carries exactly the declarable set.

DELIBERATE SCOPE: the format documentation (`docs/RAPP_FORMAT.md`) and the
host tooling are owned outside the kernel, so this contract does not read
them for its truth -- it reads the kernel's own parser, minter and consent
projection, and the host ladder, and it holds them to the one declarable set
the kernel states. The kernel side is what the security depends on, and it is
pinned here.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import interos  # noqa: E402

KERNEL_CAPABILITY = ROOT / "kernel" / "src" / "capability" / "mod.rs"
KERNEL_CONSENT = ROOT / "kernel" / "src" / "capability" / "permission.rs"
KERNEL_MINTER = ROOT / "kernel" / "src" / "task" / "user.rs"
KERNEL_POLICY = ROOT / "kernel" / "src" / "package" / "dependency.rs"
KERNEL_RAPP = ROOT / "kernel" / "src" / "package" / "rapp.rs"

# The contiguous manifest capability ladder the kernel states.
EXPECTED_CONTIGUOUS_MAX = 32

# The manifest capability ids the kernel declares after the contiguous ladder.
EXPECTED_EXTENSION_IDS = (40, 41, 42)

# The ids a signed manifest may NOT declare, and why each one is excluded.
#
# WHY the reasons are recorded here rather than only in the kernel: a refusal
# nobody can explain is a refusal somebody eventually "fixes" by widening the
# ladder again. Each line below is the reason the kernel enforces.
EXCLUDED_CAPABILITY_IDS = {
    33: (
        "agent.task is consent-gated per tool at runtime by the consent broker; "
        "a manifest must not be a second route around a person's consent"
    ),
    34: (
        "voice.service is the microphone by proxy; ids 4/7/8 cannot buy "
        "microphone authority and neither can this"
    ),
    35: (
        "audio.capture is the microphone itself; ids 4/7/8 cannot buy "
        "microphone authority and neither can this"
    ),
    36: (
        "webview.bridge binds native callbacks into an untrusted script context"
    ),
    37: (
        "webview.service has no enforcement site at all"
    ),
    38: (
        "crypto.entropy is minted by the kernel per audited built-in app "
        "(tests/test_entropy_capability_contract.py pins that refusal)"
    ),
    39: (
        "tls.trust.read is minted by the kernel per audited built-in app "
        "(tests/test_tls_trust_contract.py pins that refusal)"
    ),
    43: (
        "ota.management is the update authority: the kernel mints it to the "
        "update service and no manifest may obtain it (the update service "
        "holds no application-facing grant)"
    ),
}

# The capability types no manifest may reach.
#
# WHY these and no others: manifest ids 7 and 8 are the microphone and
# location declarations the SDKs emit, and the minter converts them through
# the consent permission space rather than handing out unscoped process spawn
# and process kill authority. The rest are the excluded ids above: the kernel
# mints those itself, for an audited built-in client, for a consenting person,
# or for nobody.
NEVER_GRANTED_FROM_A_MANIFEST = frozenset({
    "ProcessSpawn",
    "ProcessKill",
    "AgentTask",
    "VoiceService",
    "AudioCapture",
    "WebViewBridge",
    "WebViewService",
    "CryptoEntropyRead",
    "TlsTrustRead",
    "OtaManagement",
    "ModelArtifactLifecycle",
    # id 45, above the whole ladder like 44: the kernel mints it to an audited
    # owner-channel consumer, and no built-in task holds it today (the mechanism
    # ships with the grant withheld; tests/test_tls_trust_contract.py pins the
    # absence and the capability-gated provisioning path).
    "TlsTrustProvision",
})

# Manifest ids whose grant is the scoped consent shape rather than the raw
# type of the same number.
CONSENT_SHAPE_IDS = (4, 7, 8)


def read(path):
    return path.read_text(encoding="utf-8")


def must(condition, message):
    if not condition:
        print(f"FAIL: {message}")
        sys.exit(1)


def kernel_raw_types():
    """CapabilityType variant -> raw id, from to_raw()."""
    text = read(KERNEL_CAPABILITY)
    start = text.index("pub const fn to_raw(self) -> u64")
    end = text.index("pub const fn from_raw", start)
    return {
        m.group(1): int(m.group(2))
        for m in re.finditer(r"CapabilityType::(\w+)\s*=>\s*(\d+)\s*,", text[start:end])
    }


def kernel_type_names():
    """CapabilityType variant -> canonical name, from as_str()."""
    text = read(KERNEL_CAPABILITY)
    start = text.index("pub const fn as_str(self)")
    end = text.index("pub fn from_name", start)
    return {
        m.group(1): m.group(2)
        for m in re.finditer(r'CapabilityType::(\w+)\s*=>\s*"([^"]+)"', text[start:end])
    }


def kernel_contiguous_bound():
    """The contiguous ladder's upper bound, from the kernel's own constant."""
    text = read(KERNEL_RAPP)
    match = re.search(
        r"pub const RAPP_CONTIGUOUS_CAPABILITY_ID_MAX:\s*u16\s*=\s*(\d+)\s*;", text
    )
    must(match is not None, "the kernel must state the contiguous manifest ladder bound")
    return int(match.group(1))


def kernel_extension_ids():
    """The ids the kernel declares after the contiguous ladder."""
    text = read(KERNEL_RAPP)
    match = re.search(
        r"pub const RAPP_EXTENSION_CAPABILITY_IDS:\s*\[\s*u16\s*;\s*\d+\s*\]\s*=\s*\[([^\]]*)\]",
        text,
    )
    must(match is not None, "the kernel must state the extension manifest ids as one list")
    return [int(token) for token in re.findall(r"\d+", match.group(1))]


def kernel_parser_bounds():
    """The (low, high) range each package reader bounds capability ids with.

    WHY the range is read out of the source and not out of a constant: the
    security contracts that refuse the entropy and TLS-trust grants read this
    very check, so the bound the parser enforces has to be visible where the
    parser enforces it.
    """
    text = read(KERNEL_RAPP)
    return [
        (int(m.group(1)), int(m.group(2)))
        for m in re.finditer(
            r"!\((\d+)\.\.=(\d+)\)\.contains\(&cap\)\s*&&\s*"
            r"!RAPP_EXTENSION_CAPABILITY_IDS\.contains\(&cap\)",
            text,
        )
    ]


def kernel_platform_gated_ids():
    """Ids that require a platform publisher, from requires_platform_publisher()."""
    text = read(KERNEL_RAPP)
    start = text.index("fn requires_platform_publisher")
    end = text.index("\n}", start)
    match = re.search(r"matches!\(id,\s*([^)]*)\)", text[start:end])
    must(match is not None, "the kernel must state the platform-publisher gate as one list")
    return {int(token) for token in re.findall(r"\d+", match.group(1))}


def kernel_manifest_arms():
    """manifest id -> (CapabilityType variant, rights expression, object expression).

    WHY the ids 4/7/8 are added from the consent space: the minter handles
    them through `sensitive_manifest_shape`, so they have no arm of their own
    to read, and reading the consent shape from the consent space is what the
    kernel actually does.
    """
    text = read(KERNEL_MINTER)
    start = text.index("fn capabilities_from_rapp_with_trust")
    end = text.index('_ => return Err("Unknown RAPP v2 capability")', start)
    body = text[start:end]
    arms = {}
    for m in re.finditer(
        r"^[ \t]*(\d+(?:[ \t]*\|[ \t]*\d+)*)[ \t]*=>[ \t]*\([ \t]*CapabilityType::(\w+)[ \t]*,"
        r"[ \t]*([^,\n]+?)[ \t]*,[ \t]*([^\n]+?)[ \t]*\)[ \t]*,[ \t]*$",
        body,
        re.M,
    ):
        for token in re.findall(r"\d+", m.group(1)):
            arms[int(token)] = (m.group(2), m.group(3).strip(), m.group(4).strip())
    for cid, shape in kernel_consent_shapes().items():
        arms[cid] = shape
    return arms


def kernel_consent_shapes():
    """manifest id -> (CapabilityType variant, rights set, object expression)."""
    minter = read(KERNEL_MINTER)
    start = minter.index("fn sensitive_manifest_shape")
    end = minter.index("permission.to_capability", start)
    permission_for = {
        int(m.group(1)): m.group(2)
        for m in re.finditer(r"^[ \t]*(\d+)[ \t]*=>[ \t]*SensitivePermission::(\w+)[ \t]*,", minter[start:end], re.M)
    }
    consent = read(KERNEL_CONSENT)
    shapes = {}
    for cid, variant in permission_for.items():
        match = re.search(
            r"Self::" + variant + r"\s*=>\s*\(\s*CapabilityType::(\w+)\s*,\s*([^,\n]+?)\s*,\s*([^\n,]+),",
            consent,
        )
        must(match is not None, f"the consent space must define a shape for {variant}")
        shapes[cid] = (match.group(1), match.group(2).strip(), match.group(3).strip())
    return shapes


def rights_set(expression):
    """The rights named by a Rust rights expression, as a set of names."""
    return set(re.findall(r"Rights::(\w+)", expression))


def kernel_policy_arms():
    """manifest id -> consent Permission variant, from from_rapp_capabilities()."""
    text = read(KERNEL_POLICY)
    start = text.index("pub fn from_rapp_capabilities")
    end = text.index("if let Some(p) = permission", start)
    body = text[start:end]
    named = {}
    covered = set()
    for m in re.finditer(r"([\d\s|]+)=>\s*Some\(Permission::(\w+)\)", body):
        for token in re.findall(r"\d+", m.group(1)):
            named[int(token)] = m.group(2)
            covered.add(int(token))
    for m in re.finditer(r"([\d\s|]+)=>\s*None", body):
        for token in re.findall(r"\d+", m.group(1)):
            covered.add(int(token))
    return named, covered


def main():
    # 1. The kernel states one declarable set.
    contiguous_max = kernel_contiguous_bound()
    must(
        contiguous_max == EXPECTED_CONTIGUOUS_MAX,
        f"the contiguous manifest ladder must end at {EXPECTED_CONTIGUOUS_MAX}, "
        f"not {contiguous_max}",
    )
    extension_ids = kernel_extension_ids()
    must(
        tuple(extension_ids) == EXPECTED_EXTENSION_IDS,
        f"the extension manifest ids must be {list(EXPECTED_EXTENSION_IDS)}, "
        f"not {extension_ids}",
    )
    declarable = set(range(1, contiguous_max + 1)) | set(extension_ids)
    excluded = set(EXCLUDED_CAPABILITY_IDS)
    must(
        not (declarable & excluded),
        f"the declarable set and the excluded set overlap on {sorted(declarable & excluded)}",
    )

    # 2. Both package readers enforce exactly that set, from a visible bound.
    bounds = kernel_parser_bounds()
    must(
        len(bounds) == 2,
        f"both package readers must bound capability ids, found {len(bounds)} bounds",
    )
    for low, high in bounds:
        must(
            (low, high) == (1, contiguous_max),
            f"a package reader bounds capability ids to {low}..={high}, "
            f"not 1..={contiguous_max}",
        )
    accepted = set(range(1, bounds[0][1] + 1)) | set(extension_ids)
    must(
        accepted == declarable,
        f"the ids the parser accepts {sorted(accepted)} differ from the declarable "
        f"set {sorted(declarable)}",
    )

    raw_types = kernel_raw_types()
    type_names = kernel_type_names()
    arms = kernel_manifest_arms()

    # 3. Every declarable id is projected by the minter, and the minter reaches
    #    no capability type the kernel does not have.
    must(
        set(arms) == declarable,
        f"the manifest projection must cover exactly the declarable ids; "
        f"missing {sorted(declarable - set(arms))}, "
        f"unexpected {sorted(set(arms) - declarable)}",
    )
    produced = {variant for variant, _rights, _obj in arms.values()}
    kernel_types = set(raw_types)
    unreachable = kernel_types - produced
    must(
        unreachable == set(NEVER_GRANTED_FROM_A_MANIFEST),
        "the manifest ABI must reach every capability type the kernel can represent "
        f"except {sorted(NEVER_GRANTED_FROM_A_MANIFEST)}; it does not reach "
        f"{sorted(unreachable)}",
    )
    must(
        not (produced - kernel_types),
        f"the manifest ABI names capability types the kernel does not have: "
        f"{sorted(produced - kernel_types)}",
    )
    for variant in NEVER_GRANTED_FROM_A_MANIFEST:
        must(
            variant not in produced,
            f"the manifest ABI must never grant {variant} authority",
        )

    # 4. Every excluded id is refused by the parser, has no minter arm, and its
    #    capability type is one the kernel mints for itself.
    for cid, reason in sorted(EXCLUDED_CAPABILITY_IDS.items()):
        must(
            cid not in declarable,
            f"id {cid} is excluded ({reason}) but the declarable set contains it",
        )
        must(
            cid not in arms,
            f"id {cid} is excluded ({reason}) but the manifest-to-capability minter "
            "still has an arm for it",
        )
        variant = raw_types_by_id(raw_types, cid)
        must(
            variant in NEVER_GRANTED_FROM_A_MANIFEST,
            f"id {cid} is excluded ({reason}) but its capability type {variant} is "
            "one a manifest could otherwise reach",
        )
        must(
            type_names[variant] in reason or variant in reason,
            f"the recorded reason for id {cid} does not name its capability "
            f"{variant} ({type_names[variant]})",
        )

    # 5. Every scoped SystemControl id names a consent permission.
    named, _covered = kernel_policy_arms()
    for cid in range(19, 24):
        must(
            cid in named,
            f"scoped SystemControl id {cid} must name a consent permission",
        )
    must(
        named.get(19) == "Power",
        f"id 19 must name the power permission, not {named.get(19)!r}",
    )

    # 6. The consent projection knows the whole declarable id space and names
    #    no id outside it.
    _named, covered = kernel_policy_arms()
    must(
        covered == declarable,
        f"the consent projection must cover exactly the declarable ids; "
        f"missing {sorted(declarable - covered)}, "
        f"unexpected {sorted(covered - declarable)}",
    )
    must(
        all(cid in declarable for cid in named),
        f"the consent projection names ids the kernel refuses: {sorted(set(named) - declarable)}",
    )

    # 7. The platform-publisher gate names only declarable ids, and the
    #    device-wide declarable id is among them.
    gated = kernel_platform_gated_ids()
    must(
        gated <= declarable,
        f"the platform-publisher gate names ids the kernel refuses: {sorted(gated - declarable)}",
    )
    must(
        41 in gated,
        "id 41 (package.install) writes the device-wide package registry and must "
        "be platform-publisher-gated",
    )
    for cid in excluded:
        must(
            cid not in gated,
            f"id {cid} is not declarable, so the platform-publisher gate must not "
            "carry it",
        )

    # 8. The host ladder carries exactly the declarable set.
    ladder = interos.RAPP_CAPABILITY_IDS
    ladder_ids = set(ladder.values())
    must(
        ladder_ids == declarable,
        f"the host ladder names {sorted(ladder_ids)}, which is not the declarable "
        f"set {sorted(declarable)}; missing {sorted(declarable - ladder_ids)}, "
        f"unexpected {sorted(ladder_ids - declarable)}",
    )

    print(
        "Capability namespace contract: PASS "
        f"({len(declarable)} declarable manifest ids, {len(excluded)} refused ids, "
        f"{len(kernel_types)} kernel capability types, "
        f"{len(gated)} platform-publisher-gated)"
    )


def raw_types_by_id(raw_types, capability_id):
    """The capability type that owns a raw id."""
    for variant, raw in raw_types.items():
        if raw == capability_id:
            return variant
    return f"no capability type (raw id {capability_id})"


if __name__ == "__main__":
    main()
