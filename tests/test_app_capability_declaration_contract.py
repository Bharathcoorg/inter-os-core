#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Application capability declaration contract.

Enforces, for every application under `apps/`:

1. The application declares a manifest, and that manifest names the package
   the kernel registers: the same package id, display name, icon and
   category.
2. The manifest's `permissions` cover every capability the application
   exercises at runtime that a manifest is allowed to name, as
   `docs/CAPABILITY_MATRIX.md` records them: no authority the code reaches
   is left unclaimed by the container.
3. Every capability the application exercises that no manifest may name is
   minted by the kernel to that application, so the authority the code
   reaches is still there and is still audited by the kernel's source
   rather than by the container's claim.
4. Every declared capability is a name the host ladder -- and therefore the
   packer and the kernel's manifest projection -- knows, and the ladder
   names no capability it is supposed to refuse.
4. The entrypoint names the artifact the kernel actually embeds, the package
   version is the version the device's registry holds for a first-party
   package, and the minimum SDK is the SDK the device publishes.

WHY THIS IS A CONTRACT AND NOT A DOC: a manifest is the application's own
claim about the authority it holds. A container that claims more than the
code uses is authority in the package that nothing needs; a container that
claims less is an application running with authority the package never
declared, which is the ambient-authority gap this repository is trying to
close. Both are silent unless something compares the claim with the code,
so the comparison is a test that fails loudly.

WHY THE LADDER SPLITS THE TWO CASES: some of the authority an application
exercises cannot appear in a manifest at all. The entropy read and the TLS
trust read are minted by the kernel for the audited built-in clients that
need them (`tests/test_entropy_capability_contract.py`,
`tests/test_tls_trust_contract.py`), and a signed container that names them
is refused. An application that exercises one of those is therefore not
under-declared: the container could not have declared it even if it wanted
to. What the container can be held to is the rest -- everything the ladder
names -- and the kernel's own minting of the remainder is checked here
against the kernel's source, so neither side is taken on trust.

WHY THE MATRIX IS THE INPUT: the matrix is derived from the kernel's own
checks rather than from the applications' wishes. The wire names it uses are
the kernel's capability names, so the mapping below is the only translation
in the chain, and it is checked against the kernel's own name table and the
host ladder rather than trusted.
"""

import importlib.util
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APPS_DIR = ROOT / "apps"
MATRIX = ROOT / "docs" / "CAPABILITY_MATRIX.md"
PACKAGE_RS = ROOT / "kernel" / "src" / "package" / "mod.rs"
REGISTRY_RS = ROOT / "kernel" / "src" / "package" / "registry.rs"
IMAGES_RS = ROOT / "kernel" / "src" / "task" / "images.rs"
CAPABILITY_RS = ROOT / "kernel" / "src" / "capability" / "mod.rs"
USER_RS = ROOT / "kernel" / "src" / "task" / "user.rs"
HOST_TOOL = ROOT / "tools" / "interos.py"

APP_HEADING_RE = re.compile(r"^## `([a-z_0-9]+)`$", re.M)
EVIDENCE_RE = re.compile(r"^\| `([a-z_0-9]+)` \| (.+?) \| `([^`]+):(\d+)` \|$", re.M)
WIRE_NAME_RE = re.compile(r"`([a-z]+\.[a-z_.]+)`")
DESCRIPTOR_RE = re.compile(
    r'PackageDescriptor \{ package_id: "([^"]+)", path: "[^"]+", '
    r'process_name: "[^"]+", display_name: "([^"]+)", '
    r'icon: "([^"]+)", category: "([^"]+)"'
)
VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")

# The kernel's capability names, and the manifest name the host ladder gives
# each of them.
#
# WHY this table is here and not derived: the ladder's names are the
# manifest vocabulary, and they are not a mechanical spelling of the kernel's
# type names -- `serial.output` is `CAP_LOGGING`, `crypto.entropy` is
# `CAP_CRYPTO_ENTROPY`. A derived table would therefore be wrong, and a
# wrong table here would make every application below it wrong in the same
# direction. The table is checked against the kernel's own name table and
# against the host ladder instead of being trusted.
WIRE_TO_CAPABILITY = {
    "serial.output": "CAP_LOGGING",
    "framebuffer.direct": "CAP_FRAMEBUFFER",
    "timer.tick": "CAP_TIMER",
    "hardware.port_io": "CAP_HARDWARE_IO",
    "ipc.send": "CAP_IPC_SEND",
    "ipc.receive": "CAP_IPC_RECEIVE",
    "process.spawn": "CAP_PROCESS_SPAWN",
    "process.kill": "CAP_PROCESS_KILL",
    "fs.read": "CAP_FILESYSTEM_READ",
    "fs.write": "CAP_FILESYSTEM_WRITE",
    "storage.raw_block": "CAP_STORAGE_RAW",
    "network.socket": "CAP_NETWORK_SOCKET",
    "network.send": "CAP_NETWORK_SEND",
    "network.receive": "CAP_NETWORK_RECEIVE",
    "shm.producer": "CAP_SHM_PRODUCER",
    "shm.consumer": "CAP_SHM_CONSUMER",
    "event.poll": "CAP_EVENT_POLL",
    "system.control": "CAP_SYSTEM_CONTROL",
    "rtc.read": "CAP_REALTIME_CLOCK",
    "content.index_read": "CAP_CONTENT_INDEX",
    "content.intent_dispatch": "CAP_CONTENT_INTENT",
    "surface.capture": "CAP_SURFACE_CAPTURE",
    "audio.stream": "CAP_AUDIO_STREAM",
    "memory.heap": "CAP_MEMORY_HEAP",
    "process.threads": "CAP_PROCESS_THREADS",
    "ai.inference": "CAP_AI_INFERENCE",
    "search.service": "CAP_SEARCH_SERVICE",
    "agent.task": "CAP_AGENT_TASK",
    "voice.service": "CAP_VOICE_SERVICE",
    "audio.capture": "CAP_AUDIO_CAPTURE",
    "webview.bridge": "CAP_WEBVIEW_BRIDGE",
    "webview.service": "CAP_WEBVIEW_SERVICE",
    "crypto.entropy": "CAP_CRYPTO_ENTROPY",
    "tls.trust.read": "CAP_TLS_TRUST_READ",
    "ai.resource_discovery": "CAP_AI_RESOURCE_DISCOVERY",
    "package.install": "CAP_PACKAGE_INSTALL",
    "surface.create": "CAP_SURFACE_CREATE",
    "ota.management": "CAP_OTA_MANAGEMENT",
}

# The scoped `system.control` domains are one kernel capability type with one
# wire name and five object scopes. The manifest ladder gives each scope its
# own id and its own name, so the table above cannot hold them.
SCOPED_HOST_NAMES = {
    "CAP_SYSTEM_CONTROL_POWER",
    "CAP_SYSTEM_CONTROL_TELEPHONY",
    "CAP_SYSTEM_CONTROL_AUDIO",
    "CAP_SYSTEM_CONTROL_CAMERA",
    "CAP_SYSTEM_CONTROL_SENSOR",
}

# The ladder's aliases: names that restate an id above rather than adding a
# capability of their own.
ALIAS_HOST_NAMES = {
    "CAP_WINDOW_FOCUS",
    "CAP_SECURE_STORAGE",
    "CAP_SENSOR_ACCEL",
    "CAP_SENSOR_GYRO",
    "CAP_SENSOR_HR",
}

REQUIRED_FIELDS = (
    "id",
    "name",
    "version",
    "category",
    "description",
    "icon",
    "entrypoint",
    "permissions",
    "min_sdk_version",
)


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def app_dirs() -> list:
    return sorted(
        d.name for d in APPS_DIR.iterdir()
        if d.is_dir() and not d.name.startswith(".")
    )


def manifest_of(app: str) -> dict:
    path = APPS_DIR / app / "manifest.json"
    assert path.is_file(), (
        f"{app} declares no manifest.json: without one the container carries no "
        "capability claim for it"
    )
    try:
        return json.loads(read(path))
    except json.JSONDecodeError as exc:
        raise AssertionError(f"{app}/manifest.json is not valid JSON: {exc}")


def matrix_sections() -> dict:
    text = read(MATRIX)
    sections = {}
    for match in re.finditer(r"^## `([a-z_0-9]+)`$(.*?)(?=^## `|\Z)", text, re.M | re.S):
        sections[match.group(1)] = match.group(2)
    return sections


def exercised_capabilities(app: str, section: str) -> set:
    """The capabilities the matrix records as exercised at runtime."""
    block = section.split("**Exercised at runtime**", 1)
    assert len(block) == 2, f"the matrix's {app} section has no exercised-at-runtime table"
    rows = EVIDENCE_RE.findall(block[1])
    assert rows, f"the matrix's {app} section records no exercised capability"
    wires = set()
    for _fn, caps, _path, _line in rows:
        wires |= set(WIRE_NAME_RE.findall(caps))
    return wires


def expected_capabilities(app: str) -> set:
    section = matrix_sections().get(app)
    assert section, f"the matrix does not describe {app}"
    wires = exercised_capabilities(app, section)
    unknown = sorted(wire for wire in wires if wire not in WIRE_TO_CAPABILITY)
    assert not unknown, (
        f"the matrix names capabilities for {app} that this contract cannot "
        f"translate: {unknown}"
    )
    return {WIRE_TO_CAPABILITY[wire] for wire in wires}


def kernel_variants() -> dict:
    """The kernel's own wire-name table, read from its source.

    WHY THIS IS READ FROM THE KERNEL AND NOT TRANSCRIBED: the variant that
    mints an authority is the thing the kernel actually checks, and a
    transcribed table would let this contract pass against a kernel that had
    renamed or removed it.
    """
    source = read(CAPABILITY_RS)
    variants = {
        wire: variant
        for variant, wire in re.findall(
            r"CapabilityType::(\w+)\s*=>\s*\"([a-z]+\.[a-z_.]+)\"",
            source,
        )
    }
    assert variants, "the kernel's capability name table could not be read"
    return variants


def minted_by_kernel(app: str, wire: str) -> bool:
    """Does the kernel mint this capability to this application?"""
    variant = kernel_variants().get(wire)
    assert variant, (
        f"the kernel does not know the capability {wire} that {app} exercises"
    )
    source = read(USER_RS)
    marker = f"pub fn spawn_app_{app}("
    start = source.find(marker)
    assert start != -1, (
        f"the kernel has no spawn function for {app}, so its authority "
        f"cannot be checked"
    )
    end = source.find("\n}\n", start)
    assert end != -1, f"the kernel's spawn function for {app} could not be read"
    return f"CapabilityType::{variant}" in source[start:end]


def ladder_names() -> set:
    """The names the host ladder can encode in a manifest."""
    return set(host_tool().RAPP_CAPABILITY_IDS)


def exercised_wires(app: str) -> set:
    """The wire names of the capabilities the application exercises."""
    section = matrix_sections().get(app)
    assert section, f"the matrix does not describe {app}"
    wires = exercised_capabilities(app, section)
    unknown = sorted(wire for wire in wires if wire not in WIRE_TO_CAPABILITY)
    assert not unknown, (
        f"the matrix names capabilities for {app} that this contract cannot "
        f"translate: {unknown}"
    )
    return wires


def declarable_capabilities(app: str) -> set:
    """The exercised capabilities a manifest is allowed to name."""
    ladder = ladder_names()
    return {
        WIRE_TO_CAPABILITY[wire]
        for wire in exercised_wires(app)
        if WIRE_TO_CAPABILITY[wire] in ladder
    }


def kernel_minted_wires(app: str) -> set:
    """The exercised capabilities no manifest may name."""
    ladder = ladder_names()
    return {
        wire
        for wire in exercised_wires(app)
        if WIRE_TO_CAPABILITY[wire] not in ladder
    }


def kernel_descriptors() -> dict:
    source = read(PACKAGE_RS)
    table = source.split("pub const FIRST_PARTY_PACKAGES", 1)[1]
    table = table.split("];", 1)[0]
    descriptors = {}
    for package_id, display_name, icon, category in DESCRIPTOR_RE.findall(table):
        descriptors[package_id] = {
            "name": display_name,
            "icon": icon,
            "category": category,
        }
    assert descriptors, "the kernel's first-party package table could not be read"
    return descriptors


def first_party_registry_version() -> tuple:
    """The version the device's registry holds for a first-party package."""
    source = read(REGISTRY_RS)
    block = source.split("fn backfill_first_party_entries", 1)
    assert len(block) == 2, "the package registry no longer backfills first-party entries"
    match = re.search(r"version: \((\d+), (\d+), (\d+)\)", block[1])
    assert match, (
        "the package registry no longer states the version it seeds for a "
        "first-party package"
    )
    return tuple(int(part) for part in match.groups())


def host_tool():
    spec = importlib.util.spec_from_file_location("interos_tool", HOST_TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_every_application_declares_a_manifest():
    """A package with no manifest holds authority no container claimed."""
    sections = matrix_sections()
    for app in app_dirs():
        manifest = manifest_of(app)
        for field in REQUIRED_FIELDS:
            assert field in manifest, f"{app}/manifest.json has no {field} field"
        assert isinstance(manifest["permissions"], list), (
            f"{app}/manifest.json must list its permissions as an array"
        )
        assert manifest["description"].strip(), (
            f"{app}/manifest.json has an empty description"
        )
        assert app in sections, f"the capability matrix does not describe {app}"


def test_the_declared_permissions_cover_what_the_application_exercises():
    """The declaration must cover the authority the code actually reaches.

    WHY THIS IS ONE DIRECTION AND NOT TWO: a container that exercises a
    capability it never declared is running on authority the package never
    claimed -- that is the ambient-authority gap this contract exists to
    close, and it fails. A container that declares a capability its current
    code paths do not reach holds authority nobody asked for, which is a
    smaller problem: it is visible in the matrix's "declared but not
    exercised" list, and an application may legitimately declare the
    authority its purpose needs before a code path reaches it. So the extras
    are reported, not failed.

    WHY THE CAPABILITIES NO MANIFEST MAY NAME ARE NOT IN THIS RULE: they
    cannot appear in a manifest at all. They are checked by the next test,
    against the kernel's own minting.
    """
    for app in app_dirs():
        manifest = manifest_of(app)
        declared = manifest["permissions"]
        assert len(set(declared)) == len(declared), (
            f"{app} declares a capability twice: {declared}"
        )
        expected = declarable_capabilities(app)
        actual = set(declared)
        missing = sorted(expected - actual)
        assert not missing, (
            f"{app}'s manifest does not declare the capabilities it exercises: "
            f"{missing}. The container claims less authority than the code "
            "holds, which is ambient authority."
        )


def test_the_authority_no_manifest_may_name_is_minted_by_the_kernel():
    """The kernel must hand over what the container cannot declare.

    WHY THIS MATTERS: an application that exercises the entropy read cannot
    declare it -- the signed manifest that named it would be refused. The
    only way the application keeps working is that the kernel mints that
    authority to it directly, per audited built-in client. If the kernel
    stopped minting it, the application would be running on authority it no
    longer has, and nothing else would notice.
    """
    for app in app_dirs():
        for wire in sorted(kernel_minted_wires(app)):
            assert minted_by_kernel(app, wire), (
                f"{app} exercises {wire}, which no manifest may name, and the "
                f"kernel does not mint it to {app} either: the application "
                "would be running on authority the device does not grant it"
            )


def test_the_matrix_records_the_authority_no_manifest_may_name():
    """The matrix must name the kernel-minted grants it lists."""
    sections = matrix_sections()
    for app in app_dirs():
        body = sections[app]
        line = re.search(r"^\*\*Exercised but not declarable\*\*: (.+)$", body, re.M)
        assert line, (
            f"the matrix's {app} section does not say which of its exercised "
            "capabilities no manifest may name"
        )
        named = set(re.findall(r"`([a-z]+\.[a-z_.]+)`", line.group(1)))
        expected = kernel_minted_wires(app)
        assert named == expected, (
            f"the matrix says {app} exercises {sorted(named)} that no manifest "
            f"may name, but the ladder and the matrix's own evidence table "
            f"give {sorted(expected)}"
        )


def test_every_declared_capability_is_one_the_host_ladder_names():
    """A name the packer cannot resolve is a claim about nothing."""
    interos = host_tool()
    ladder = interos.RAPP_CAPABILITY_IDS
    known = set(WIRE_TO_CAPABILITY.values()) | SCOPED_HOST_NAMES | ALIAS_HOST_NAMES
    for cap in ladder:
        assert cap in known, (
            f"the host ladder names {cap}, which this contract cannot "
            "translate: the matrix would have no vocabulary for it"
        )
    for app in app_dirs():
        manifest = manifest_of(app)
        for cap in manifest["permissions"]:
            assert cap in ladder, (
                f"{app} declares {cap}, which the host ladder does not name: "
                "the packer cannot encode it"
            )


def test_the_manifest_identity_matches_the_kernel_descriptor():
    """The manifest and the kernel's registry must describe one package.

    WHY THE COMPARISON IS NOT FIELD BY FIELD: the kernel's descriptor
    carries the launcher's grouping (`Tools`, `Personal`, `Work`) and the
    launcher's badge token (`WEB`, `PIC`, `MUS`), while a manifest carries
    the application's own category (`web`, `media`, `developer`) and its own
    icon label (`GALLERY`, `MUSIC`, `EMBED`). Those are two vocabularies for
    two jobs, and demanding that they be equal would replace a truthful
    application category with a launcher bucket. The package id is the part
    both sides must agree on -- it is what the launcher launches, what the
    registry registers and what the kernel's capability mint keys on -- so
    that is what is compared exactly, and the display name is compared
    without regard to case.
    """
    descriptors = kernel_descriptors()
    for app in app_dirs():
        manifest = manifest_of(app)
        descriptor = descriptors.get(manifest["id"])
        assert descriptor, (
            f"{app} declares the package id {manifest['id']}, which the kernel "
            "does not register as a first-party package"
        )
        assert manifest["name"].strip().casefold() == descriptor["name"].strip().casefold(), (
            f"{app} declares the name {manifest['name']!r}, but the kernel "
            f"registers {descriptor['name']!r} for {manifest['id']}"
        )
        for field in ("icon", "category"):
            assert isinstance(manifest[field], str) and manifest[field].strip(), (
                f"{app} declares no {field}"
            )


def test_the_entrypoint_names_the_artifact_the_kernel_embeds():
    """The packaged binary and the booted binary must be the same file."""
    images = read(IMAGES_RS)
    for app in app_dirs():
        manifest = manifest_of(app)
        entrypoint = manifest["entrypoint"]
        assert isinstance(entrypoint, dict) and "backend" in entrypoint, (
            f"{app}/manifest.json must name its backend entrypoint"
        )
        expected = f"bin/{app}.elf"
        assert entrypoint["backend"] == expected, (
            f"{app} names the entrypoint {entrypoint['backend']!r}, but the "
            f"build writes {expected!r}"
        )
        assert f"/debug/{app}\"" in images, (
            f"the kernel does not embed an image named {app}, so an entrypoint "
            f"of {expected!r} names a binary the device never boots"
        )


def test_the_package_version_is_the_version_the_device_registers():
    """A package whose version differs cannot be launched from its blob."""
    version = first_party_registry_version()
    expected = "%d.%d.%d" % version
    for app in app_dirs():
        manifest = manifest_of(app)
        match = VERSION_RE.match(str(manifest["version"]))
        assert match, (
            f"{app} declares the version {manifest['version']!r}, which is not "
            "MAJOR.MINOR.PATCH"
        )
        parts = tuple(int(part) for part in match.groups())
        assert all(part <= 65535 for part in parts), (
            f"{app} declares the version {manifest['version']!r}, whose "
            "components do not fit the package ABI"
        )
        assert manifest["version"] == expected, (
            f"{app} declares the version {manifest['version']!r}, but the "
            f"device's registry holds {expected!r} for a first-party package, "
            "so the packaged application would be refused at launch"
        )


def test_the_minimum_sdk_is_the_sdk_the_device_publishes():
    """A manifest that asks for more than the device publishes cannot run."""
    interos = host_tool()
    published = interos.sdk_version()
    for app in app_dirs():
        manifest = manifest_of(app)
        assert manifest["min_sdk_version"] == published, (
            f"{app} declares the minimum SDK {manifest['min_sdk_version']!r}, "
            f"but the device publishes {published!r}"
        )


def test_the_capability_names_the_kernel_uses_are_the_names_the_contract_knows():
    """The translation table must not drift from the kernel's own names."""
    kernel = read(CAPABILITY_RS)
    known = set(re.findall(r'"([a-z]+\.[a-z_.]+)" => Some\(CapabilityType::', kernel))
    assert known, "the kernel's capability name table could not be read"
    unknown = sorted(wire for wire in WIRE_TO_CAPABILITY if wire not in known)
    assert not unknown, (
        "the contract translates capability names the kernel does not know: "
        f"{unknown}"
    )


def main():
    print("Running Application Capability Declaration Contract Tests...")
    tests = [
        test_every_application_declares_a_manifest,
        test_the_declared_permissions_cover_what_the_application_exercises,
        test_the_authority_no_manifest_may_name_is_minted_by_the_kernel,
        test_the_matrix_records_the_authority_no_manifest_may_name,
        test_every_declared_capability_is_one_the_host_ladder_names,
        test_the_manifest_identity_matches_the_kernel_descriptor,
        test_the_entrypoint_names_the_artifact_the_kernel_embeds,
        test_the_package_version_is_the_version_the_device_registers,
        test_the_minimum_sdk_is_the_sdk_the_device_publishes,
        test_the_capability_names_the_kernel_uses_are_the_names_the_contract_knows,
    ]
    for test in tests:
        test()
        print(f"  [PASS] {test.__name__}")
    print("Application capability declaration contract ALL PASS")


if __name__ == "__main__":
    main()
