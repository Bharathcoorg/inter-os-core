#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Android Manifest Application-Component Contract Tests.

WHAT THIS FILE IS FOR:
Pins the platform property that an APK declares more than activities:
1. The manifest model has a declaration for a service, a broadcast receiver
   and a content provider, each shaped like the activity model already is.
2. The parser populates those declarations from the application children a
   manifest carries, and refuses a duplicate component name.
3. The export default is the one the activity model already applies: a
   component with an intent filter is exported unless it says otherwise, a
   component without a filter is not exported unless it says otherwise.
4. The parsed APK package carries the declarations, and the ACR manager
   exposes a way to ask what an APK declares.
5. Every detector here is shown to fail on a source with the fault it
   exists to catch injected into it -- a contract that cannot fail is a
   comment.

WHY this is a source-level contract: the platform's own unit tests prove
what the parser does with a manifest, and this file proves that the
platform keeps the shape that makes those answers possible. A manifest
model that quietly dropped the service, receiver and provider declarations
would still pass every test about activities.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

MANIFEST_SOURCE = "crates/interos-android-format/src/manifest.rs"
APK_SOURCE = "crates/interos-android-format/src/apk.rs"
MANAGER_SOURCE = "crates/interos-acr/src/manager.rs"

# WHY the rule is written out once here: the export default is the one
# property a caller reads a component's exported state by, and a contract
# that only says "there is an exported field" would pass on a model whose
# default was wrong.
FILTERED_EXPORT_RULE = "unwrap_or_else(|| !self.intent_filters.is_empty())"
PROVIDER_EXPORT_RULE = "unwrap_or(false)"

# WHY each kind is listed with its fields: a declaration that lost its
# permission or its authorities would still be a declaration, and the
# platform would answer a narrower question than the manifest asks.
COMPONENT_FIELDS = {
    "ServiceDeclaration": [
        "pub name: String",
        "pub class_name: String",
        "pub exported: Option<bool>",
        "pub enabled: Option<bool>",
        "pub permission: Option<String>",
        "pub intent_filters: Vec<IntentFilter>",
    ],
    "ReceiverDeclaration": [
        "pub name: String",
        "pub class_name: String",
        "pub exported: Option<bool>",
        "pub enabled: Option<bool>",
        "pub permission: Option<String>",
        "pub intent_filters: Vec<IntentFilter>",
    ],
    "ProviderDeclaration": [
        "pub name: String",
        "pub class_name: String",
        "pub exported: Option<bool>",
        "pub enabled: Option<bool>",
        "pub read_permission: Option<String>",
        "pub write_permission: Option<String>",
        "pub authorities: Vec<String>",
    ],
}


def read_source(rel_path: str) -> str:
    return (ROOT / rel_path).read_text(encoding="utf-8")


def struct_body(source: str, name: str) -> str:
    """The body of one `pub struct` in a Rust source."""
    match = re.search(rf"pub struct {name} \{{(.*?)\n\}}", source, re.S)
    return match.group(1) if match else ""


def impl_body(source: str, name: str) -> str:
    """The body of one `impl` block in a Rust source."""
    match = re.search(rf"impl {name} \{{(.*?)\n\}}", source, re.S)
    return match.group(1) if match else ""


def section(source: str, start: str, end: str) -> str:
    """The part of a source between two markers."""
    first = source.find(start)
    if first < 0:
        return ""
    last = source.find(end, first + len(start))
    return source[first:last] if last > 0 else source[first:]


def arm_body(body: str, tag: str) -> str:
    """The arm of the application-children loop that handles one tag."""
    marker = f'"{tag}" =>'
    start = body.find(marker)
    if start < 0:
        return ""
    rest = body[start + len(marker) :]
    # WHY the next arm's arrow: the arms are the only place a `=>` appears in
    # that loop, so the next one ends the arm whatever the indentation is.
    end = rest.find("=>")
    return rest if end < 0 else rest[:end]


def replace_after(source: str, marker: str, old: str, new: str) -> str:
    """Replace the first occurrence of `old` that follows `marker`."""
    start = source.find(marker)
    if start < 0:
        return source
    head = source[:start]
    tail = source[start:].replace(old, new, 1)
    return head + tail


def model_faults(source: str) -> list[str]:
    """The manifest model must carry a declaration for every component kind."""
    faults: list[str] = []
    for name, fields in COMPONENT_FIELDS.items():
        body = struct_body(source, name)
        if not body:
            faults.append(f"the manifest model has no {name}")
            continue
        for field in fields:
            if field not in body:
                faults.append(f"{name} does not carry {field}")
    manifest_body = struct_body(source, "AndroidManifest")
    for field in (
        "pub services: Vec<ServiceDeclaration>",
        "pub receivers: Vec<ReceiverDeclaration>",
        "pub providers: Vec<ProviderDeclaration>",
    ):
        if field not in manifest_body:
            faults.append(f"AndroidManifest does not carry {field}")
    return faults


def parse_faults(source: str) -> list[str]:
    """The parser must read the component declarations a manifest carries."""
    body = section(source, "pub fn from_axml_document", "pub fn launcher_activity")
    faults: list[str] = []
    for tag, list_name in (
        ("activity", "activities"),
        ("service", "services"),
        ("receiver", "receivers"),
        ("provider", "providers"),
    ):
        arm = arm_body(body, tag)
        if not arm:
            faults.append(f"the parser does not read a <{tag}> declaration")
            continue
        if f"manifest.{list_name}.push(" not in arm:
            faults.append(f"the parser does not populate the declared {list_name}")
        if "ManifestParseError::DuplicateComponent" not in arm:
            faults.append(f"the parser does not refuse a duplicate {tag}")
    return faults


def export_rule_faults(source: str) -> list[str]:
    """The export default must be the one the activity model already applies."""
    faults: list[str] = []
    activity = impl_body(source, "ActivityDeclaration")
    if FILTERED_EXPORT_RULE not in activity:
        faults.append("the activity model no longer applies the export default")
    for name in ("ServiceDeclaration", "ReceiverDeclaration"):
        body = impl_body(source, name)
        if not body:
            faults.append(f"the manifest model has no {name}")
            continue
        if FILTERED_EXPORT_RULE not in body:
            faults.append(f"{name} does not apply the export default")
    provider = impl_body(source, "ProviderDeclaration")
    if not provider:
        faults.append("the manifest model has no ProviderDeclaration")
    elif PROVIDER_EXPORT_RULE not in provider:
        faults.append("ProviderDeclaration does not apply the export default")
    return faults


def apk_carry_faults(source: str) -> list[str]:
    """The parsed package must carry what its own manifest declares."""
    faults: list[str] = []
    if "pub fn declared_components(&self) -> DeclaredComponents" not in source:
        faults.append("the APK package does not expose the declared components")
    if "self.manifest.declared_components()" not in source:
        faults.append("the APK package does not carry the components its manifest declares")
    return faults


def library_api_faults(source: str) -> list[str]:
    """The ACR manager must expose a way to ask what an APK declares."""
    faults: list[str] = []
    if (
        "pub fn report_declared_components(apk_bytes: &[u8]) -> Result<DeclaredComponents, AcrError>"
        not in source
    ):
        faults.append("the manager does not report the declared components")
    if "pub fn find_declared_component(" not in source:
        faults.append("the manager does not find a declared component by class name")
    if "pub fn report_package_components(apk: &ApkPackage) -> DeclaredComponents" not in source:
        faults.append("the manager does not report the components of a parsed package")
    return faults


def test_the_manifest_model_declares_every_component_kind() -> None:
    """A service, a receiver and a provider are declared in the model.

    WHY this matters: the application-children loop used to read activities
    and nothing else, so an application that declared a service was parsed
    as if it had declared none.
    """
    faults = model_faults(read_source(MANIFEST_SOURCE))
    assert not faults, f"the manifest model does not carry the component declarations: {faults}"


def test_the_parser_populates_the_declared_components() -> None:
    """The parser reads each component kind and refuses a duplicate name.

    WHY the duplicate matters: two declarations of one class name make
    "what does this application declare?" unanswerable, and the activity
    parser already refuses that case.
    """
    faults = parse_faults(read_source(MANIFEST_SOURCE))
    assert not faults, f"the parser does not populate the declared components: {faults}"


def test_the_export_default_rule_is_the_documented_one() -> None:
    """A component with a filter is exported; one without is not.

    WHY the activity model is checked too: the point is one rule for every
    component kind, so the rule the activity model applies is the rule the
    new kinds have to apply.
    """
    faults = export_rule_faults(read_source(MANIFEST_SOURCE))
    assert not faults, f"the export default is not the documented one: {faults}"


def test_the_apk_package_carries_the_declared_components() -> None:
    """The parsed package carries what its manifest declares.

    WHY this matters: the package is what a caller holds, and a package
    that kept only the declared activities would make the question
    unanswerable.
    """
    faults = apk_carry_faults(read_source(APK_SOURCE))
    assert not faults, f"the APK package does not carry the declared components: {faults}"


def test_the_library_exposes_a_way_to_ask() -> None:
    """The ACR manager can report what an APK declares.

    WHY this matters: the platform has to be able to answer the question,
    and a model nobody can query answers it for no one.
    """
    faults = library_api_faults(read_source(MANAGER_SOURCE))
    assert not faults, f"the library does not expose the declared components: {faults}"


def test_the_contract_can_fail() -> None:
    """A contract that cannot fail is a comment.

    Every detector is run here against the repository's own source with the
    fault it exists to catch injected into it, and the detector has to catch
    it. The same detectors are then run over the source as it stands, and
    none of them may fire.
    """
    manifest = read_source(MANIFEST_SOURCE)
    apk = read_source(APK_SOURCE)
    manager = read_source(MANAGER_SOURCE)

    assert not model_faults(manifest), "the model detector fires on the repository's own source"
    assert not parse_faults(manifest), "the parse detector fires on the repository's own source"
    assert not export_rule_faults(manifest), (
        "the export-rule detector fires on the repository's own source"
    )
    assert not apk_carry_faults(apk), "the APK detector fires on the repository's own source"
    assert not library_api_faults(manager), (
        "the library detector fires on the repository's own source"
    )

    # The model loses one component kind.
    without_service = manifest.replace(
        "pub struct ServiceDeclaration {", "pub struct WithdrawnService {", 1
    )
    assert model_faults(without_service), (
        "the model detector does not catch a missing service declaration"
    )

    # The model keeps the kind but drops the field that names its authority.
    without_authorities = manifest.replace(
        "pub authorities: Vec<String>,", "", 1
    )
    assert model_faults(without_authorities), (
        "the model detector does not catch a provider that lost its authorities"
    )

    # The parser stops reading one kind of component.
    without_service_arm = manifest.replace('"service" => {', '"services" => {', 1)
    assert parse_faults(without_service_arm), (
        "the parse detector does not catch a parser that ignores a service declaration"
    )

    # The parser stops refusing a duplicate component name.
    duplicate_arms = replace_after(
        manifest,
        '"service" => {',
        "return Err(ManifestParseError::DuplicateComponent);",
        "continue;",
    )
    assert parse_faults(duplicate_arms), (
        "the parse detector does not catch a parser that accepts a duplicate component"
    )

    # A service becomes exported whether or not it says so.
    always_exported_service = replace_after(
        manifest,
        "impl ServiceDeclaration {",
        FILTERED_EXPORT_RULE,
        "unwrap_or_else(|| true)",
    )
    assert export_rule_faults(always_exported_service), (
        "the export-rule detector does not catch a service that is always exported"
    )

    # A provider that always answers for its authority.
    always_exported_provider = replace_after(
        manifest,
        "impl ProviderDeclaration {",
        PROVIDER_EXPORT_RULE,
        "unwrap_or(true)",
    )
    assert export_rule_faults(always_exported_provider), (
        "the export-rule detector does not catch a provider that is always exported"
    )

    # The package stops carrying what its manifest declares.
    package_without_components = apk.replace(
        "pub fn declared_components(&self) -> DeclaredComponents",
        "pub fn components(&self) -> DeclaredComponents",
        1,
    )
    assert apk_carry_faults(package_without_components), (
        "the APK detector does not catch a package that drops the declared components"
    )

    # The manager stops answering the question.
    manager_without_report = manager.replace(
        "pub fn report_declared_components(", "pub fn report_components(", 1
    )
    assert library_api_faults(manager_without_report), (
        "the library detector does not catch a manager that cannot report the components"
    )

    manager_without_lookup = manager.replace(
        "pub fn find_declared_component(", "pub fn find_component(", 1
    )
    assert library_api_faults(manager_without_lookup), (
        "the library detector does not catch a manager that cannot find a component"
    )
