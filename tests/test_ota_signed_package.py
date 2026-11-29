# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Adversarial contract for the signed update package.

An update slot that holds a bare image is a slot that anything with write
access to the media can replace. The package is what closes that door: it
names the publisher, it carries their signature over the fields that decide
what the image is, and the device checks that signature against a root the
owner installed.

The failure mode of this subsystem is the same silent one the durable A/B
store has. A package whose signature does not cover the digest, a device that
asks the trust store before it asks the signature, a trust store that an
application publisher can write into -- each of those ends with the device
booting an image nobody can account for, and nothing in the logs says so.

The rules below are the ones a *reader of the source* has to be able to check,
because they are about where one statement sits relative to another:

  * the signature covers the fields that identify the image -- the board, the
    architecture, the version, the image's digest and the publisher key --
    and the length of the region it covers;
  * the signature does not cover itself, and the signed length lives inside
    the signed region, so a header cannot grow fields the signer never saw;
  * the device checks the signature before it asks the trust store, because a
    signature that does not verify says nothing about who the publisher is;
  * the device refuses a package whose publisher is not a root the owner
    installed;
  * the update publisher roots are a different store from the application
    publisher roots: an application publisher may not replace the operating
    system image;
  * the update publisher roots are journalled and restored before the media is
    judged, so a device that lost them says so instead of guessing;
  * the host tool refuses to stage a package with no publisher signature;
  * the console verb that installs an update publisher root is compiled out
    of production images.

Each "can fail" case puts that rule back the way it was and proves the reader
sees the fault.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRATE_SRC = ROOT / "crates" / "interos-ota" / "src"
TOOL_SRC = ROOT / "crates" / "ota-qemu-tool" / "src" / "main.rs"
KERNEL_SRC = ROOT / "kernel" / "src"


def source(*parts: str) -> str:
    return (ROOT.joinpath(*parts)).read_text(encoding="utf-8")


def _body_brace(text: str, found: int) -> int:
    """The brace that opens a body, or -1 for a declaration.

    The return type of a function may contain a semicolon -- `[u8; 64]` --
    so a semicolon only ends a declaration when it is not inside brackets.
    """
    depth = 0
    index = found
    while index < len(text):
        char = text[index]
        if char == "{" and depth == 0:
            return index
        if char == ";" and depth == 0:
            return -1
        if char in "([":
            depth += 1
        elif char in ")]":
            depth -= 1
        index += 1
    return -1


def function_body(text: str, signature: str) -> str:
    """The body of the function whose line starts with `signature`.

    A trait declares the same signature as the implementation that follows
    it, and the declaration has no body, so the occurrence that is followed by
    a brace -- rather than by a semicolon -- is the one that is read.
    """
    start = -1
    while True:
        found = text.find(signature, start + 1)
        if found < 0:
            raise AssertionError(f"no function starting with {signature!r}")
        start = found
        brace = _body_brace(text, found)
        if brace >= 0:
            break
    depth = 0
    for index in range(brace, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[brace:index]
    raise AssertionError(f"unbalanced braces after {signature!r}")


def without_comments(text: str) -> str:
    """`text` with its `//` comments dropped."""
    kept = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        kept.append(line.split("//")[0])
    return "\n".join(kept)


def _signed_region_faults(package: str) -> list:
    """Faults in what the publisher's signature covers."""
    faults = []
    body = without_comments(function_body(package, "pub fn signed_bytes(&self)"))
    for field, span in (
        ("the board", "out[16..20].copy_from_slice(&self.board.to_le_bytes())"),
        ("the architecture", "out[20..24].copy_from_slice(&self.architecture.to_le_bytes())"),
        ("the version", "out[24..28].copy_from_slice(&self.version.to_le_bytes())"),
        ("the image length", "out[28..32].copy_from_slice(&self.image_len.to_le_bytes())"),
        ("the image digest", "out[32..64].copy_from_slice(&self.image_digest)"),
        ("the publisher key", "out[64..96].copy_from_slice(&self.publisher_key)"),
        ("the signed length", "out[96..100].copy_from_slice(&(PACKAGE_SIGNED_LEN as u32).to_le_bytes())"),
    ):
        if span not in body:
            faults.append(f"the signed bytes no longer cover {field}")
    if "PACKAGE_SIGNED_LEN: usize = 100" not in package:
        faults.append("the signed region is no longer the length the format declares")
    return faults


def _header_faults(package: str) -> list:
    """Faults in how the header carries the signed region and the signature."""
    faults = []
    body = without_comments(function_body(package, "pub fn encode(&self) -> [u8; PACKAGE_HEADER_LEN]"))
    if "out[PACKAGE_SIGNATURE_OFFSET..PACKAGE_SIGNATURE_OFFSET + 64].copy_from_slice(&self.signature)" not in body:
        faults.append("the header no longer places the signature where the format says")
    if "PACKAGE_SIGNED_LEN_OFFSET..PACKAGE_SIGNED_LEN_OFFSET + 4" not in body:
        faults.append("the header no longer writes the signed length where the format says")
    decode = without_comments(function_body(package, "pub fn decode(bytes: &[u8])"))
    if "bytes[PACKAGE_SIGNED_LEN_OFFSET]" not in decode:
        faults.append("the reader no longer checks the signed length the header carries")
    if "PACKAGE_SIGNED_LEN_OFFSET: usize = 160" not in package:
        faults.append("the signed length no longer lives at offset 160")
    if "PACKAGE_SIGNATURE_OFFSET: usize = 96" not in package:
        faults.append("the signature no longer lives at offset 96")
    return faults


def _guest_order_faults(kernel_ota: str) -> list:
    """Faults in the order the guest judges a package in."""
    faults = []
    body = without_comments(function_body(kernel_ota, "fn verify_slot_package("))
    signature_at = body.find("verify_signature_with_key")
    trust_at = body.find("is_update_key_trusted")
    if signature_at < 0:
        faults.append("the guest no longer verifies the publisher's signature")
        return faults
    if trust_at < 0:
        faults.append("the guest no longer asks whether the publisher is trusted")
        return faults
    if trust_at < signature_at:
        faults.append(
            "the guest asks the trust store before it verifies the signature: "
            "a signature that does not verify says nothing about who the publisher is"
        )
    if "PackageRefusal::SignatureInvalid" not in body:
        faults.append("the guest no longer refuses a package with a bad signature")
    if "PackageRefusal::PublisherNotTrusted" not in body:
        faults.append("the guest no longer refuses a package from an untrusted publisher")
    if "PackageRefusal::WrongBoard" not in body or "PackageRefusal::WrongArchitecture" not in body:
        faults.append("the guest no longer refuses a package for another board or architecture")
    if "manifest.image_digest" not in body:
        faults.append("the guest no longer compares the image's bytes with the digest the package signs")
    return faults


def _trust_store_faults(revocation: str) -> list:
    """Faults in the device's separate store of update publisher roots."""
    faults = []
    if "pub trusted_update_keys: BTreeMap<[u8; 32], String>" not in revocation:
        faults.append("the device no longer keeps a store of update publisher roots")
    if "pub trusted_keys: BTreeMap<[u8; 32], String>" not in revocation:
        faults.append("the device no longer keeps a store of application publisher roots")
    if "fn is_update_key_trusted" not in revocation:
        faults.append("the device no longer has a way to ask about an update publisher")
    body = without_comments(function_body(revocation, "pub fn is_update_key_trusted"))
    if "self.trusted_update_keys" not in body:
        faults.append("the update publisher lookup does not read the update publisher store")
    if "self.trusted_keys" in body:
        faults.append(
            "the update publisher lookup reads the application publisher store: "
            "an application publisher must not become an operating system publisher"
        )
    if "revoked_keys" not in body:
        faults.append("a revoked update publisher is still trusted")
    if "commit_kind(&buf[..pos], 9)" not in revocation:
        faults.append("the update publisher roots are no longer journalled")
    return faults


def _trust_restore_order_faults(main: str) -> list:
    """Faults in when the device learns its update publisher roots."""
    faults = []
    seed_at = main.find("REVOCATION_REGISTRY.lock().seed()")
    report_at = main.find("kernel::ota::report_durable_ota_state()")
    if seed_at < 0:
        faults.append("the boot path no longer restores the device's trust state")
        return faults
    if report_at < 0:
        faults.append("the boot path no longer reads the update media")
        return faults
    if seed_at > report_at:
        faults.append(
            "the device judges the update media before it knows which publishers it trusts"
        )
    return faults


def _console_faults(serial: str) -> list:
    """Faults in the console verb that installs an update publisher root."""
    faults = []
    at = serial.find("OTA_TRUST")
    if at < 0:
        faults.append("the console no longer has a verb for installing an update publisher root")
        return faults
    window = serial[max(0, at - 2000):at]
    if '#[cfg(feature = "debug-control-plane")]' not in window:
        faults.append(
            "the verb that installs an update publisher root is not compiled out of "
            "production images: the console carries no capability handle"
        )
    if "RAPP_TRUST" in window.split("OTA_TRUST")[-1][-400:] and "separate verb" not in serial:
        faults.append("the update publisher verb is no longer separate from the application one")
    return faults


def _tool_faults(tool: str) -> list:
    """Faults in the host tool's staging rules."""
    faults = []
    body = without_comments(function_body(tool, "fn cmd_stage(args: &Args)"))
    if "args.sign_seed" not in body:
        faults.append("the host tool no longer requires a publisher seed to stage a package")
    if "PackageManifest::for_image(" not in body:
        faults.append("the host tool no longer builds a package manifest")
    if "sign_manifest(&unsigned, seed_hex)" not in body:
        faults.append("the host tool no longer signs the package it stages")
    if "build_package(&signed, &image)" not in body:
        faults.append("the host tool no longer writes the package into the slot")
    if "publisher_key_from_seed(seed_hex)?" not in body:
        faults.append(
            "the host tool signs a manifest whose publisher key is not the key it signs with"
        )
    select = without_comments(function_body(tool, "fn cmd_select(args: &Args)"))
    if "verify_package(" not in select:
        faults.append("the host tool no longer verifies the package before it extracts it")
    if "package_image(" not in select:
        faults.append("the host tool no longer extracts the image from inside the package")
    return faults


def test_the_signed_package_covers_the_fields_that_identify_the_image():
    """The signature covers what the package says about the image.

    WHY THIS IS A CONTRACT AND NOT A COMMENT: the fields that decide what an
    image is -- which board and architecture it is for, which version it
    claims, and what its bytes hash to -- are the fields an attacker would
    change. A signature that covers the magic and nothing else is a signature
    over a file format.
    """
    faults = _signed_region_faults(source(CRATE_SRC, "package.rs"))
    assert not faults, faults


def test_the_header_keeps_the_signature_out_of_its_own_covered_region():
    """The signature cannot cover itself, and the covered length is covered.

    WHY THIS IS A CONTRACT: the signed length is what says how long the
    signed region is. If the length is not itself inside the signed region,
    an attacker can shorten the region a verifier reads, and the signature
    then verifies over bytes the publisher never signed.
    """
    faults = _header_faults(source(CRATE_SRC, "package.rs"))
    assert not faults, faults


def test_the_guest_judges_the_signature_before_the_trust_store():
    """The device verifies the signature, and only then asks who signed it.

    WHY THE ORDER MATTERS: the trust store says which keys the device accepts.
    The signature says whether the bytes before it are what that key signed.
    Asking the trust store first means a package with a broken signature is
    judged by a question it cannot answer yet.
    """
    faults = _guest_order_faults(source(KERNEL_SRC, "ota.rs"))
    assert not faults, faults


def test_an_update_publisher_is_not_an_application_publisher():
    """The device keeps two trust stores, and the update one is its own.

    WHY THIS IS A CONTRACT: the application publisher roots decide who may
    install an application. The update publisher roots decide who may replace
    the operating system image. Sharing one store would let every application
    publisher become an operating system publisher.
    """
    faults = _trust_store_faults(source(KERNEL_SRC, "package", "revocation.rs"))
    assert not faults, faults


def test_the_device_learns_its_trust_state_before_it_judges_the_media():
    """The trust roots are restored before the update media is read.

    WHY THIS IS A CONTRACT: a device that judges a package before it knows
    which publishers it trusts refuses every package, including the ones it
    should accept, and says nothing about why.
    """
    faults = _trust_restore_order_faults(source(KERNEL_SRC, "main.rs"))
    assert not faults, faults


def test_the_console_verb_that_installs_a_root_is_development_only():
    """A production image cannot mint an update publisher root over COM1.

    WHY THIS IS A CONTRACT: the console carries no capability handle and no
    caller identity, so a verb that installs a trust root on a production
    image would be a way to take the device over without a capability. The
    verb belongs to the development control plane, which is compiled out of
    production images.
    """
    faults = _console_faults(source(KERNEL_SRC, "serial.rs"))
    assert not faults, faults


def test_the_host_tool_stages_a_signed_package_and_nothing_else():
    """The host tool refuses to stage an unsigned image.

    WHY THIS IS A CONTRACT: the tool is what writes the media. A tool that
    can stage a bare image leaves the device with a slot it cannot account
    for, and the device's own refusal would look like a hardware fault.
    """
    faults = _tool_faults(source(TOOL_SRC))
    assert not faults, faults


def test_the_signed_package_contract_can_fail():
    """Each rule is put back the way it was, and the reader has to see it.

    A detector that cannot be tripped is a comment, so every rule above is
    checked against a copy of the source with that rule reversed.
    """
    package = source(CRATE_SRC, "package.rs")
    kernel_ota = source(KERNEL_SRC, "ota.rs")
    revocation = source(KERNEL_SRC, "package", "revocation.rs")
    main = source(KERNEL_SRC, "main.rs")
    serial = source(KERNEL_SRC, "serial.rs")
    tool = source(TOOL_SRC)

    assert not _signed_region_faults(package)
    assert not _header_faults(package)
    assert not _guest_order_faults(kernel_ota)
    assert not _trust_store_faults(revocation)
    assert not _trust_restore_order_faults(main)
    assert not _console_faults(serial)
    assert not _tool_faults(tool)

    # 1. The signature stops covering the image's digest.
    without_digest = package.replace(
        "out[32..64].copy_from_slice(&self.image_digest);",
        "",
        1,
    )
    assert without_digest != package, "the signed region the detector watches moved; this fixture is stale"
    assert any(
        "the image digest" in fault for fault in _signed_region_faults(without_digest)
    ), "a package that signs no digest passed"

    # 2. The signed length moves out of the signed region.
    length_outside = package.replace(
        "out[96..100].copy_from_slice(&(PACKAGE_SIGNED_LEN as u32).to_le_bytes());",
        "",
        1,
    )
    assert length_outside != package, "the signed length the detector watches moved; this fixture is stale"
    assert any(
        "the signed length" in fault for fault in _signed_region_faults(length_outside)
    ), "a package whose signed length is unsigned passed"

    # 3. The guest asks the trust store before it verifies the signature.
    trust_first = kernel_ota.replace(
        """    if !crate::crypto::ed25519::verify_signature_with_key(
        &manifest.publisher_key,
        &manifest.signed_bytes(),
        &manifest.signature,
    ) {
        return PackageVerdict::Refused(PackageRefusal::SignatureInvalid);
    }
    if !crate::package::REVOCATION_REGISTRY
        .lock()
        .is_update_key_trusted(&manifest.publisher_key)
    {
        return PackageVerdict::Refused(PackageRefusal::PublisherNotTrusted);
    }""",
        """    if !crate::package::REVOCATION_REGISTRY
        .lock()
        .is_update_key_trusted(&manifest.publisher_key)
    {
        return PackageVerdict::Refused(PackageRefusal::PublisherNotTrusted);
    }
    if !crate::crypto::ed25519::verify_signature_with_key(
        &manifest.publisher_key,
        &manifest.signed_bytes(),
        &manifest.signature,
    ) {
        return PackageVerdict::Refused(PackageRefusal::SignatureInvalid);
    }""",
        1,
    )
    assert trust_first != kernel_ota, "the order the detector watches moved; this fixture is stale"
    assert any(
        "before it verifies the signature" in fault
        for fault in _guest_order_faults(trust_first)
    ), "a guest that asks the trust store first passed"

    # 4. The update publisher lookup starts reading the application store.
    shared_store = revocation.replace(
        """    pub fn is_update_key_trusted(&self, key: &[u8; 32]) -> bool {""",
        """    pub fn is_update_key_trusted(&self, key: &[u8; 32]) -> bool {
        if self.trusted_keys.contains_key(key) {
            return true;
        }""",
        1,
    )
    assert shared_store != revocation, "the trust lookup the detector watches moved; this fixture is stale"
    assert any(
        "an application publisher must not become" in fault
        for fault in _trust_store_faults(shared_store)
    ), "a shared trust store passed"

    # 5. The device judges the media before it knows its publishers.
    judge_first = main.replace(
        """    kernel::package::REVOCATION_REGISTRY.lock().seed();""",
        "",
        1,
    ).replace(
        """    kernel::ota::report_durable_ota_state();""",
        """    kernel::ota::report_durable_ota_state();
    kernel::package::REVOCATION_REGISTRY.lock().seed();""",
        1,
    )
    assert judge_first != main, "the boot order the detector watches moved; this fixture is stale"
    assert any(
        "before it knows which publishers it trusts" in fault
        for fault in _trust_restore_order_faults(judge_first)
    ), "a device that judges the media blind passed"

    # 6. The console verb that installs a root is no longer development only.
    production_verb = serial.replace(
        """    #[cfg(feature = "debug-control-plane")]
    if verb.eq_ignore_ascii_case("OTA_TRUST") {""",
        """    if verb.eq_ignore_ascii_case("OTA_TRUST") {""",
        1,
    )
    assert production_verb != serial, "the console verb the detector watches moved; this fixture is stale"
    assert any(
        "not compiled out of" in fault for fault in _console_faults(production_verb)
    ), "a production image that can mint a trust root passed"

    # 7. The host tool stages an image with no publisher signature.
    unsigned_stage = tool.replace(
        """    let Some(seed_hex) = &args.sign_seed else {
        return Err(
            "stage needs --sign-seed <hex>: an update without a publisher signature is not stageable"
                .to_string(),
        );
    };""",
        """    let seed_hex = &"0000000000000000000000000000000000000000000000000000000000000000".to_string();""",
        1,
    )
    assert unsigned_stage != tool, "the staging rule the detector watches moved; this fixture is stale"
    assert any(
        "no longer requires a publisher seed" in fault for fault in _tool_faults(unsigned_stage)
    ), "a tool that stages unsigned images passed"
