# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Adversarial contract for the durable A/B update subsystem.

The A/B store is the one subsystem whose failure mode is *silence*. A torn
metadata write, a stale copy selection or an image that was published before
its payload all end the same way: the device boots something nobody can
prove, and nothing in the logs says so. The Rust suite in
`crates/interos-ota/src/tests.rs` proves the behaviour of the state machine
on a host; the rules below are the ones that a *reader of the source* has to
be able to check, because they are about where one statement sits relative to
another and about what the crate is allowed to depend on.

Each case below reads the crate's own source and names one rule; each "can
fail" case puts that rule back the way it was and proves the reader sees the
fault. The rules are:

  * the crate is `no_std` and depends on nothing outside itself, so it can be
    linked into a microkernel that has no standard library;
  * the engine adopts a state only after the device confirmed it, so a failed
    commit cannot leave memory claiming what the disk does not hold;
  * the store reads both metadata copies before it chooses which one to
    overwrite, so a commit never writes generation one over the record the
    reader would select;
  * the slot header is written after the payload and carries the payload's
    digest, so an image that was published before its bytes landed is not
    believed;
  * anti-rollback compares against the newest version the device has ever
    accepted, not against the version that happens to be active;
  * the boot policy never selects a slot that is unverified or corrupted.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRATE = ROOT / "crates" / "interos-ota"
SRC = CRATE / "src"


def source(name: str) -> str:
    return (SRC / name).read_text(encoding="utf-8")


def manifest() -> str:
    return (CRATE / "Cargo.toml").read_text(encoding="utf-8")


def function_body(text: str, signature: str) -> str:
    """The body of the function whose line starts with `signature`.

    A trait declares the same signature as the implementation that follows
    it, and the declaration has no body, so the occurrence that is followed by
    a brace is the one that is read.
    """
    start = -1
    while True:
        found = text.find(signature, start + 1)
        if found < 0:
            raise AssertionError(f"no function starting with {signature!r}")
        start = found
        if text[found + len(signature):].lstrip().startswith("{"):
            break
    brace = text.index("{", start)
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


def _dependency_faults(crate_manifest: str, lib: str) -> list:
    """Every way the crate could stop being linkable into a microkernel."""
    faults = []

    if "#![no_std]" not in lib:
        faults.append("the crate no longer declares itself no_std")

    # The dependency table must be empty or hold only what the crate brings
    # with it. A third-party crate in the constrained core is forbidden.
    table = re.search(r"\[dependencies\](.*?)(\n\[|\Z)", crate_manifest, re.S)
    if table is None:
        return faults
    entries = [
        line.strip()
        for line in table.group(1).splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    for entry in entries:
        faults.append(f"the crate depends on {entry!r}: the constrained core takes no third-party crates")

    return faults


def _adoption_faults(engine: str) -> list:
    """Every way the engine could claim a state the device does not hold."""
    faults = []
    body = without_comments(
        function_body(engine, "fn commit(&mut self, candidate: OtaState) -> Result<(), OtaError>")
    )

    save_at = body.find("self.store.save(&candidate)")
    adopt_at = body.find("self.state = candidate")
    if save_at < 0:
        faults.append("the engine no longer writes the candidate to the device")
        return faults
    if adopt_at < 0:
        faults.append("the engine never adopts the candidate state")
        return faults
    if adopt_at < save_at:
        faults.append(
            "the engine adopts the candidate state before the device confirmed it"
        )
    return faults


def _target_copy_faults(store: str) -> list:
    """Every way a commit could overwrite the record the reader would select."""
    faults = []
    body = without_comments(
        function_body(store, "fn save(&mut self, state: &OtaState) -> Result<(), OtaError>")
    )

    read_at = body.find("self.read_copy(0)?")
    second_read_at = body.find("self.read_copy(1)?")
    target_at = body.find("self.target_copy()")

    if read_at < 0 or second_read_at < 0:
        faults.append(
            "the store no longer reads both metadata copies before it chooses a target"
        )
        return faults
    if target_at < 0:
        faults.append("the store no longer chooses a target copy")
        return faults
    if target_at < max(read_at, second_read_at):
        faults.append(
            "the store chooses which copy to overwrite from a view it has not read back"
        )
    return faults


def _slot_publish_faults(store: str) -> list:
    """Every way an image could be published before its bytes landed."""
    faults = []
    body = without_comments(
        function_body(
            store, "fn write_slot(&mut self, slot: Slot, image: &[u8]) -> Result<(), OtaError>"
        )
    )

    payload_at = body.find("self.write_sector(payload_base + index as u32, &sector)?")
    header_at = body.find("self.write_sector(self.layout.slot_base(slot), &header)?")
    digest_at = body.find("sha256(image)")

    if payload_at < 0:
        faults.append("the store no longer writes the image's bytes")
    if header_at < 0:
        faults.append("the store no longer writes the slot header")
    if digest_at < 0:
        faults.append("the slot header no longer carries the image's digest")
    if payload_at >= 0 and header_at >= 0 and header_at < payload_at:
        faults.append("the slot header is published before the image's bytes are written")

    # The reader has to re-hash the bytes that come back, or a torn image is
    # indistinguishable from a whole one. The check lives in the borrowed
    # reader the store's own method calls, so both bodies are read.
    read_body = without_comments(
        function_body(
            store, "fn read_slot(&mut self, slot: Slot) -> Result<Option<Vec<u8>>, OtaError>"
        )
    )
    free_body = without_comments(_block_after(store, "pub fn read_slot_from"))
    combined = read_body + free_body
    if "sha256(&out)" not in combined and "hasher.finalize()" not in combined:
        faults.append("the slot reader no longer hashes the bytes it read back")
    if "SlotDigestMismatch" not in combined:
        faults.append("a slot whose bytes do not match its header is not refused")

    return faults


def _block_after(text: str, marker: str) -> str:
    """The brace-balanced block that follows `marker`.

    A function whose parameters are written one per line puts its opening
    brace several lines after its name, so the block is found by scanning
    forward from the name rather than by looking for a brace right after it.
    """
    at = text.find(marker)
    if at < 0:
        raise AssertionError(f"no {marker!r} in the source")
    brace = text.index("{", at)
    depth = 0
    for index in range(brace, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[brace:index]
    raise AssertionError(f"unbalanced braces after {marker!r}")


def _rollback_faults(policy: str, state: str) -> list:
    """Every way an older version could be installed again."""
    faults = []
    body = without_comments(
        function_body(policy, "pub fn accepts_version(state: &OtaState, version: u32) -> bool")
    )

    if "state.highest_version()" not in body:
        faults.append("anti-rollback no longer compares against the newest version the device accepted")
        return faults
    if "active_slot" in body:
        faults.append("anti-rollback compares against the active slot instead of the newest version")

    # The floor has to be the newest of both slots, or a rollback re-opens the
    # downgrade the rollback was performed to stop.
    highest = without_comments(function_body(state, "pub fn highest_version(&self) -> u32"))
    if "max" not in highest:
        faults.append("the anti-rollback floor is not the maximum over both slots")
    return faults


def _boot_policy_faults(policy: str) -> list:
    """Every way an unproven slot could be booted."""
    faults = []
    wrapper = without_comments(
        function_body(policy, "pub fn select_boot_slot(state: &OtaState) -> Option<Slot>")
    )
    if "select_boot_slot_enforced(state)" not in wrapper:
        faults.append("the boot policy no longer delegates to select_boot_slot_enforced")
        return faults

    body = without_comments(
        function_body(policy, "pub fn select_boot_slot_enforced(state: &OtaState) -> Option<Slot>")
    )
    floor_fn = without_comments(
        function_body(policy, "pub fn is_bootable_against_floor(state: &OtaState, slot: Slot) -> bool")
    )

    if "is_bootable_against_floor(state, active)" not in body or "status.is_bootable()" not in floor_fn:
        faults.append("the boot policy no longer asks whether the active slot may be booted")
        return faults
    if "is_bootable_against_floor(state, alternate)" not in body:
        faults.append("the boot policy no longer asks whether the other slot may be booted")
        return faults
    combined = wrapper + body + floor_fn
    if "SlotStatus::Unverified" in combined or "SlotStatus::Corrupted" in combined:
        faults.append("the boot policy names an unverified or corrupted slot directly")
    return faults


def test_the_ota_crate_is_no_std_and_depends_on_nothing():
    """The crate can be linked into a microkernel that has no std."""
    faults = _dependency_faults(manifest(), source("lib.rs"))
    assert not faults, faults


def test_the_engine_adopts_a_state_only_after_the_device_confirmed_it():
    """A failed commit cannot leave memory claiming what the disk does not hold."""
    faults = _adoption_faults(source("engine.rs"))
    assert not faults, faults


def test_the_store_reads_the_device_before_it_overwrites_a_metadata_copy():
    """A commit never writes generation one over the record the reader selects."""
    faults = _target_copy_faults(source("store.rs"))
    assert not faults, faults


def test_the_slot_header_is_published_after_the_payload_and_names_its_digest():
    """An image that was published before its bytes landed is not believed."""
    faults = _slot_publish_faults(source("store.rs"))
    assert not faults, faults


def test_anti_rollback_compares_against_the_newest_version_the_device_accepted():
    """A rollback does not re-open the downgrade it was performed to stop."""
    faults = _rollback_faults(source("policy.rs"), source("state.rs"))
    assert not faults, faults


def test_the_boot_policy_never_selects_an_unproven_slot():
    """An interrupted update leaves a candidate that must not be booted."""
    faults = _boot_policy_faults(source("policy.rs"))
    assert not faults, faults


def _constant_u32(text: str, name: str):
    """The value of a `pub const NAME: u32 = <expr>;` declaration.

    The expression is a product of literals, so it is read as one rather than
    as a number: the source states the size the way a reader understands it
    (`32 * 1024`), and the contract checks the value it means.
    """
    match = re.search(rf"pub const {name}: u32 = ([0-9 *]+);", text)
    if not match:
        match = re.search(rf"^{name} = ([0-9 *]+)$", text, re.MULTILINE)
    if not match:
        return None
    if not re.fullmatch(r"[0-9 *]+", match.group(1)):
        return None
    return eval(match.group(1), {"__builtins__": {}}, {})  # noqa: S307 - digits and multiplication only


def _ota_geometry_faults(store: str, tool: str, python: str) -> list:
    """Faults in the three places that name the platform's OTA geometry."""
    faults = []
    base = _constant_u32(store, "X86_PHONE_OTA_BASE_LBA")
    sectors = _constant_u32(store, "X86_PHONE_OTA_SLOT_SECTORS")
    if base is None or sectors is None:
        faults.append("the crate no longer names the platform's OTA base and slot size")
        return faults
    if base != 2048:
        faults.append(f"the OTA base is {base}, not 2048")
    if sectors != 48 * 1024:
        faults.append(f"the OTA slot size is {sectors}, not {48 * 1024}")
    if "pub const fn x86_phone_ota_region() -> Layout" not in store:
        faults.append("the crate no longer offers the platform's geometry as one constructor")
    # The host tool must read the crate's numbers, not carry its own.
    for constant in ("X86_PHONE_OTA_BASE_LBA", "X86_PHONE_OTA_SLOT_SECTORS"):
        if f"interos_ota::store::{constant}" not in tool:
            faults.append(f"the host tool no longer reads {constant} from the crate")
    # The Python helper cannot import Rust, so its literals are pinned here.
    python_base = _constant_u32(python, "OTA_BASE_LBA")
    python_sectors = _constant_u32(python, "OTA_SLOT_SECTORS")
    if python_base != base:
        faults.append("the Python helper's base LBA drifted from the crate's")
    if python_sectors != sectors:
        faults.append("the Python helper's slot size drifted from the crate's")
    if "base_lba: int = OTA_BASE_LBA" not in python or "slot_sectors: int = OTA_SLOT_SECTORS" not in python:
        faults.append("the Python helper's defaults no longer come from its named constants")
    return faults


def test_one_geometry_names_where_the_platform_keeps_its_slots():
    """The host tool, the kernel and the guest read the same slot geometry.

    WHY THIS IS A CONTRACT AND NOT A COMMENT: the OTA region is a set of fixed
    sector offsets. The host tool writes a slot at those offsets, the kernel
    refuses to place an update region on a disk that already has one, and the
    guest reads the same regions when it reports what the media holds. A
    disagreement is an update that writes over the wrong sectors, and it is
    invisible until an image stops booting.
    """
    faults = _ota_geometry_faults(
        source("store.rs"),
        (ROOT / "crates" / "ota-qemu-tool" / "src" / "main.rs").read_text(encoding="utf-8"),
        (ROOT / "tools" / "ota_qemu.py").read_text(encoding="utf-8"),
    )
    assert not faults, faults


def test_the_guest_reads_the_durable_media_through_the_crate_s_own_rules():
    """The running kernel reads the A/B media with the crate's rules, not its own.

    WHY THIS IS A CONTRACT: the guest and the host tool must answer the same
    question -- which slot may boot -- with the same rules. A second copy of
    the policy in the kernel is a second answer, and the two would drift. The
    guest must also keep saying out loud that the host made the boot decision:
    a kernel that starts after the boot decision cannot own it, and a log that
    lets a reader believe otherwise is worse than no log.
    """
    kernel_ota = (ROOT / "kernel" / "src" / "ota.rs").read_text(encoding="utf-8")
    main = (ROOT / "kernel" / "src" / "main.rs").read_text(encoding="utf-8")
    faults = _guest_read_faults(kernel_ota)
    if "kernel::ota::report_durable_ota_state()" not in main:
        faults.append("the boot path no longer reads the durable A/B media")
    assert not faults, faults


def _guest_read_faults(kernel_ota: str) -> list:
    """Faults in the guest's reading of the durable media."""
    faults = []
    if not re.search(r"select_boot_slot\(&", kernel_ota):
        faults.append(
            "the guest no longer asks the crate's own boot policy which slot may be booted"
        )
    if "select_latest" not in kernel_ota:
        faults.append("the guest no longer chooses between the two metadata copies")
    if "Layout::x86_phone_ota_region()" not in kernel_ota:
        faults.append("the guest no longer reads the platform's OTA geometry from the crate")
    if "verify_slot_from" not in kernel_ota:
        faults.append("the guest no longer re-hashes the selected slot's bytes")
    if "fn running_image_digest(" not in kernel_ota:
        faults.append("the guest no longer attests the digest of the image it is running")
    if "selected_slot=" not in kernel_ota:
        faults.append("the guest no longer logs the selected slot")
    if "bios_mbr_stage=bootloader_0_11_single_elf" not in kernel_ota or "pre-kernel BIOS chainload not implemented" not in kernel_ota:
        faults.append("the guest no longer states the honest BIOS-MBR vs guest-boot-stage boundary")
    return faults


def test_the_durable_ab_contract_can_fail():
    """Each rule is put back the way it was, and the reader has to see it.

    A detector that cannot be tripped is a comment, so every rule above is
    checked against a copy of the crate with that rule reversed.
    """
    engine = source("engine.rs")
    store = source("store.rs")
    policy = source("policy.rs")
    state = source("state.rs")
    crate_manifest = manifest()
    lib = source("lib.rs")

    assert not _dependency_faults(crate_manifest, lib)
    assert not _adoption_faults(engine)
    assert not _target_copy_faults(store)
    assert not _slot_publish_faults(store)
    assert not _rollback_faults(policy, state)
    assert not _boot_policy_faults(policy)

    # 1. The crate grows a third-party dependency.
    dependent = crate_manifest.replace(
        "[dependencies]",
        "[dependencies]\nserde = \"1\"",
        1,
    )
    assert dependent != crate_manifest, "the dependency table the detector watches moved; this fixture is stale"
    assert any(
        "depends on" in fault for fault in _dependency_faults(dependent, lib)
    ), "a crate with a third-party dependency passed"

    # 2. The engine adopts the state before the device confirmed it.
    early = engine.replace(
        """        match self.store.save(&candidate) {
            Ok(()) => {
                self.state = candidate;""",
        """        self.state = candidate;
        match self.store.save(&candidate) {
            Ok(()) => {""",
        1,
    )
    assert early != engine, "the commit the detector watches moved; this fixture is stale"
    assert any(
        "adopts the candidate state before" in fault for fault in _adoption_faults(early)
    ), "an engine that adopts before the write passed"

    # 3. The store picks its target from a view it never read back.
    # WHY THE PATTERN IS THE TUPLE-MAPPING FORM: the commit seal (increment O2)
    # made `read_copy` hand back `(record, auth)` pairs, so the copies the
    # store keeps are mapped out of those pairs. The fixture still removes the
    # read-back exactly as before — the rule it pins is unchanged.
    stale = store.replace(
        """        let copy_a = self.read_copy(0)?;
        let copy_b = self.read_copy(1)?;
        self.copies = [copy_a.as_ref().map(|(r, _)| r).copied(), copy_b.as_ref().map(|(r, _)| r).copied()];""",
        "",
        1,
    )
    assert stale != store, "the copy read the detector watches moved; this fixture is stale"
    assert any(
        "no longer reads both metadata copies" in fault for fault in _target_copy_faults(stale)
    ), "a store that never read the device passed"

    # 4. The slot header is published before the image's bytes are written.
    # WHY A TWO-STEP MOVE: the header construction grew a sealed/unsealed
    # branch (increment O2), and pinning the whole block — comments included —
    # would make the fixture brittle to doc wording. The fixture lifts the
    # header write out and drops it before the payload write; the detector
    # sees the same ordering fault it always saw.
    header_block = """        let header = match self.commit_auth_key {
            Some(key) => {
                let base =
                    encode_slot_header(image_len, digest, SLOT_HEADER_VERSION_SEALED, None);
                let tag = slot_header_seal(&key, &base);
                encode_slot_header(image_len, digest, SLOT_HEADER_VERSION_SEALED, Some(&tag))
            }
            None => encode_slot_header(image_len, digest, SLOT_HEADER_VERSION, None),
        };
        self.write_sector(self.layout.slot_base(slot), &header)?;
        self.flush()?;
"""
    payload_anchor = "        let payload_base = self.layout.slot_payload_base(slot);\n"
    assert header_block in store, "the slot write the detector watches moved; this fixture is stale"
    assert payload_anchor in store, "the slot write the detector watches moved; this fixture is stale"
    early_header = store.replace(header_block, "", 1)
    early_header = early_header.replace(payload_anchor, header_block + "\n" + payload_anchor, 1)
    assert early_header != store, "the slot write the detector watches moved; this fixture is stale"
    assert any(
        "published before the image's bytes" in fault for fault in _slot_publish_faults(early_header)
    ), "a store that publishes the header first passed"

    # 5. Anti-rollback compares against the active slot only.
    active_only = policy.replace(
        "version > state.highest_version()",
        "version > state.slot(state.active_slot).version",
        1,
    )
    assert active_only != policy, "the rollback floor the detector watches moved; this fixture is stale"
    assert any(
        "no longer compares against the newest version" in fault
        for fault in _rollback_faults(active_only, state)
    ), "an anti-rollback floor of one slot passed"

    # 6. The boot policy boots whatever is active.
    boot_anything = policy.replace(
        """    if is_bootable_against_floor(state, active) {
        return Some(active);
    }""",
        """    return Some(active);""",
        1,
    )
    assert boot_anything != policy, "the boot policy the detector watches moved; this fixture is stale"
    assert any(
        "no longer asks whether the active slot may be booted" in fault
        for fault in _boot_policy_faults(boot_anything)
    ), "a boot policy that boots anything passed"

    # 7. The guest reads the media with its own rules instead of the crate's.
    kernel_ota = (ROOT / "kernel" / "src" / "ota.rs").read_text(encoding="utf-8")
    assert not _guest_read_faults(kernel_ota)
    own_policy = kernel_ota.replace(
        "select_boot_slot(&state)",
        "if state.slot_a.status.is_bootable() { Some(state.active_slot) } else { None }",
        1,
    )
    assert own_policy != kernel_ota, "the guest read the detector watches moved; this fixture is stale"
    assert any(
        "no longer asks the crate's own boot policy" in fault
        for fault in _guest_read_faults(own_policy)
    ), "a guest that answers with its own policy passed"

    # 8. The guest stops stating the honest BIOS-MBR vs guest-boot-stage boundary.
    quiet = kernel_ota.replace(
        "pre-kernel BIOS chainload not implemented",
        "pre-kernel BIOS chainload active",
        1,
    )
    assert quiet != kernel_ota, "the guest's truth line the detector watches moved; this fixture is stale"
    assert any(
        "honest BIOS-MBR vs guest-boot-stage boundary" in fault
        for fault in _guest_read_faults(quiet)
    ), "a guest that hides the BIOS-MBR vs guest-boot-stage boundary passed"

    # 9. The guest stops attesting the image it is running.
    unattested = kernel_ota.replace(
        "fn running_image_digest(",
        "fn _running_image_digest_removed(",
        1,
    )
    assert unattested != kernel_ota, "the guest's attestation the detector watches moved; this fixture is stale"
    assert any(
        "no longer attests the digest of the image it is running" in fault
        for fault in _guest_read_faults(unattested)
    ), "a guest that never attests the running image passed"
