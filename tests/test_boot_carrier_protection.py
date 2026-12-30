# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Host-runnable contract for the AArch64 boot-trust carrier protection (G1/F1)
and the RISC-V boot-integrity truth line (G2).

WHY a source-level contract: the behavioral tests for the carrier rules live
in `kernel-aarch64/src/vfs.rs`'s test module, but the aarch64 kernel's test
harness cannot be code-generated on a host (its inline assembly is
aarch64-only), so those tests are type-checked with `cargo check --tests` and
executed only in-guest. This file pins the same wiring statically so a host
CI run fails the moment the separation between the two concerns regresses:

  * `protected_path()` is the snapshot-decode validity gate and must NOT
    cover `/data/provision/` -- if it did, `decode_snapshot` would refuse the
    provisioning carrier, `restore_persistent_snapshot` would fail on every
    provisioning boot, and the boot gate would classify the metadata pair as
    Absent and silently stand down (the bricking trap / silent downgrade);
  * `app_write_protected()` is the app-write block and MUST cover the carrier,
    enforced at every syscall-reachable write site (open/write/unlink/mkdir);
  * the kernel-internal provisioning path (`create_file`, reachable only from
    kernel code -- never from a syscall) and the snapshot restore (direct node
    insertion) must stay ungated, or provisioning and restore brick the boot.

It also pins the RISC-V honest boot line and the corrected crypto-doc claims
(platform-truth contract).
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


VFS = "kernel-aarch64/src/vfs.rs"
BOOT_TRUST = "kernel-aarch64/kernel-core/src/boot_trust.rs"
SYSCALL = "kernel-aarch64/src/syscall.rs"
INPUT_QUEUE = "kernel-aarch64/src/input_queue.rs"
RISCV_MAIN = "kernel-riscv64/src/main.rs"
CRYPTO_DOC = "docs/CRYPTOGRAPHY_ARCHITECTURE.md"

CARRIER_PATHS = (
    "/data/provision/update.trust",
    "/data/provision/update.pqroots",
    "/data/provision/boot.metadata",
    "/data/provision/boot.metadata.env",
)


def _fn_body(src: str, signature: str) -> str:
    """Extract a top-level fn body by its signature line (brace matching)."""
    start = src.index(signature)
    open_brace = src.index("{", start)
    depth = 0
    for idx in range(open_brace, len(src)):
        if src[idx] == "{":
            depth += 1
        elif src[idx] == "}":
            depth -= 1
            if depth == 0:
                return src[start : idx + 1]
    raise AssertionError(f"unbalanced braces after {signature}")


# ---------------------------------------------------------------------------
# The carrier paths the gate consumes are the paths the VFS must protect.
# ---------------------------------------------------------------------------


def test_carrier_constants_live_under_data_provision():
    core = read(BOOT_TRUST)
    for name, path in (
        ("UPDATE_TRUST_PATH", "/data/provision/update.trust"),
        ("PQ_ROOTS_PATH", "/data/provision/update.pqroots"),
        ("BOOT_METADATA_RECORD_PATH", "/data/provision/boot.metadata"),
        ("BOOT_METADATA_ENVELOPE_PATH", "/data/provision/boot.metadata.env"),
    ):
        assert f'pub const {name}: &str = "{path}";' in core, name
    assert all(p.startswith("/data/provision/") for p in CARRIER_PATHS)


# ---------------------------------------------------------------------------
# BRICKING TRAP: protected_path() is the snapshot-decode validity gate and
# must NOT cover the carrier, or restore refuses it and the gate silently
# downgrades to Continue on an "Absent" pair.
# ---------------------------------------------------------------------------


def test_protected_path_does_not_cover_the_carrier():
    vfs = read(VFS)
    body = _fn_body(vfs, "fn protected_path(path: &str) -> bool {")
    assert "provision" not in body, (
        "protected_path() is the decode_snapshot validity gate; covering "
        "/data/provision/ there makes every provisioning boot lose its "
        "carrier (restore refused -> gate sees Absent -> silent downgrade)"
    )
    # The decode gate still uses protected_path (carrier stays decodable).
    decode = _fn_body(vfs, "fn decode_snapshot(buf: &[u8])")
    assert "protected_path(path)" in decode
    assert "app_write_protected" not in decode


def test_restore_and_create_file_bypass_the_app_write_block():
    vfs = read(VFS)
    create = _fn_body(vfs, "pub fn create_file(&mut self, path: &str,")
    assert "app_write_protected" not in create, (
        "create_file is the kernel-internal provisioning write path "
        "(debug-console verbs persist the carrier through it, including "
        "re-provision overwrites); gating it bricks provisioning"
    )
    restore = _fn_body(vfs, "pub fn restore_persistent_snapshot(&mut self) {")
    assert "app_write_protected" not in restore
    assert "protected_path" not in restore, (
        "restore inserts nodes directly into the node map; it must not pass "
        "the carrier through any write-block predicate"
    )
    # create_file must stay unreachable from the syscall surface, or the
    # ungated provisioning write becomes an app write.
    syscall = read(SYSCALL)
    assert "create_file" not in syscall, (
        "create_file is kernel-internal by design; exposing it to syscalls "
        "would hand apps the ungated carrier write path"
    )


# ---------------------------------------------------------------------------
# The app-write block: app_write_protected() covers the carrier and every
# syscall-reachable write site enforces it.
# ---------------------------------------------------------------------------


def test_app_write_protected_covers_the_carrier():
    vfs = read(VFS)
    body = _fn_body(vfs, "fn app_write_protected(path: &str) -> bool {")
    assert "protected_path(path)" in body
    assert 'path == "/data/provision"' in body
    assert 'path.starts_with("/data/provision/")' in body


def test_every_app_write_site_enforces_the_carrier_block():
    vfs = read(VFS)
    # open(): the write-open refusal.
    assert "if is_write && app_write_protected(path) { return Err(-30); }" in vfs
    # mkdir(): the refusal before any node is created.
    mkdir = _fn_body(vfs, "pub fn mkdir(&mut self, path: &str, caps: &CapabilityTable)")
    assert "if app_write_protected(path) { return Err(-30); }" in mkdir
    # unlink(): the refusal before the node lookup.
    unlink = _fn_body(vfs, "pub fn unlink(&mut self, path: &str, caps: &CapabilityTable)")
    assert "if app_write_protected(path) { return Err(-30); }" in unlink
    # write(): defense in depth on the resolved node (the descriptor path
    # resolves by inode, so the open() gate alone is not the last word).
    write = _fn_body(vfs, "pub fn write(\n        &mut self,")
    assert "if app_write_protected(&node.path) {" in write
    # The old single-predicate call sites are gone from the write block:
    # no app-write site may still consult protected_path alone.
    assert "if is_write && protected_path(path)" not in vfs


def test_carrier_reads_stay_allowed():
    vfs = read(VFS)
    # The boot gate reads the carrier through get_file_content, which has no
    # write check; the carrier holds public keys/metadata, not secrets.
    gate_read = _fn_body(vfs, "pub fn get_file_content(&mut self, path: &str)")
    assert "app_write_protected" not in gate_read
    assert "protected_path" not in gate_read


def test_provisioning_verbs_write_the_carrier_through_create_file():
    queue = read(INPUT_QUEUE)
    assert "fn persist_provision_image(path: &str, bytes: &[u8])" in queue
    assert (
        "crate::vfs::GLOBAL_VFS.lock().create_file(path, bytes, false)" in queue
    ), "the provisioning verbs must persist the carrier via create_file"
    for const in ("PQ_ROOTS_PATH", "BOOT_METADATA_RECORD_PATH",
                  "BOOT_METADATA_ENVELOPE_PATH"):
        assert const in queue, const


# ---------------------------------------------------------------------------
# The in-guest behavioral specification exists (type-checked on host, run
# in-guest only -- see the module docstring).
# ---------------------------------------------------------------------------


def test_guest_unit_tests_pin_the_carrier_contract():
    vfs = read(VFS)
    for test in (
        "fn app_write_block_covers_the_carrier_and_nothing_else_under_data()",
        "fn snapshot_decoder_still_accepts_the_boot_trust_carrier()",
        "fn app_context_cannot_open_write_unlink_or_mkdir_the_carrier()",
        "fn provisioning_create_file_and_app_storage_writes_both_still_work()",
    ):
        assert test in vfs, test


# ---------------------------------------------------------------------------
# G2 truth contract: RISC-V says once, at boot, that it does not verify.
# ---------------------------------------------------------------------------


def test_riscv_boot_line_reports_missing_boot_integrity():
    main = read(RISCV_MAIN)
    assert "boot-integrity verification NOT IMPLEMENTED on RISC-V" in main
    assert "this boot is NOT attested" in main
    # The line is printed from the early-boot console path, before the MMU
    # bring-up sequence continues, using the crate's SBI-console println.
    early = main.index("Booting on Hart ID")
    line = main.index("boot-integrity verification NOT IMPLEMENTED on RISC-V")
    assert early < line


# ---------------------------------------------------------------------------
# G4 truth contract: the normative crypto doc carries the boot-integrity
# status and no longer claims the constrained kernels do not link interos-pqc.
# ---------------------------------------------------------------------------


def test_crypto_doc_boot_integrity_section_is_honest():
    doc = read(CRYPTO_DOC)
    assert "do not link `interos-pqc` and refuse" not in doc, (
        "the original false claim (unqualified) must be gone: kernel-core "
        "links interos-pqc and the aarch64 gate verifies ML-DSA-65"
    )
    assert "That claim was false from commit 72b534ae onward" in doc, (
        "the corrected paragraph must name the correction, not silently "
        "drop the old claim"
    )
    assert "## 11. Boot integrity" in doc
    assert "RISC-V — NOT IMPLEMENTED" in doc
    assert "/data/provision/" in doc
    assert "No hardware root of trust" in doc