# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Android Bionic ABI & Java Native Interface (JNI) Contract Tests.

Verifies the LIVE Ring-3 implementations:
1. Pure-Rust ELF parser with strict W^X memory protection enforcement
   (crates/interos-android-format/src/elf.rs).
2. Rejection of segments requesting both W (write) and X (execute), and a
   bound on the attacker-declared `p_memsz`.
3. BionicMediator system property routing and memory quota enforcement
   (crates/interos-acr/src/bionic.rs).
4. JNIEnv and JavaVM standard JNI 1.6 bridging between DEX and native code
   (crates/interos-acr/src/jni.rs).

WHY the pins moved here (ACR-05): these invariants used to be pinned
against copies inside the kernel's Ring-0 `compat::android` tree
(`bionic.rs` / `jni.rs`). That tree was unreachable -- no kernel path ever
called into it -- and was removed as dead code; the kernel keeps only the
APK signing verifier (see test_android_ring3_acceptance.py). The live
implementations are the Ring-3 crates named above, each covered by its own
test suite; these contracts pin their public ABI surface so a refactor
cannot silently change what guest code sees.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read_source(rel_path: str) -> str:
    return (ROOT / rel_path).read_text(encoding="utf-8")


def test_elf_loader_and_wx_enforcement_invariants():
    source = read_source("crates/interos-android-format/src/elf.rs")
    assert "pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];" in source
    assert "pub enum MemoryProtection" in source
    assert "ReadExecute" in source
    assert "ReadWrite" in source
    assert "ReadOnly" in source
    assert "WxViolation" in source
    assert "pub fn parse_and_load(elf_bytes: &[u8]) -> Result<Self, ElfError>" in source


def test_elf_loader_bounds_attacker_declared_memsz():
    """The ELF loader must bound `p_memsz` against a real budget.

    WHY: `p_memsz` is an attacker-declared u64 in the program header. Without
    a budget a tiny .so can force an arbitrary allocation and OOM the process
    that loads it. This mirrors the apk/dex amplification budgets pinned in
    test_android_parser_bounds.py; the ELF loader must have one too.

    WHY the pinned form changed (ACR-05): the removed Ring-0 copy bounded
    this with an 8 MiB absolute cap plus a 100x input-derived ratio; the
    live Ring-3 loader bounds per-segment and cumulative `p_memsz` with a
    64 MiB absolute cap, reserves the segment allocation (refusing with
    `MemoryExhaustion` when the reservation fails), and enforces W^X. The
    pin below asserts the live fail-closed form, not the dead copy's
    arithmetic.
    """
    source = read_source("crates/interos-android-format/src/elf.rs")
    assert "pub const MAX_SEGMENT_MEM_BYTES: usize = 64 * 1024 * 1024;" in source
    # The budget must gate the segment, and the cumulative image is bounded.
    assert "if p_memsz > MAX_SEGMENT_MEM_BYTES {" in source
    assert "return Err(ElfError::MemoryExhaustion);" in source
    assert "total_mem_bytes > MAX_SEGMENT_MEM_BYTES" in source
    # The allocation is reserved against the budget, never sized blindly.
    assert "data.try_reserve_exact(p_memsz).map_err(|_| ElfError::MemoryExhaustion)?" in source
    # W^X: a segment declaring both W and X is refused.
    assert "return Err(ElfError::WxViolation);" in source


def test_bionic_mediator_system_properties_and_memory():
    source = read_source("crates/interos-acr/src/bionic.rs")
    assert "pub struct BionicMediator" in source
    assert "pub fn log_print(&mut self, prio: i32, tag: &str, text: &str)" in source
    assert "pub fn get_system_property(&self, name: &str) -> Option<&'static str>" in source
    assert '"ro.build.version.sdk" => Some("34")' in source
    assert '"ro.product.model" => Some("InterOS Sovereign Phone")' in source
    assert "pub fn malloc(&mut self, size: usize) -> Result<usize, ()>" in source
    assert "pub fn free(&mut self, size: usize)" in source


def test_jni_env_and_javavm_interface_contracts():
    source = read_source("crates/interos-acr/src/jni.rs")
    assert "pub const JNI_VERSION_1_6: u32 = 0x00010006;" in source
    assert "pub struct JNINativeMethod" in source
    assert "pub struct JniEnv" in source
    assert "pub struct JavaVM" in source
    assert "pub fn find_class(&mut self, name: &str) -> Option<u32>" in source
    assert "pub fn get_static_method_id" in source
    assert "pub fn register_natives" in source
    assert "pub fn invoke_native_method" in source
    assert "pub fn new_string_utf" in source
    assert "pub fn get_string_utf_chars" in source
    assert "pub fn new_object" in source
    assert "pub fn get_env(&mut self, version: u32) -> Result<&mut JniEnv, i32>" in source