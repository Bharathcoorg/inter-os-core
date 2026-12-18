# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Bharath B R <https://github.com/Bharathcoorg>

"""Source contract for the kernel page cache over block-backed files.

The cache is the reason a repeated read of the same model bytes does not go to
the emulated ATA device again. Its guarantees are structural -- a hard byte
ceiling, an eviction rule, and an invalidation on every mutation -- so they
are pinned here against the source, next to the behavioural cases in
``kernel/src/fs/vfs.rs``.
"""

from pathlib import Path

ROOT = Path(__file__).parents[1]
VFS = (ROOT / "kernel/src/fs/vfs.rs").read_text(encoding="utf-8")
MAIN = (ROOT / "kernel/src/main.rs").read_text(encoding="utf-8")


def _cache_region() -> str:
    """The page cache's own source, from its first constant to the VFS."""
    start = VFS.index("pub const PAGE_CACHE_PAGE_SIZE")
    end = VFS.index("/// Virtual Filesystem Controller.")
    return VFS[start:end]


def test_the_cache_is_bounded_by_a_kernel_constant_and_never_zero():
    region = _cache_region()
    assert "pub const PAGE_CACHE_PAGE_SIZE: usize = 64 * 1024;" in region
    # The hard ceiling is a share of the kernel's own heap, not a number
    # picked for convenience: an eighth of the fixed 64 MiB heap is 8 MiB.
    assert "crate::allocator::HEAP_SIZE / 8 / PAGE_CACHE_PAGE_SIZE" in region
    # The runtime RAM telemetry may only lower that ceiling, never raise it.
    assert ".min(PAGE_CACHE_MAX_SLOTS)" in region
    # A device whose RAM was never detected still caches one page.
    assert "(budget / PAGE_CACHE_PAGE_SIZE).max(1).min(PAGE_CACHE_MAX_SLOTS)" in region
    assert "if slots == 0 { 1 } else { slots }" in region


def test_the_cache_evicts_and_keeps_a_served_page_over_a_colder_one():
    region = _cache_region()
    assert "fn victim(&mut self, cap: usize) -> usize" in region
    # The page served by get() is the one the hand protects: the referenced mark
    # is set in get() and nowhere else ever sets a page referenced, so the page
    # merely loaded for the read it was loaded for is deliberately left unmarked.
    assert "self.slots[index].referenced = true;" in region
    assert region.count("referenced = true;") == 1
    # The load-path copy that answers the read a page was just loaded for is the
    # second-chance rule's boundary -- it must exist and it must not mark.
    assert "fn copy_slice(&self, index: usize, in_page: usize, n: usize, out: &mut [u8]) -> bool" in region
    assert "fn invalidate(&mut self, inode: u64)" in region
    assert "fn invalidate_range(&mut self, inode: u64, offset: usize, len: usize)" in region
    # The page range a write covers is computed without wrapping.
    assert "offset.saturating_add(len.saturating_sub(1))" in region


def test_every_mutation_of_a_block_backed_file_drops_its_pages():
    # A write drops exactly the pages it covered.
    assert ".invalidate_range(inode_id.0, offset, buf.len());" in VFS
    # A resize drops the whole file's pages, because the file's end moved.
    assert VFS.count(".invalidate(inode_id.0);") >= 4
    # A restore re-creates inodes under persisted ids, so it drops them all.
    assert "self.page_cache.borrow_mut().clear();" in VFS
    assert VFS.count("self.page_cache.borrow_mut().clear();") >= 2


def test_the_cache_is_keyed_by_the_inode_and_not_by_a_path():
    assert "cache.get(inode.0, page_index)" in VFS
    assert "struct CachePage" in VFS
    assert "inode: u64," in VFS


def test_the_cache_never_serves_bytes_past_the_recorded_length():
    # The read is clamped by the inode's own length before the cache is asked.
    assert "let want = core::cmp::min(size - offset, buf.len());" in VFS
    # A page whose backing is shorter than the slice asked for is a miss, not
    # a short answer: the copy out of a cached page is bounded by the bytes the
    # device actually recorded.
    assert "if slot.valid < in_page + n {" in VFS
    # The cached-serve path clamps with the recorded length, computed without
    # wrapping, and only answers a slice that length can cover.
    assert "let avail = slot.valid.saturating_sub(in_page);" in VFS
    assert "if avail >= take {" in VFS
    assert "buf[done..done + take].copy_from_slice(&slot.data[in_page..in_page + take]);" in VFS


def test_the_cache_cannot_abort_the_kernel_on_a_full_heap():
    region = _cache_region()
    assert "try_reserve_exact(PAGE_CACHE_PAGE_SIZE)" in region
    assert "alloc::vec![0u8; PAGE_CACHE_PAGE_SIZE]" not in region


def test_the_page_cache_adds_no_crate_and_no_ambient_authority():
    region = _cache_region()
    assert "extern crate" not in VFS
    assert "use lru" not in VFS
    assert "use hashbrown" not in VFS
    # The cache is reached only from inside the VFS, which checks the
    # caller's capability before it reads anything.
    assert "fn read_positioned(" in VFS
    assert "find_capability_for_object(CapabilityType::FileSystemRead, Rights::READ, handle.inode_id.0)" in VFS


def test_the_panic_handler_takes_no_blocking_lock():
    handler = MAIN[MAIN.index("#[panic_handler]"):]
    assert "try_lock()" in handler
    assert ".lock()" not in handler
