/* Inter OS — RISC-V 64 Sovereign Microkernel Linker Script */
OUTPUT_ARCH(riscv)
ENTRY(_start)

SECTIONS
{
    /* QEMU virt InterOS RISC-V Firmware default kernel load address */
    . = 0x80200000;

    _kernel_start = .;

    .text : ALIGN(4K) {
        *(.text.entry)
        *(.text .text.*)
    }

    . = ALIGN(4K);

    .rodata : ALIGN(4K) {
        *(.rodata .rodata.*)
        *(.srodata .srodata.*)
    }

    . = ALIGN(4K);

    .data : ALIGN(4K) {
        *(.data .data.*)
        *(.sdata .sdata.*)
    }

    . = ALIGN(4K);

    .bss : ALIGN(4K) {
        __bss_start = .;
        *(.bss .bss.*)
        *(.sbss .sbss.*)
        *(COMMON)
        __bss_end = .;
    }

    . = ALIGN(4K);
    _kernel_end = .;

    /* Kernel boot stack (256 KiB). WHY enlarged from 64 KiB (G-1 increment
     * 1e): the net binding's probe frame — the ~60 KiB VirtioNetDevice
     * struct (two 4 KiB-aligned queue regions + two 24.5 KiB packet pools,
     * kernel-aarch64/kernel-core/src/net/virtio_net.rs) built in the caller's
     * frame before it is moved to its permanent static — runs on this stack
     * at kmain's depth (kernel-riscv64/src/net_bind.rs, "Stack arithmetic").
     * The kmain frame itself measures 496 bytes on the shipped ELF, so the
     * probe chain is ~58.5 KiB and a 64 KiB stack would leave ~5 KiB of
     * margin — too thin for the repo's own standard. 256 KiB matches the
     * AArch64 boot stack's documented budget (kernel-aarch64/linker.ld, whose
     * own enlargement WHY this mirrors) and restores ~195 KiB of headroom.
     * The reservation is a bare location-counter advance after _kernel_end:
     * no loadable section grows, the 64 MiB heap is an independent .bss
     * static (allocator.rs HEAP_SPACE), and QEMU loads the kernel at
     * 0x80200000 with 1 GiB of RAM above it. */
    . = ALIGN(4K);
    __stack_bottom = .;
    . += 0x40000;
    __stack_top = .;
}
