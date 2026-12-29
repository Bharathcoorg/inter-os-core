/* Inter OS — AArch64 Sovereign Smartphone Microkernel Linker Script */
OUTPUT_ARCH(aarch64)
ENTRY(_start)

SECTIONS
{
    /* Physical load address for mobile ARM64 platforms (RAM Base 0x40000000 + 512KB offset) */
    . = 0x40080000;

    _kernel_start = .;

    /* Standard ARM64 Linux / Android Boot Header (64 bytes).
     *
     * The header must share a loadable segment with the entry code: a boot
     * protocol loader jumps to the image base and relies on `code0` branching
     * to offset 0x40. Any alignment padding or segment break between the header
     * and the first instruction sends that branch into padding. Emitting the
     * header as the first 64 bytes of .text keeps the image conformant.
     */
    .text : {
        /* code0: Branch to _start (b 0x40) */
        LONG(0x14000010);
        /* code1: NOP */
        LONG(0xd503201f);
        /* text_offset: 0x80000 (512 KiB) */
        QUAD(0x00080000);
        /* image_size: Total kernel image size */
        QUAD(_kernel_end - _kernel_start);
        /* flags: 4KB page size, little-endian, anywhere in RAM */
        QUAD(0x02);
        /* res2, res3, res4 */
        QUAD(0);
        QUAD(0);
        QUAD(0);
        /* magic: "ARM\x64" = 0x644d5241 */
        LONG(0x644d5241);
        /* res5 */
        LONG(0);

        *(.text.boot)
        *(.text .text.*)
    }

    . = ALIGN(4K);

    .rodata : ALIGN(4K) {
        *(.rodata .rodata.*)
    }

    . = ALIGN(4K);

    .data : ALIGN(4K) {
        __data_start = .;
        *(.data .data.*)
        __data_end = .;
    }

    . = ALIGN(4K);

    .bss : ALIGN(4K) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        __bss_end = .;
    }

    . = ALIGN(16);

    /* NOLOAD: the stack is scratch memory, not image content. A PROGBITS
     * section here would force the linker to materialize the preceding .bss
     * zeros into the file, and every binary linked with this script (the
     * kernels and all userspace daemons) would carry megabytes of dead zeros. */
    .stack (NOLOAD) : ALIGN(16) {
        /* 256 KiB Primordial Boot Stack (CPU 0). WHY enlarged from 64 KiB:
         * the boot path now runs the signed boot-integrity metadata
         * verification chain on this stack (kernel_main frame ~29.9 KiB +
         * the ML-DSA-65 verify chain measured at ~123.3 KiB peak on the
         * shipped ELF), which does not fit 64 KiB. The reservation is
         * NOLOAD scratch: every consumer (entry sp init, the secondary
         * stack arena bounds, the boot-header image_size window) derives
         * from these linker symbols, so enlarging the window moves them
         * together and keeps QEMU's DTB/initrd placement outside the
         * declared image. */
        . += 0x40000;
        __stack_top = .;
        __secondary_stacks_start = .;
        . += 0x70000; /* 64 KiB per Secondary Core (cores 1..7: 7 * 64 KiB = 448 KiB) */
        __secondary_stacks_end = .;
        __secondary_stack_top = .;
    }

    . = ALIGN(4K);
    _kernel_end = .;
}
