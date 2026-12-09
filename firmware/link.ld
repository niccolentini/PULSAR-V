/* QEMU 'virt' RV32: RAM starts at 0x80000000. We run bare-metal in M-mode,
   loaded via -bios none -kernel, so the reset vector lands at _start here. */
OUTPUT_ARCH(riscv)
ENTRY(_start)

MEMORY {
  RAM (rwxa) : ORIGIN = 0x80000000, LENGTH = 128M
}

SECTIONS {
  . = 0x80000000;

  .text : {
    *(.text.init)      /* _start first */
    *(.text .text.*)
  } > RAM

  .rodata : { *(.rodata .rodata.*) } > RAM
  .data   : { *(.data .data.*) }     > RAM

  .bss : {
    _bss_start = .;
    *(.bss .bss.*)
    *(COMMON)
    _bss_end = .;
  } > RAM

  . = ALIGN(16);
  _stack_bottom = .;
  . += 64K;
  _stack_top = .;

  _heap_start = .;

  /* Update-critical regions at FIXED addresses, named by address in the
     verifier's reference (verifier/platform_qemu.json), so they do not move
     between builds or scenario variants. */
  ASSERT(_heap_start <= 0x80400000, "image + stack overlaps the pinned regions")
  .journal 0x80400000 (NOLOAD) : { KEEP(*(.journal)) } > RAM
  .slot    0x80402000 (NOLOAD) : { KEEP(*(.slot)) }    > RAM
  ASSERT(ADDR(.journal) == 0x80400000 && SIZEOF(.journal) == 0x1000,
         "journal is not the pinned 4 KiB region")
  ASSERT(ADDR(.slot) == 0x80402000 && SIZEOF(.slot) == 0x1000,
         "active slot is not the pinned 4 KiB region")
}
