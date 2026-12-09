/* ZCU102 board layout -- NOT the QEMU one (link.ld puts RAM at 0x8000_0000,
   which is QEMU virt's RAM base and does not exist on our SoC).

   On the real SoC (hw/pulsarv_zcu102_top.vhd) the CV32E40S boots from
   boot_addr_i = 0x0000_0000, and hw/obi_decoder.vhd maps 0x0000_0000 to the
   unified instruction+data BRAM (hw/unified_bram.vhd, DEPTH_WORDS = 16384 =
   64 KiB). Instruction fetch and data both reach that same memory, so one
   linked image at 0x0 covers .text/.rodata/.data/.bss/stack.

   Stack is 8 KiB here, not the 64 KiB of the QEMU script: the whole board
   memory is 64 KiB, so a 64 KiB stack could not fit alongside the ~14 KiB
   image. Keep the symbol names start.S expects (_bss_start/_bss_end/
   _stack_top). */
OUTPUT_ARCH(riscv)
ENTRY(_start)

MEMORY {
  RAM (rwxa) : ORIGIN = 0x00000000, LENGTH = 64K
}

SECTIONS {
  . = 0x00000000;

  .text : {
    *(.text.init)      /* _start must land on the reset vector at 0x0 */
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
  . += 8K;
  _stack_top = .;

  _heap_start = .;

  /* The journal is update-critical memory at a FIXED address, as it would be
     on a real part: the verifier's reference names it by address
     (verifier/platform_zcu102.json), so it must not move when the code
     grows. NOLOAD: it is state, not part of the image. */
  ASSERT(_stack_top <= 0x0000C000, "firmware + stack overlaps the pinned journal")
  .journal 0x0000C000 (NOLOAD) : {
    KEEP(*(.journal))
  } > RAM
  ASSERT(ADDR(.journal) == 0x0000C000 && SIZEOF(.journal) == 0x1000,
         "journal is not the pinned 4 KiB region at 0xC000")

  /* fail the link (rather than silently truncating the .mem image) if the
     firmware outgrows the BRAM */
  ASSERT(ADDR(.journal) + SIZEOF(.journal) <= 0x00010000,
         "journal exceeds the 64 KiB BRAM")
}
