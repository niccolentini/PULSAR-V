# Reset entry for PULSAR-V bare-metal M-mode firmware (QEMU virt RV32).
# Sets up stack, zeroes .bss, calls main(). This stands in for immutable ROM
# handing control to the secure bootloader.

    .section .text.init
    .globl _start
_start:
    # only boot hart 0; park any others
    csrr    t0, mhartid
    bnez    t0, park

    la      sp, _stack_top

    # install machine trap vector (direct mode)
    la      t0, trap_vec
    csrw    mtvec, t0

    # zero .bss
    la      t0, _bss_start
    la      t1, _bss_end
1:  bgeu    t0, t1, 2f
    sw      zero, 0(t0)
    addi    t0, t0, 4
    j       1b
2:
    call    main

park:
    wfi
    j       park

# Minimal M-mode trap handler: mark g_trapped, skip the faulting instruction,
# return. Used to survive the PMP access fault raised by the exploit probe so
# firmware can observe whether the store was blocked.
    .align  2
    .globl  trap_vec
trap_vec:
    addi    sp, sp, -16
    sw      t0, 0(sp)
    sw      t1, 4(sp)
    sw      t2, 8(sp)

    csrr    t0, mepc
    lhu     t1, 0(t0)          # low halfword of faulting instruction
    andi    t2, t1, 3
    li      t1, 3
    beq     t2, t1, 1f
    addi    t0, t0, 2          # compressed (16-bit) instruction
    j       2f
1:  addi    t0, t0, 4          # standard (32-bit) instruction
2:  csrw    mepc, t0

    la      t0, g_trapped
    li      t1, 1
    sw      t1, 0(t0)

    lw      t0, 0(sp)
    lw      t1, 4(sp)
    lw      t2, 8(sp)
    addi    sp, sp, 16
    mret
