# PULSAR-V firmware — QEMU virt, RV32IMAC, bare-metal M-mode.
CROSS   ?= riscv64-unknown-elf-
CC      := $(CROSS)gcc
OBJCOPY := $(CROSS)objcopy

# RV32IMC + Zicsr + Zifencei to match the CV32E40S soft core (no A extension).
ARCH    := -march=rv32imc_zicsr_zifencei -mabi=ilp32
CFLAGS  := $(ARCH) -mcmodel=medany -nostdlib -nostartfiles -ffreestanding \
           -O2 -Wall -Wextra -g -fno-builtin
LDFLAGS := $(ARCH) -nostdlib -nostartfiles -T link.ld

SRCS_S  := start.S
SRCS_C  := main.c uart.c sha256.c report.c util.c pmp.c iopu.c evidence.c
OBJS    := $(SRCS_S:.S=.o) $(SRCS_C:.c=.o)

TARGET  := pulsarv.elf

QEMU    := qemu-system-riscv32
# smepmp=true exposes mseccfg (ePMP) so the epmp evidence is a real CSR read.
QFLAGS  := -machine virt -cpu rv32,smepmp=true -nographic -bios none -kernel $(TARGET)

all: $(TARGET)

# Header dependencies matter here: report.h defines the struct every module
# shares, so a change to it must rebuild ALL objects. Without this, make leaves
# stale .o files compiled against the old layout and the linked image reads
# fields at the wrong offsets -- which presents as a hang, not a compile error.
HDRS := $(wildcard *.h)

%.o: %.S $(HDRS)
	$(CC) $(CFLAGS) -c $< -o $@

%.o: %.c $(HDRS)
	$(CC) $(CFLAGS) -c $< -o $@

$(TARGET): $(OBJS) link.ld
	$(CC) $(LDFLAGS) $(OBJS) -o $@
	python3 tools/check_platform.py $@ ../verifier/platform_qemu.json

# run; exits via SiFive test finisher. Ctrl-A X to force-quit if needed.
run: $(TARGET)
	$(QEMU) $(QFLAGS)

# weakened build: PMP journal entry app-writable + unlocked
WEAK := pulsarv_weak.elf
weak: $(WEAK)
$(WEAK): $(SRCS_S) $(SRCS_C) link.ld $(HDRS)
	$(CC) $(CFLAGS) -DPULSAR_WEAKEN_PMP -T link.ld $(SRCS_S) $(SRCS_C) -o $@

# TOCTOU build: journal entry Read-only but UNLOCKED (looks fine to role-only
# attestation; exploitable + caught by PULSAR-V lock/freshness claims)
TOCTOU := pulsarv_toctou.elf
toctou: $(TOCTOU)
$(TOCTOU): $(SRCS_S) $(SRCS_C) link.ld $(HDRS)
	$(CC) $(CFLAGS) -DPULSAR_JOURNAL_UNLOCKED -T link.ld $(SRCS_S) $(SRCS_C) -o $@

# DMA-open build: IOPU leaves the active slot DMA-writable -> post-commit DMA
# corruption lands; invisible to P0-P3, caught only at P4 (IOPMP evidence)
DMAOPEN := pulsarv_dmaopen.elf
dmaopen: $(DMAOPEN)
$(DMAOPEN): $(SRCS_S) $(SRCS_C) link.ld $(HDRS)
	$(CC) $(CFLAGS) -DPULSAR_IOPU_OPEN -T link.ld $(SRCS_S) $(SRCS_C) -o $@

# DMA-TOCTOU build: IOPU left unlocked; attacker widens the slot to DMA-writable
# AFTER the commit measurement. Caught by IOPMP freshness (commit vs attest).
IOTOCTOU := pulsarv_iotoctou.elf
iotoctou: $(IOTOCTOU)
$(IOTOCTOU): $(SRCS_S) $(SRCS_C) link.ld $(HDRS)
	$(CC) $(CFLAGS) -DPULSAR_IOPU_TOCTOU -T link.ld $(SRCS_S) $(SRCS_C) -o $@

# DMA-tidied build: IOPU left open and unlocked at the commit, then restored to
# read-only and locked before attestation. Caught only by IOPMP freshness
# (the latched commit-time configuration differs from the live one).
IOTIDY := pulsarv_iotidy.elf
iotidy: $(IOTIDY)
$(IOTIDY): $(SRCS_S) $(SRCS_C) link.ld $(HDRS)
	$(CC) $(CFLAGS) -DPULSAR_IOPU_TIDY -T link.ld $(SRCS_S) $(SRCS_C) -o $@

# ZCU102 board addresses, as assigned in hw/impl_zcu102.tcl
UART_BASE ?= 0x40600000
IOPU_BASE ?= 0x40000000
SLOT_BASE ?= 0xC0000000
DMA_BASE  ?= 0x40400000
HWDEFS := -DPULSAR_HW -DUART_BASE=$(UART_BASE)U -DIOPU_BASE=$(IOPU_BASE)U \
          -DSLOT_BASE=$(SLOT_BASE)U -DDMA_BASE=$(DMA_BASE)U

# Unified board payload: one image, runtime scenario menu (defended/open/toctou),
# real IOPU MMIO + the SoC's own AXI bus master, signed report over UART.
# Board build uses link_hw.ld (RAM at 0x0, 64 KiB -- the real SoC map, not
# QEMU's 0x8000_0000). No DMA driver is linked: the attacking master is the
# ARM PS, which this firmware never programs (hw/ps_axi_attacker.vhd).
HWELF := pulsarv_hw.elf
HW_C  := uart_hw.c sha256.c report.c util.c pmp.c iopu.c evidence.c hw_main.c
hw: $(HWELF)
$(HWELF): start.S $(HW_C) link_hw.ld $(HDRS)
	$(CC) $(CFLAGS) $(HWDEFS) -T link_hw.ld start.S $(HW_C) -o $@
	python3 tools/check_platform.py $@ ../verifier/platform_zcu102.json --macro SLOT_BASE=$(SLOT_BASE)

# Board memory image: ELF -> raw binary -> 32-bit-word hex, one word per line,
# which hw/dp_byte_ram.vhd reads to preload the BRAM at bitstream build time.
FWMEM := pulsarv_hw.mem
mem: $(FWMEM)
$(FWMEM): $(HWELF)
	$(OBJCOPY) -O binary $(HWELF) pulsarv_hw.bin
	python3 tools/bin2mem.py pulsarv_hw.bin $(FWMEM) 16384

clean:
	rm -f $(OBJS) $(TARGET) $(WEAK) $(TOCTOU) $(DMAOPEN) $(IOTOCTOU) $(IOTIDY) $(HWELF) \
	      $(FWMEM) pulsarv_hw.bin

.PHONY: all run weak toctou dmaopen iotoctou iotidy hw mem clean
