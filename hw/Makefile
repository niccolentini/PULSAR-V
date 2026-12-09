# Simulate the IOPU with GHDL. `make sim` builds + runs the self-checking TB.
GHDL   ?= ghdl
VIVADO ?= vivado
STD    := --std=08

RTL  := iopu.vhd iopu_axi_guard.vhd

all: sim sim-guard sim-obi sim-decoder sim-dma-attack sim-bram-init sim-attest-enforce sim-ps-attacker sim-reset-window sim-lock-hole sim-commit-latch

# IOPU register/enforcement unit tests
sim:
	$(GHDL) -a $(STD) $(RTL) tb_iopu.vhd
	$(GHDL) -e $(STD) tb_iopu
	$(GHDL) -r $(STD) tb_iopu --assert-level=error --stop-time=5us

# End-to-end: DMA master -> guard -> memory, denied write blocked with DECERR
sim-guard:
	$(GHDL) -a $(STD) $(RTL) tb_iopu_guard.vhd
	$(GHDL) -e $(STD) tb_iopu_guard
	$(GHDL) -r $(STD) tb_iopu_guard --assert-level=error --stop-time=5us

# CPU path: OBI master -> bridge -> AXI-Lite -> IOPU register read/write
sim-obi:
	$(GHDL) -a $(STD) iopu.vhd obi_axil_bridge.vhd tb_obi_bridge.vhd
	$(GHDL) -e $(STD) tb_obi_bridge
	$(GHDL) -r $(STD) tb_obi_bridge --assert-level=error --stop-time=5us

# CPU-side address decode: RAM/SLOT/UART/IOPU/DMA window steering + response mux
sim-decoder:
	$(GHDL) -a $(STD) obi_decoder.vhd tb_obi_decoder.vhd
	$(GHDL) -e $(STD) tb_obi_decoder
	$(GHDL) -r $(STD) tb_obi_decoder --assert-level=error --stop-time=5us

# Full attack/defense chain on the new SoC stubs: axi_dma_stub -> guard -> slot_dpram
sim-dma-attack:
	$(GHDL) -a $(STD) -frelaxed iopu.vhd iopu_axi_guard.vhd axi_dma_stub.vhd dp_byte_ram.vhd slot_dpram.vhd tb_dma_attack.vhd
	$(GHDL) -e $(STD) -frelaxed tb_dma_attack
	$(GHDL) -r $(STD) -frelaxed tb_dma_attack --assert-level=error --stop-time=10us

# Firmware image really lands in the BRAM, lanes reassembled correctly.
# Skips cleanly if firmware/pulsarv_hw.mem has not been built yet.
sim-bram-init:
	$(GHDL) -a $(STD) -frelaxed dp_byte_ram.vhd unified_bram.vhd tb_bram_init.vhd
	$(GHDL) -e $(STD) -frelaxed tb_bram_init
	$(GHDL) -r $(STD) -frelaxed tb_bram_init --assert-level=error --stop-time=5us

# Area of the two gates, out of context, from source. The area figures in the
# README are read from these reports:
#   util_iopu.rpt           IOPU + write guard + commit latch (current RTL)
#   util_iopu_prelatch.rpt  the same before the latch (area_iopu_prelatch.vhd)
#   util_core_pmp16.rpt     CV32E40S with the SoC's 16 PMP regions
#   util_core_pmp0.rpt      CV32E40S with none
area:
	$(VIVADO) -mode batch -notrace -source synth_iopu.tcl
	$(VIVADO) -mode batch -notrace -source synth_iopu.tcl -tclargs area_iopu_prelatch.vhd _prelatch
	$(VIVADO) -mode batch -notrace -source synth_core.tcl -tclargs 16
	$(VIVADO) -mode batch -notrace -source synth_core.tcl -tclargs 0

# Full ZCU102 build: synth + place + route + bitstream (needs the firmware
# image: make -C ../firmware hw mem). Produces a .bit to load over PCAP.
impl:
	$(VIVADO) -mode batch -notrace -source impl_zcu102.tcl

# ATTESTED == ENFORCED: the registers the verifier appraises are the same
# state that gates DMA (no shadow register bank).
sim-attest-enforce:
	$(GHDL) -a $(STD) -frelaxed iopu.vhd tb_attest_enforce.vhd
	$(GHDL) -e $(STD) -frelaxed tb_attest_enforce
	$(GHDL) -r $(STD) -frelaxed tb_attest_enforce --assert-level=error --stop-time=20us

# Reset inside the commit->attestation window: the escape the sufficiency
# argument has to exclude. A reset clears LOCK, so the gate becomes
# reconfigurable while both config snapshots still agree; the reset counter is
# what makes that detectable. Cannot be run on the board, which has no
# non-volatile commit state.
sim-reset-window:
	$(GHDL) -a $(STD) -frelaxed iopu.vhd tb_reset_window.vhd
	$(GHDL) -e $(STD) -frelaxed tb_reset_window
	$(GHDL) -r $(STD) -frelaxed tb_reset_window --assert-level=error --stop-time=20us

# LOCK must cover CTRL, not just the region table. The reset-window escape
# above needs a reset to clear the lock; this one needs none -- a single store
# to CTRL disabled the gate, and the adversary reconfigured, let the external
# write land, restored the table and re-locked with both snapshots identical
# and the reset counter unmoved. Neither tb_iopu nor tb_attest_enforce asserts
# that this is refused (the latter cannot: attested == enforced still holds
# while the unit is off), so it has its own testbench.
sim-lock-hole:
	$(GHDL) -a $(STD) -frelaxed iopu.vhd tb_ctrl_lock_hole.vhd
	$(GHDL) -e $(STD) -frelaxed tb_ctrl_lock_hole
	$(GHDL) -r $(STD) -frelaxed tb_ctrl_lock_hole --assert-level=error --stop-time=20us

# The gate records its own commit. cfg@T_a and rst@T_a are read live, but
# cfg@T_c cannot be re-read at attestation time, so it must not come from
# firmware. A one-shot COMMIT
# strobe latches CTRL, RSTCOUNT and the region table into a read-only shadow
# bank at (live address + 0x80), so the verifier compares two hardware values
# and firmware supplies neither.
sim-commit-latch:
	$(GHDL) -a $(STD) -frelaxed iopu.vhd tb_commit_latch.vhd
	$(GHDL) -e $(STD) -frelaxed tb_commit_latch
	$(GHDL) -r $(STD) -frelaxed tb_commit_latch --assert-level=error --stop-time=20us

# EXTERNAL attacker: ARM-style AXI4 master -> ps_axi_attacker -> guard -> slot.
# The threat-model-realistic version of sim-dma-attack: the corrupting master
# is not the attested CPU and is never programmed by it.
sim-ps-attacker:
	$(GHDL) -a $(STD) -frelaxed iopu.vhd iopu_axi_guard.vhd dp_byte_ram.vhd slot_dpram.vhd ps_axi_attacker.vhd tb_ps_attacker.vhd
	$(GHDL) -e $(STD) -frelaxed tb_ps_attacker
	$(GHDL) -r $(STD) -frelaxed tb_ps_attacker --assert-level=error --stop-time=20us

# Vivado OOC synthesis of the PULSAR-V hardware (area/timing)
synth:
	$(VIVADO) -mode batch -notrace -source synth_iopu.tcl
# area of the stock CV32E40S core (needs the clone at ../cv32e40s)
synth-core:
	$(VIVADO) -mode batch -notrace -source synth_core.tcl
# full SoC (core+decoder+bridges+IOPU+guard+DMA/UART stubs+RAM/slot) OOC synth
synth-soc:
	$(VIVADO) -mode batch -notrace -source synth_soc.tcl

TBS := tb_iopu tb_iopu_guard tb_obi_bridge tb_obi_decoder tb_dma_attack \
       tb_bram_init tb_attest_enforce tb_ps_attacker tb_reset_window \
       tb_ctrl_lock_hole tb_commit_latch

clean:
	$(GHDL) --remove $(STD) 2>/dev/null || true
	rm -f *.cf *.o $(TBS) *.rpt *.jou *.log
	rm -rf .Xil

.PHONY: all sim sim-guard sim-obi sim-decoder sim-dma-attack sim-bram-init \
        sim-attest-enforce sim-ps-attacker sim-reset-window sim-lock-hole \
        sim-commit-latch area impl synth synth-core synth-soc clean
