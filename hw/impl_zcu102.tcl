# Real ZCU102 implementation: CV32E40S + PULSAR-V SoC + Zynq PS (clock/reset
# only) + real AXI UART Lite, synthesized, placed, routed, and written out as
# a bitstream to be loaded over PCAP from U-Boot (JTAG programming does not
# work on this board; see the README).
#
# Standard project-mode flow (launch_runs), not a manual synth_design call:
# a raw synth_design on IP-containing sources treats create_ip'd modules as
# black boxes unless their own out-of-context synthesis run has been
# triggered, which launch_runs manages automatically (otherwise opt_design
# fails with DRC INBB-3 "black box" errors on psu0/uart0).
#   vivado -mode batch -source impl_zcu102.tcl
set part xczu9eg-ffvb1156-2-e
set core [file normalize [file join [pwd] .. cv32e40s]]
set rtldir [file join $core rtl]

create_project -force pulsarv_zcu102 ./impl_zcu102_proj -part $part

# -- IP: Zynq PS + Clocking Wizard + real AXI UART Lite --
#
# CLOCKING -- the key hardware fact about this board:
# A PCAP-loaded bitstream reprograms ONLY the PL. pl_clk0 is configured by the
# FSBL in the SD card's BOOT.BIN, so what is requested here does NOT change
# the silicon. Measured directly from CRL_APB via
# U-Boot (scripts/read_pl_clk.py): IOPLL FBDIV=45 -> 1500.000 MHz,
# PL0_REF_CTRL DIVISOR0=15 -> pl_clk0 = exactly 100.000 MHz.
#
# 100 MHz is above this design's closure ceiling (the critical path sits inside
# the stock CV32E40S, and PMP_NUM_REGIONS=16 adds address comparators to it),
# so a Clocking Wizard divides pl_clk0 down to the SoC clock below.
#
# The UART must be told the SAME frequency: axi_uartlite fixes its baud divisor
# at build time from C_S_AXI_ACLK_FREQ_HZ (default 100 MHz). Getting this wrong
# is invisible in simulation and shows up only as garbled serial on hardware.
#
# The PS master port M_AXI_HPM0_LPD is enabled so the ARM can act as the
# EXTERNAL attacker against the active slot (hw/ps_axi_attacker.vhd).
set ps_clk_mhz   100                    ;# measured pl_clk0, NOT a request
# 25 MHz, down from 50: enabling PMP_NUM_REGIONS=16 adds address comparators
# on the core's LSU/IF paths, and the critical path was already inside the
# core with only ~0.5 ns of real slack at 50 MHz. The demo is functional, not
# performance-bound, so buy margin rather than fight for it.
set soc_clk_mhz  25                     ;# MMCM output the SoC actually runs on
set uart_clk_hz  [expr {int($soc_clk_mhz * 1000000)}]

create_ip -name zynq_ultra_ps_e -vendor xilinx.com -library ip -version 3.4 -module_name psu0
set_property -dict [list \
    CONFIG.PSU__FPGA_PL0_ENABLE {1} \
    CONFIG.PSU__CRL_APB__PL0_REF_CTRL__FREQMHZ $ps_clk_mhz \
    CONFIG.PSU__USE__M_AXI_GP2 {1} \
    CONFIG.PSU__MAXIGP2__DATA_WIDTH {32} \
  ] [get_ips psu0]

# 100 MHz (measured pl_clk0) -> 25 MHz SoC clock, with `locked` used to hold
# the core in reset until the MMCM is stable.
create_ip -name clk_wiz -vendor xilinx.com -library ip -module_name clkwiz0
set_property -dict [list \
    CONFIG.PRIM_IN_FREQ $ps_clk_mhz.000 \
    CONFIG.CLKOUT1_REQUESTED_OUT_FREQ $soc_clk_mhz.000 \
    CONFIG.USE_LOCKED {true} \
    CONFIG.USE_RESET {false} \
    CONFIG.PRIM_SOURCE {No_buffer} \
  ] [get_ips clkwiz0]

create_ip -name axi_uartlite -vendor xilinx.com -library ip -module_name uart0
set_property -dict [list \
    CONFIG.C_BAUDRATE {115200} \
    CONFIG.C_S_AXI_ACLK_FREQ_HZ $uart_clk_hz \
  ] [get_ips uart0]

generate_target all [get_ips psu0]
generate_target all [get_ips uart0]
generate_target all [get_ips clkwiz0]

# -- CV32E40S core sources, same filter as synth_core.tcl/synth_soc.tcl --
set fh [open [file join $core cv32e40s_manifest.flist] r]
set files {}
foreach ln [split [read $fh] "\n"] {
    set ln [string trim $ln]
    if {![string match "*.sv" $ln] && ![string match "*.v" $ln]} continue
    if {[regexp {sva|rvfi|_log|trace|dbg|helper|cv32e40s_wrapper} $ln]} continue
    regsub {\$\{DESIGN_RTL_DIR\}} $ln $rtldir ln
    lappend files $ln
}
close $fh
foreach f $files { add_files -norecurse $f }
set_property file_type SystemVerilog [get_files *.sv]
set_property include_dirs [file join $rtldir include] [current_fileset]

# -- PULSAR-V VHDL: validated blocks + SoC glue/memories/stubs + real top --
set vhdl_files {
  iopu.vhd iopu_axi_guard.vhd obi_axil_bridge.vhd obi_decoder.vhd
  dp_byte_ram.vhd unified_bram.vhd slot_dpram.vhd axi_dma_stub.vhd
  ps_axi_attacker.vhd pulsarv_zcu102_top.vhd
}
add_files -norecurse $vhdl_files
set_property file_type {VHDL 2008} [get_files -regexp {.*\.vhd$}]

add_files -fileset constrs_1 -norecurse zcu102_pulsarv.xdc

set_property top pulsarv_zcu102_top [current_fileset]
update_compile_order -fileset sources_1

# Bake the firmware into the BRAM: absolute path (synthesis runs in its own
# run directory, so a relative one would not resolve) to the word-per-line hex
# image built by `make -C firmware hw mem`.
set fwmem [file normalize [file join [pwd] .. firmware pulsarv_hw.mem]]
if {![file exists $fwmem]} {
    error "firmware image missing: $fwmem  (run: make -C firmware hw mem)"
}
add_files -norecurse $fwmem
set_property generic "FW_MEM_FILE=$fwmem" [current_fileset]
puts "==== firmware image baked in: $fwmem ===="

set_param general.maxThreads 1
# earlier bare synth_design on the full core+SoC segfaulted Vivado's own
# cross-boundary optimizer at default effort (reproduced twice, see
# synth_soc.tcl history) -- keep synthesis at this safer directive; the
# implementation run below (opt_design/phys_opt_design/place/route) is where
# the real, trustworthy timing number comes from regardless.
set_property STEPS.SYNTH_DESIGN.ARGS.DIRECTIVE RuntimeOptimized [get_runs synth_1]
set_property STEPS.SYNTH_DESIGN.ARGS.FLATTEN_HIERARCHY none [get_runs synth_1]

launch_runs synth_1 -jobs 1
wait_on_run synth_1
if {[get_property PROGRESS [get_runs synth_1]] != "100%"} {
    error "synth_1 did not complete: [get_property STATUS [get_runs synth_1]]"
}

launch_runs impl_1 -to_step write_bitstream -jobs 1
wait_on_run impl_1
if {[get_property PROGRESS [get_runs impl_1]] != "100%"} {
    error "impl_1 did not complete: [get_property STATUS [get_runs impl_1]]"
}

open_run impl_1
report_utilization    -file util_zcu102.rpt
report_timing_summary -file timing_zcu102.rpt -max_paths 5

puts "==== PULSAR-V ZCU102 post-route utilization ===="
report_utilization
puts "==== WNS (post-route, real number) ===="
report_timing_summary -max_paths 1

# The UART's baud divisor is fixed at build time from $uart_clk_hz. If the
# clock actually reaching the UART differs by more than ~2%, the serial link
# is garbled on hardware while every simulation still passes -- so check the
# clock on the UART's own clock pin rather than trusting a name pattern.
puts "==== Clocks (UART baud depends on the one feeding u_uart) ===="
report_clocks
foreach clk [get_clocks] {
    set per [get_property PERIOD $clk]
    if {$per > 0} {
        puts [format "clock %-24s period %7.3f ns = %7.2f MHz" \
              [get_property NAME $clk] $per [expr {1000.0 / $per}]]
    }
}
set uart_clk [get_clocks -quiet -of_objects [get_pins -quiet u_uart/s_axi_aclk]]
if {[llength $uart_clk] == 1} {
    set per [get_property PERIOD $uart_clk]
    set actual_mhz [expr {1000.0 / $per}]
    set uart_mhz [expr {$uart_clk_hz / 1000000.0}]
    set err [expr {abs($actual_mhz - $uart_mhz) / $uart_mhz * 100.0}]
    puts [format "\nUART clock is '%s': %.3f MHz; IP configured for %.3f MHz -> baud error %.2f%%" \
          [get_property NAME $uart_clk] $actual_mhz $uart_mhz $err]
    if {$err > 2.0} {
        puts "  WARNING: >2% off -- serial WILL be garbled. Set soc_clk_mhz/"
        puts "           uart_clk_hz to the frequency above and rebuild."
    } else {
        puts "  OK: within UART tolerance."
    }
} else {
    puts "\nWARNING: could not resolve the clock on u_uart/s_axi_aclk -- verify"
    puts "         the UART baud manually before trusting the serial output."
}

puts "==== BITSTREAM: [glob -nocomplain ./impl_zcu102_proj/pulsarv_zcu102.runs/impl_1/*.bit] ===="
