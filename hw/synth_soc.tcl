# Out-of-context synthesis of the FULL PULSAR-V SoC (CV32E40S + decoder +
# bridges + IOPU + guard + attacker DMA stub + UART stub + RAM/slot BRAMs)
# for the ZCU102 part. Real connectivity check + area/timing for the whole
# composed design, not just the IOPU add (synth_iopu.tcl) or the bare core
# (synth_core.tcl). Requires the CV32E40S clone at ../cv32e40s.
#   vivado -mode batch -source synth_soc.tcl
set part xczu9eg-ffvb1156-2-e
set core [file normalize [file join [pwd] .. cv32e40s]]
set rtldir [file join $core rtl]

create_project -in_memory -part $part

# CV32E40S core sources, same filter as synth_core.tcl (keep bhv/ tech cells,
# drop assertions/RVFI/logging/the sim-only bhv top wrapper)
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
foreach f $files { read_verilog -sv $f }

# PULSAR-V VHDL: validated blocks + the new SoC glue/memories/stubs
read_vhdl -vhdl2008 iopu.vhd
read_vhdl -vhdl2008 iopu_axi_guard.vhd
read_vhdl -vhdl2008 obi_axil_bridge.vhd
read_vhdl -vhdl2008 obi_decoder.vhd
read_vhdl -vhdl2008 dp_byte_ram.vhd
read_vhdl -vhdl2008 unified_bram.vhd
read_vhdl -vhdl2008 slot_dpram.vhd
read_vhdl -vhdl2008 axil_uart_stub.vhd
read_vhdl -vhdl2008 axi_dma_stub.vhd
read_vhdl -vhdl2008 pulsarv_soc_top.vhd

# parallel synth-optimization workers segfault on this build host; force
# single-threaded synthesis to avoid that path
set_param general.maxThreads 1

synth_design -top pulsarv_soc_top -part $part -mode out_of_context \
             -include_dirs [file join $rtldir include] \
             -directive RuntimeOptimized -flatten_hierarchy none

create_clock -name aclk -period 5.000 [get_ports ACLK]

# synth_design's own internal cross-boundary/area optimization segfaults on
# this build host (a Vivado worker-process crash, reproduced twice) --
# RuntimeOptimized above sidesteps it. opt_design is a separate, later-stage
# netlist optimization pass (different code path); run it here to get a
# meaningful timing number without re-triggering that crash.
opt_design

report_utilization      -file util_soc.rpt
report_timing_summary   -file timing_soc.rpt -max_paths 5

puts "==== PULSAR-V full SoC utilization ===="
report_utilization
puts "==== WNS (setup slack) ===="
report_timing_summary -max_paths 1
