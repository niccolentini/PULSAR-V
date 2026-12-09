# Out-of-context synthesis of the PULSAR-V hardware (IOPU + AXI guard) for the
# ZCU102 part. Produces area (LUT/FF) and a timing summary: the cost of the
# PULSAR-V hardware.
#   vivado -mode batch -source synth_iopu.tcl [-tclargs IOPU_SRC TAG]
# IOPU_SRC defaults to iopu.vhd; TAG is appended to the report names.
set part xczu9eg-ffvb1156-2-e
set src [expr {[llength $argv] > 0 ? [lindex $argv 0] : "iopu.vhd"}]
set tag [expr {[llength $argv] > 1 ? [lindex $argv 1] : ""}]

create_project -in_memory -part $part
read_vhdl -vhdl2008 $src
read_vhdl -vhdl2008 iopu_axi_guard.vhd
read_vhdl -vhdl2008 pulsarv_iopu_top.vhd

synth_design -top pulsarv_iopu_top -part $part -mode out_of_context

# constrain a 200 MHz clock to get a real timing slack / Fmax number
create_clock -name aclk -period 5.000 [get_ports ACLK]

report_utilization      -file util_iopu${tag}.rpt
report_timing_summary   -file timing_iopu${tag}.rpt -max_paths 5

# console summary
puts "==== PULSAR-V IOPU+guard utilization ===="
report_utilization
puts "==== WNS (setup slack, OOC default clock) ===="
report_timing_summary -max_paths 1
