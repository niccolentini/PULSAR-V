# Out-of-context synthesis of the CV32E40S core for the ZCU102 part, to report
# the soft CPU's area (context for the PULSAR-V hardware overhead). Requires the
# CV32E40S clone at ../cv32e40s (git clone https://github.com/openhwgroup/cv32e40s).
#   vivado -mode batch -source synth_core.tcl [-tclargs NREGIONS]
# NREGIONS (default 16, as in the SoC) sets PMP_NUM_REGIONS; the SoC's other
# PMP generic, PMP_GRANULARITY = 0, is applied as well. Running it with 16 and
# with 0 gives the PMP's own cost as the difference of two reports.
#
# Synthesis needs the OpenHW technology cells from bhv/ (they define the modules
# cv32e40s_sffr / cv32e40s_sffs / cv32e40s_clock_gate): the filter below KEEPS
# those and drops assertions (sva), RVFI, logging, and the bhv top wrapper.
set part xczu9eg-ffvb1156-2-e
set nreg [expr {[llength $argv] > 0 ? [lindex $argv 0] : 16}]
set core [file normalize [file join [pwd] .. cv32e40s]]
set rtldir [file join $core rtl]

create_project -in_memory -part $part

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

synth_design -top cv32e40s_core -part $part -mode out_of_context \
             -include_dirs [file join $rtldir include] \
             -generic PMP_NUM_REGIONS=$nreg -generic PMP_GRANULARITY=0

report_utilization -file util_core_pmp${nreg}.rpt
puts "==== CV32E40S core utilization ===="
report_utilization
