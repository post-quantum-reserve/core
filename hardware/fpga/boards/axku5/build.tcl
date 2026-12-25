# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Builds the AXKU5 draft with Vivado, whose free edition supports this chip:
#
#     vivado -mode batch -source boards/axku5/build.tcl
#     vivado -mode batch -source boards/axku5/build.tcl -tclargs 10     # 1200 / 10 = 120 MHz
#
# The results are in build/axku5. There is no bitstream if the timing is not met. Read power.txt before
# you load it: README.md says what to look for.

set divide 12
if {$argc > 0} { set divide [lindex $argv 0] }

set board [file dirname [file normalize [info script]]]
set root [file dirname [file dirname $board]]
set out [file join $root build axku5]
file mkdir $out

read_verilog {*}[glob [file join $root rtl *.v]]
read_verilog [file join $board axku5.v]
read_xdc [file join $board axku5.xdc]
synth_design -top axku5 -part xcku5p-ffvb676-2-i -generic CLOCK_DIVIDE=$divide
opt_design
place_design
phys_opt_design
route_design

write_checkpoint -force [file join $out routed.dcp]
report_utilization -file [file join $out utilization.txt]
report_timing_summary -file [file join $out timing.txt]
# Hashing flips about half of all registers in each clock. Vivado's default is an eighth.
set_switching_activity -default_toggle_rate 50
report_power -file [file join $out power.txt]
report_drc -file [file join $out drc.txt]

foreach check {setup hold} {
    set path [get_timing_paths -$check -max_paths 1]
    set slack [get_property SLACK $path]
    puts "Worst $check slack: $slack ns"
    if {$slack < 0} { error "The $check timing is not met, so there is no bitstream" }
}
write_bitstream -force [file join $out axku5.bit]
