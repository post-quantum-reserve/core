#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Cells of one search pipeline (pow_core) on AMD UltraScale+, counted by Yosys. No vendor tool is
# needed. It takes a few minutes. The count is from before placement and says nothing about speed.
set -eu
cd "$(dirname "$0")/.."
yosys -V
yosys -q -p "
    read_verilog rtl/*.v
    synth_xilinx -family xcup -top pow_core -flatten -noiopad -noclkbuf -nowidelut
    tee -o /dev/stdout stat
"
