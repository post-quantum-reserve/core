// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Just enough of the chip's own cells to simulate boards/axku5/axku5.v. The clock manager passes its
// input clock on unchanged: a simulation shows nothing about the real frequency.

`default_nettype none

/* verilator lint_off DECLFILENAME */
/* verilator lint_off UNUSEDSIGNAL */
/* verilator lint_off UNUSEDPARAM */

module IBUFDS (input wire I, input wire IB, output wire O);
    assign O = I;
endmodule

module BUFG (input wire I, output wire O);
    assign O = I;
endmodule

module MMCME4_BASE #(
    parameter real CLKIN1_PERIOD = 0.0,
    parameter integer DIVCLK_DIVIDE = 1,
    parameter real CLKFBOUT_MULT_F = 5.0,
    parameter real CLKOUT0_DIVIDE_F = 1.0
) (
    input  wire CLKIN1,
    input  wire CLKFBIN,
    input  wire PWRDWN,
    input  wire RST,
    output wire CLKFBOUT,
    output wire CLKOUT0,
    output wire LOCKED
);
    reg [4:0] wait_clocks = 5'd31;
    always @(posedge CLKIN1) if (wait_clocks != 0) wait_clocks <= wait_clocks - 5'd1;
    assign LOCKED = wait_clocks == 0;
    assign CLKOUT0 = CLKIN1;
    assign CLKFBOUT = CLKIN1;
endmodule

/* verilator lint_on UNUSEDPARAM */
/* verilator lint_on UNUSEDSIGNAL */
/* verilator lint_on DECLFILENAME */

`default_nettype wire
