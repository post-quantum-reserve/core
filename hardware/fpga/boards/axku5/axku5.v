// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Draft wrapper of pow_uart for the ALINX AXKU5 (XCKU5P-2FFVB676I). It has not been built with
// Vivado or tried on a card. See README.md.
//
// The clock comes from the card's 200 MHz oscillator. CLOCK_DIVIDE sets the design's clock:
// 1200 MHz / CLOCK_DIVIDE. The default is 100 MHz, because the card's 25 A core supply and not the
// logic is the limit. Read README.md before you raise it.
//
// Key 1 resets the design. LED 1 is on while the design runs, and LED 2 blinks with its clock.

`default_nettype none

module axku5 #(
    parameter integer CLOCK_DIVIDE = 12,
    parameter integer BAUD = 115_200
) (
    input  wire       sys_clk_p,
    input  wire       sys_clk_n,
    input  wire       key1_n,
    input  wire       uart_rxd,
    output wire       uart_txd,
    output wire [1:0] led
);
    localparam integer CLOCK_HZ = 1_200_000_000 / CLOCK_DIVIDE;
    localparam integer CLOCKS_PER_BIT = (CLOCK_HZ + BAUD / 2) / BAUD;

    // Pins of this bank reach a clock manager only through a global buffer (UG572).
    wire osc_pin, osc, feedback, clk_mmcm, clk, locked;
    IBUFDS osc_input (.I(sys_clk_p), .IB(sys_clk_n), .O(osc_pin));
    BUFG osc_buffer (.I(osc_pin), .O(osc));

    // 200 MHz * 6 is an oscillator frequency of 1200 MHz.
    MMCME4_BASE #(
        .CLKIN1_PERIOD(5.0),
        .DIVCLK_DIVIDE(1),
        .CLKFBOUT_MULT_F(6.0),
        .CLKOUT0_DIVIDE_F(CLOCK_DIVIDE)
    ) mmcm (
        .CLKIN1(osc),
        .CLKFBIN(feedback),
        .CLKFBOUT(feedback),
        .CLKOUT0(clk_mmcm),
        .LOCKED(locked),
        .PWRDWN(1'b0),
        .RST(1'b0)
    );
    BUFG clk_buffer (.I(clk_mmcm), .O(clk));

    // In reset until the clock is stable, and while the key is pressed.
    (* ASYNC_REG = "TRUE" *) reg [2:0] run = 3'b000;
    always @(posedge clk) run <= {run[1:0], locked & key1_n};
    wire rst = !run[2];

    reg [25:0] blink = 26'd0;
    always @(posedge clk) blink <= blink + 26'd1;
    assign led = {blink[25], run[2]};

    pow_uart #(
        .CORES(1),
        .CLOCKS_PER_BIT(CLOCKS_PER_BIT[15:0]),
        .IDLE_CLOCKS(15_360 * CLOCKS_PER_BIT)  // 133 ms at 115,200 baud
    ) miner (
        .clk(clk),
        .rst(rst),
        .rx (uart_rxd),
        .tx (uart_txd)
    );
endmodule

`default_nettype wire
