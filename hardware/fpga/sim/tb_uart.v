// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Talks to pow_uart over its two pins. Input, one action per line in hexadecimal: "0 <byte>" sends a
// byte, "1 <bits>" leaves the line silent for so many bit times, "2 <byte>" sends a byte with a bad
// stop bit, "3 <quarters>" sets the length of the host's bits in quarters of a clock, "4 <bits>" holds
// the reset for so many bit times, "5 0" writes "mark" to the output at once, for a host that takes turns with the
// simulation.
//
// Output: every byte the board sent, one per line, and "reset" when a reset ends. A byte cut off by the
// reset comes before that line, if the reset lasts longer than a byte. Files: +in=<path> +out=<path>.
//
// BOARD = 1 puts the AXKU5 wrapper around pow_uart.
//
// The host's rate differs a little from the board's on real hardware. 64 quarters is exact here.

`default_nettype none

module tb_uart;
    parameter integer CORES = 1;
    parameter integer BOARD = 0;
    localparam integer CLOCKS_PER_BIT = 16;

    integer host_bit = 64;
    // The clock period is 4 time units.
    reg clk = 0;
    always #2 clk = ~clk;

    reg rst = 1;
    reg rx = 1;
    wire tx;

    generate
        if (BOARD != 0) begin : g_board
            /* verilator lint_off UNUSEDSIGNAL */
            wire [1:0] led;
            /* verilator lint_on UNUSEDSIGNAL */
            axku5 #(
                .BAUD(100_000_000 / CLOCKS_PER_BIT)
            ) dut (
                .sys_clk_p(clk),
                .sys_clk_n(~clk),
                .key1_n(~rst),
                .uart_rxd(rx),
                .uart_txd(tx),
                .led(led)
            );
        end else begin : g_uart
            pow_uart #(
                .CORES(CORES),
                .CLOCKS_PER_BIT(CLOCKS_PER_BIT),
                .IDLE_CLOCKS(64 * CLOCKS_PER_BIT)
            ) dut (
                .clk(clk),
                .rst(rst),
                .rx (rx),
                .tx (tx)
            );
        end
    endgenerate

    reg [8*512-1:0] in_path, out_path;
    integer in, out, action, value, i, k;
    reg [7:0] got;

    initial begin
        if (!$value$plusargs("in=%s", in_path) || !$value$plusargs("out=%s", out_path)) $stop;
        in  = $fopen(in_path, "r");
        out = $fopen(out_path, "w");
        #41 rst = 0;
        #401;
        while ($fscanf(in, "%h %h", action, value) == 2) begin
            if (action == 3) begin
                host_bit = value;
            end else if (action == 1) begin
                for (i = 0; i < value; i = i + 1) #(host_bit);
            end else if (action == 4) begin
                rst = 1;
                for (i = 0; i < value; i = i + 1) #(host_bit);
                $fdisplay(out, "reset");
                rst = 0;
            end else if (action == 5) begin
                $fdisplay(out, "mark");
                $fflush(out);
            end else begin
                rx = 0;
                #(host_bit);
                for (i = 0; i < 8; i = i + 1) begin
                    rx = value[i];
                    #(host_bit);
                end
                rx = action != 2;
                #(host_bit);
                rx = 1;
            end
        end
        $fclose(out);
        $finish;
    end

    always begin
        @(negedge tx);
        #(host_bit / 2);
        if (tx !== 1'b0) $fdisplay(out, "bad start bit");
        for (k = 0; k < 8; k = k + 1) begin
            #(host_bit);
            got[k] = tx;
        end
        #(host_bit);
        if (tx !== 1'b1) $fdisplay(out, "bad stop bit");
        $fdisplay(out, "%h", got);
    end
endmodule

`default_nettype wire
