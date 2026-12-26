// SPDX-License-Identifier: MIT OR Apache-2.0
//
// BLAKE3 quarter round (BLAKE3 paper, 2.2), one result per clock, 4 clocks of latency.
//
// Every stage is one XOR and one 32-bit addition. `y` is read two clocks after the other inputs.
// The last XOR of the quarter round follows the last register, so it shares a stage with the first
// addition of the next one.

`default_nettype none

module blake3_g (
    input  wire        clk,
    input  wire [31:0] a,
    input  wire [31:0] b,
    input  wire [31:0] c,
    input  wire [31:0] d,
    input  wire [31:0] x,
    input  wire [31:0] y,
    output wire [31:0] qa,
    output wire [31:0] qb,
    output wire [31:0] qc,
    output wire [31:0] qd
);
    reg [31:0] a1, b1, c1, d1;
    reg [31:0] a2, b2, c2, d2;
    reg [31:0] a3, b3, c3, d3;
    reg [31:0] a4, b4, c4, d4;

    wire [31:0] da1 = d1 ^ a1;
    wire [31:0] d1r = {da1[15:0], da1[31:16]};  // >>> 16
    wire [31:0] bc2 = b2 ^ c2;
    wire [31:0] b2r = {bc2[11:0], bc2[31:12]};  // >>> 12
    wire [31:0] da3 = d3 ^ a3;
    wire [31:0] d3r = {da3[7:0], da3[31:8]};  // >>> 8
    wire [31:0] bc4 = b4 ^ c4;

    always @(posedge clk) begin
        a1 <= a + b + x;
        b1 <= b;
        c1 <= c;
        d1 <= d;

        a2 <= a1;
        b2 <= b1;
        c2 <= c1 + d1r;
        d2 <= d1r;

        a3 <= a2 + b2r + y;
        b3 <= b2r;
        c3 <= c2;
        d3 <= d2;

        a4 <= a3;
        b4 <= b3;
        c4 <= c3 + d3r;
        d4 <= d3r;
    end

    assign qa = a4;
    assign qb = {bc4[6:0], bc4[31:7]};  // >>> 7
    assign qc = c4;
    assign qd = d4;
endmodule

`default_nettype wire
