// SPDX-License-Identifier: MIT OR Apache-2.0
//
// BLAKE3 compression (BLAKE3 paper, 2.2), unrolled: one block per clock, 56 clocks of latency.
//
// Bytes and words are little-endian on every bus: word i of a block is m[32*i +: 32].
//
// `m` must hold still while its blocks are in flight. That is what saves registers: in a miner only
// the 64-bit counter changes from clock to clock. With COUNTER = 1 the counter replaces message
// words 6 and 7 and may change every clock.
//
// The chunk counter is always 0, because a header fits in one chunk. The output is the truncated
// one, v[0..8] ^ v[8..16], which does not need the input chaining value again.

`default_nettype none

module blake3_compress #(
    parameter COUNTER = 0,
    parameter [31:0] BLOCK_LEN = 64,
    parameter [31:0] FLAGS = 0
) (
    input  wire         clk,
    input  wire [255:0] cv,
    /* verilator lint_off UNUSEDSIGNAL */
    // Words 6 and 7 of m are not read when COUNTER = 1, and counter is not read when it is 0.
    input  wire [511:0] m,
    input  wire [ 63:0] counter,
    /* verilator lint_on UNUSEDSIGNAL */
    output wire [255:0] out
);
    // Message word read at position `pos` of round `round`: Table 2 applied `round` times.
    function integer schedule(input integer round, input integer pos);
        integer i;
        begin
            schedule = pos;
            for (i = 0; i < round; i = i + 1)
            case (schedule)
                0: schedule = 2;
                1: schedule = 6;
                2: schedule = 3;
                3: schedule = 10;
                4: schedule = 7;
                5: schedule = 0;
                6: schedule = 4;
                7: schedule = 13;
                8: schedule = 1;
                9: schedule = 11;
                10: schedule = 12;
                11: schedule = 5;
                12: schedule = 9;
                13: schedule = 14;
                14: schedule = 15;
                default: schedule = 8;
            endcase
        end
    endfunction

    // delayed[t] is the counter as it was t clocks ago.
    wire [63:0] delayed[0:55];
    assign delayed[0] = counter;

    genvar t, r, half, i;
    generate
        for (t = 1; t < 56; t = t + 1) begin : g_delay
            reg [63:0] q;
            always @(posedge clk) q <= delayed[t-1];
            assign delayed[t] = q;
        end
    endgenerate

    // v[16*h + i] is word i of the state before half round h. An even h is about to do the columns
    // of round h/2, an odd one its diagonals.
    wire [31:0] v[0:16*15-1];
    generate
        for (i = 0; i < 8; i = i + 1) begin : g_cv
            assign v[i] = cv[32*i+:32];
        end
    endgenerate
    assign v[8]  = 32'h6a09e667;
    assign v[9]  = 32'hbb67ae85;
    assign v[10] = 32'h3c6ef372;
    assign v[11] = 32'ha54ff53a;
    assign v[12] = 32'd0;
    assign v[13] = 32'd0;
    assign v[14] = BLOCK_LEN;
    assign v[15] = FLAGS;

    generate
        for (r = 0; r < 7; r = r + 1) begin : g_round
            for (half = 0; half < 2; half = half + 1) begin : g_half
                for (i = 0; i < 4; i = i + 1) begin : g_g
                    localparam integer IN = 16 * (2 * r + half);
                    localparam integer OUT = IN + 16;
                    localparam integer B = 4 + (i + half) % 4;
                    localparam integer C = 8 + (i + 2 * half) % 4;
                    localparam integer D = 12 + (i + 3 * half) % 4;
                    localparam integer X = schedule(r, 8 * half + 2 * i);
                    localparam integer Y = schedule(r, 8 * half + 2 * i + 1);
                    localparam integer TX = 8 * r + 4 * half;  // clock at which g reads x
                    localparam integer TY = TX + 2;

                    wire [31:0] x, y;
                    if (COUNTER != 0 && (X == 6 || X == 7)) begin : g_x_counter
                        assign x = delayed[TX][32*(X-6)+:32];
                    end else begin : g_x_static
                        assign x = m[32*X+:32];
                    end
                    if (COUNTER != 0 && (Y == 6 || Y == 7)) begin : g_y_counter
                        assign y = delayed[TY][32*(Y-6)+:32];
                    end else begin : g_y_static
                        assign y = m[32*Y+:32];
                    end

                    blake3_g g (
                        .clk(clk),
                        .a  (v[IN+i]),
                        .b  (v[IN+B]),
                        .c  (v[IN+C]),
                        .d  (v[IN+D]),
                        .x  (x),
                        .y  (y),
                        .qa (v[OUT+i]),
                        .qb (v[OUT+B]),
                        .qc (v[OUT+C]),
                        .qd (v[OUT+D])
                    );
                end
            end
        end
    endgenerate

    generate
        for (i = 0; i < 8; i = i + 1) begin : g_out
            assign out[32*i+:32] = v[16*14+i] ^ v[16*14+8+i];
        end
    endgenerate
endmodule

`default_nettype wire
