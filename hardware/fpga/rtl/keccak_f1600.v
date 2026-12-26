// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Keccak-f[1600] (FIPS 202, 3.2 to 3.4), unrolled: one permutation per clock, 48 clocks of latency.
//
// Lane (x, y) is bits 64*(x + 5*y) +: 64, so byte i of the sponge state is bits 8*i +: 8.
// Each round has two stages: theta, then rho, pi, chi and iota.

`default_nettype none

module keccak_f1600 (
    input  wire          clk,
    input  wire [1599:0] in,
    output wire [1599:0] out
);
    // Rotation offset of lane (x, y): FIPS 202 Algorithm 2.
    function integer rho(input integer x, input integer y);
        integer t, px, py, next;
        begin
            rho = 0;
            px = 1;
            py = 0;
            for (t = 0; t < 24; t = t + 1) begin
                if (px == x && py == y) rho = ((t + 1) * (t + 2) / 2) % 64;
                next = (2 * px + 3 * py) % 5;
                px = py;
                py = next;
            end
        end
    endfunction

    function [63:0] round_constant(input integer round);
        case (round)
            0: round_constant = 64'h0000000000000001;
            1: round_constant = 64'h0000000000008082;
            2: round_constant = 64'h800000000000808a;
            3: round_constant = 64'h8000000080008000;
            4: round_constant = 64'h000000000000808b;
            5: round_constant = 64'h0000000080000001;
            6: round_constant = 64'h8000000080008081;
            7: round_constant = 64'h8000000000008009;
            8: round_constant = 64'h000000000000008a;
            9: round_constant = 64'h0000000000000088;
            10: round_constant = 64'h0000000080008009;
            11: round_constant = 64'h000000008000000a;
            12: round_constant = 64'h000000008000808b;
            13: round_constant = 64'h800000000000008b;
            14: round_constant = 64'h8000000000008089;
            15: round_constant = 64'h8000000000008003;
            16: round_constant = 64'h8000000000008002;
            17: round_constant = 64'h8000000000000080;
            18: round_constant = 64'h000000000000800a;
            19: round_constant = 64'h800000008000000a;
            20: round_constant = 64'h8000000080008081;
            21: round_constant = 64'h8000000000008080;
            22: round_constant = 64'h0000000080000001;
            default: round_constant = 64'h8000000080008008;
        endcase
    endfunction

    // a[25*r + x + 5*y] is lane (x, y) before round r.
    wire [63:0] a[0:25*25-1];

    genvar r, x, y;
    generate
        for (x = 0; x < 25; x = x + 1) begin : g_ports
            assign a[x] = in[64*x+:64];
            assign out[64*x+:64] = a[25*24+x];
        end

        for (r = 0; r < 24; r = r + 1) begin : g_round
            localparam [63:0] RC = round_constant(r);
            wire [63:0] parity[0:4];
            wire [63:0] moved[0:24];  // after theta, rho and pi

            for (x = 0; x < 5; x = x + 1) begin : g_x
                assign parity[x] = a[25*r+x] ^ a[25*r+x+5] ^ a[25*r+x+10] ^ a[25*r+x+15] ^ a[25*r+x+20];
                wire [63:0] left = parity[(x+4)%5];
                wire [63:0] right = parity[(x+1)%5];

                for (y = 0; y < 5; y = y + 1) begin : g_y
                    localparam integer N = rho(x, y);
                    // pi moves lane (x, y) to (y, 2x + 3y).
                    localparam integer TO = y + 5 * ((2 * x + 3 * y) % 5);
                    localparam integer AT = x + 5 * y;

                    reg [63:0] mixed;  // after theta
                    always @(posedge clk) mixed <= a[25*r+AT] ^ left ^ {right[62:0], right[63]};
                    // An offset of 0 shifts the second copy out completely.
                    assign moved[TO] = (mixed << N) | (mixed >> (64 - N));

                    reg [63:0] q;
                    always @(posedge clk) begin
                        q <= moved[AT] ^ (~moved[(x+1)%5+5*y] & moved[(x+2)%5+5*y])
                            ^ (AT == 0 ? RC : 64'd0);
                    end
                    assign a[25*(r+1)+AT] = q;
                end
            end
        end
    endgenerate
endmodule

`default_nettype wire
