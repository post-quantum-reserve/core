// SPDX-License-Identifier: MIT OR Apache-2.0
//
// valid = digest <= target, as unsigned 256-bit numbers. One comparison per clock, 2 clocks of
// latency. `target` must hold still while comparisons are in flight.

`default_nettype none

module meets_target (
    input  wire         clk,
    input  wire [255:0] digest,
    input  wire [255:0] target,
    output reg          valid
);
    reg [7:0] below, equal;  // per 32-bit limb, most significant limb in bit 7
    integer i;

    always @(posedge clk) begin
        for (i = 0; i < 8; i = i + 1) begin
            below[i] <= digest[32*i+:32] < target[32*i+:32];
            equal[i] <= digest[32*i+:32] == target[32*i+:32];
        end
        // A limb decides when every limb above it is equal.
        valid <= &equal
            | below[7]
            | (&equal[7:7] & below[6])
            | (&equal[7:6] & below[5])
            | (&equal[7:5] & below[4])
            | (&equal[7:4] & below[3])
            | (&equal[7:3] & below[2])
            | (&equal[7:2] & below[1])
            | (&equal[7:1] & below[0]);
    end
endmodule

`default_nettype wire
