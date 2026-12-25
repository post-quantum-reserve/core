// SPDX-License-Identifier: MIT OR Apache-2.0
//
// CORES search pipelines that share one job and never try the same counter twice.
//
// Job: set the job_* inputs and pulse `load` for one clock. Buses are as in pow_hash.v, and the
// target is a number. A new job may be loaded at any time. It drops the hits of the old one.
//
// Hits: `hit_counter` is valid while `hit_valid` is high and moves on when `hit_ready` is high too.
// Each pipeline holds one unread hit. If it finds another before that one is taken, the new hit
// replaces it and `hits_lost` stays high until the next job, so a host can see that its target is
// too easy. A host recomputes every hit before it uses it.

`default_nettype none

module pow_miner #(
    parameter integer CORES = 1
) (
    input  wire          clk,
    input  wire          rst,
    input  wire          load,
    input  wire [1151:0] job_header,
    input  wire [ 255:0] job_context,
    input  wire [ 255:0] job_target,
    input  wire [  63:0] first_counter,
    output reg           hit_valid,
    input  wire          hit_ready,
    output reg  [  63:0] hit_counter,
    output reg           hits_lost
);
    wire [CORES-1:0] found;
    wire [64*CORES-1:0] found_counter;

    genvar i;
    generate
        for (i = 0; i < CORES; i = i + 1) begin : g_core
            pow_core #(
                .INDEX (i),
                .STRIDE(CORES)
            ) core (
                .clk(clk),
                .rst(rst),
                .load(load),
                .job_header(job_header),
                .job_context(job_context),
                .job_target(job_target),
                .first_counter(first_counter),
                .hit(found[i]),
                .hit_counter(found_counter[64*i+:64])
            );
        end
    endgenerate

    reg [CORES-1:0] waiting;
    reg [64*CORES-1:0] waiting_counter;
    reg [CORES-1:0] turn;  // one bit set: the pipeline whose slot is looked at in this clock

    wire room = !hit_valid || hit_ready;
    reg [63:0] offered;
    integer k, n;  // one for each block, or synthesis sees two drivers

    always @* begin
        offered = 64'd0;
        for (k = 0; k < CORES; k = k + 1)
            offered = offered | (waiting_counter[64*k+:64] & {64{turn[k]}});
    end

    always @(posedge clk) begin
        if (rst || load) begin
            hit_valid <= 1'b0;
            hits_lost <= 1'b0;
            waiting <= {CORES{1'b0}};
            turn <= {{(CORES - 1) {1'b0}}, 1'b1};
        end else begin
            turn <= (turn << 1) | (turn >> (CORES - 1));
            if (room) hit_valid <= |(turn & waiting);
            // A slot can be emptied and filled in the same clock.
            waiting <= found | (waiting & ~(turn & {CORES{room}}));
            if (|(found & waiting & ~(turn & {CORES{room}}))) hits_lost <= 1'b1;
        end
        if (room) hit_counter <= offered;
        for (n = 0; n < CORES; n = n + 1)
            if (found[n]) waiting_counter[64*n+:64] <= found_counter[64*n+:64];
    end
endmodule

`default_nettype wire
