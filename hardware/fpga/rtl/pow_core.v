// SPDX-License-Identifier: MIT OR Apache-2.0
//
// One search pipeline. After `load` it tries the counters first_counter + INDEX + k * STRIDE for
// k = 0, 1, 2, ..., one per clock and modulo 2^64, until the next `load`. `hit` is high for one
// clock for each counter whose hash meets the target, with that counter in `hit_counter`.
//
// Nothing of the previous job is reported after `load`: `hit` stays low until the first result of
// the new job has passed through the whole pipeline.

`default_nettype none

module pow_core #(
    parameter integer INDEX  = 0,
    parameter integer STRIDE = 1
) (
    input  wire          clk,
    input  wire          rst,
    input  wire          load,
    input  wire [1151:0] job_header,
    input  wire [ 255:0] job_context,
    input  wire [ 255:0] job_target,
    input  wire [  63:0] first_counter,
    output reg           hit,
    output reg  [  63:0] hit_counter
);
    localparam [63:0] BLAKE3_LATENCY = 3 * 56;
    localparam [63:0] HASH_LATENCY = BLAKE3_LATENCY + 48;
    localparam [63:0] RESULT_LATENCY = HASH_LATENCY + 2;  // meets_target

    // The counter moves by STRIDE every clock, so its value n clocks ago is a subtraction. Both
    // registers below take one clock themselves.
    /* verilator lint_off WIDTHEXPAND */
    localparam [63:0] STEP = STRIDE;
    localparam [63:0] START = INDEX;
    /* verilator lint_on WIDTHEXPAND */
    localparam [63:0] OUTER_LAG = STEP * (BLAKE3_LATENCY - 1);
    localparam [63:0] RESULT_LAG = STEP * RESULT_LATENCY;

    reg [1151:0] header;
    reg [255:0] context_hash;
    reg [255:0] target;
    reg [63:0] counter;
    reg [63:0] outer_counter;

    // Clocks left until the pipeline holds only results of the current job.
    reg [8:0] warmup;
    reg running;

    wire [255:0] digest;
    wire valid;

    always @(posedge clk) begin
        if (load) begin
            header <= job_header;
            context_hash <= job_context;
            target <= job_target;
            counter <= first_counter + START;
        end else begin
            counter <= counter + STEP;
        end
        outer_counter <= counter - OUTER_LAG;
        hit_counter   <= counter - RESULT_LAG;

        if (rst) running <= 1'b0;
        else if (load) running <= 1'b1;

        if (load) warmup <= RESULT_LATENCY[8:0];
        else if (warmup != 0) warmup <= warmup - 1'b1;

        hit <= running && !rst && !load && warmup == 0 && valid;
    end

    pow_hash hash (
        .clk(clk),
        .header(header),
        .context_hash(context_hash),
        .counter(counter),
        .outer_counter(outer_counter),
        .digest(digest)
    );

    meets_target compare (
        .clk(clk),
        .digest(digest),
        .target(target),
        .valid(valid)
    );
endmodule

`default_nettype wire
