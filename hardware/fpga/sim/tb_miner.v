// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Runs jobs on pow_miner and writes the hits a host would read. Each input line holds a header, a
// context, a target, a first counter, a number of clocks and a read interval, in hexadecimal. The
// host takes a hit in one of every `interval` clocks. The next job is loaded right after the last
// clock of the one before, with that job's hashes still in flight.
//
// Output: one line with the counter for each hit, then "end 0", or "end 1" if hits were lost.
// Files: +in=<path> +out=<path>.

`default_nettype none

module tb_miner;
    parameter integer CORES = 1;

    reg clk = 0;
    always #1 clk = ~clk;

    reg rst = 1;
    reg load = 0;
    reg [1151:0] header, next_header;
    reg [255:0] context_hash, target, next_context, next_target;
    reg [63:0] first, next_first;
    wire hit_valid, hits_lost;
    wire [63:0] hit_counter;
    reg hit_ready = 0;

    pow_miner #(
        .CORES(CORES)
    ) dut (
        .clk(clk),
        .rst(rst),
        .load(load),
        .job_header(header),
        .job_context(context_hash),
        .job_target(target),
        .first_counter(first),
        .hit_valid(hit_valid),
        .hit_ready(hit_ready),
        .hit_counter(hit_counter),
        .hits_lost(hits_lost)
    );

    reg [8*512-1:0] in_path, out_path;
    integer in, out, clocks, interval, t;

    initial begin
        if (!$value$plusargs("in=%s", in_path) || !$value$plusargs("out=%s", out_path)) $stop;
        in  = $fopen(in_path, "r");
        out = $fopen(out_path, "w");
        // Nothing may be reported before the first job, or after a reset in the middle of a job in
        // which every hash is a hit. A line written here fails the test.
        header = 0;
        context_hash = 0;
        target = {256{1'b1}};
        first = 0;
        for (t = 0; t < 900; t = t + 1) begin
            @(negedge clk);
            if (t > 4 && t <= 300 && hit_valid !== 1'b0) $fdisplay(out, "hit before the first job");
            load = t == 300;
            if (t == 600 && hit_valid !== 1'b1) $fdisplay(out, "no hit to reset");
            rst = t < 4 || t == 600;
            if (t > 600 && hit_valid !== 1'b0) $fdisplay(out, "hit after a reset");
        end
        while ($fscanf(in, "%h %h %h %h %h %h\n",
                       next_header, next_context, next_target, next_first,
                       clocks, interval) == 6) begin
            // See tb_hash.v.
            header = next_header;
            context_hash = next_context;
            target = next_target;
            first = next_first;
            load = 1;
            hit_ready = 0;
            @(negedge clk);
            load = 0;
            // The core must have its own copy of the job.
            header = {36{32'hdeadbeef}};
            context_hash = {8{32'hdeadbeef}};
            target = {256{1'b1}};
            first = 64'hdeadbeef_deadbeef;
            for (t = 0; t < clocks; t = t + 1) begin
                hit_ready = t % interval == 0;
                if (hit_ready && hit_valid !== 1'b0) $fdisplay(out, "%h", hit_counter);
                @(negedge clk);
            end
            $fdisplay(out, "end %b", hits_lost);
        end
        $fclose(out);
        $finish;
    end
endmodule

`default_nettype wire
