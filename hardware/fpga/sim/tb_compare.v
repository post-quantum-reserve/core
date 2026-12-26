// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Feeds meets_target one pair at a time. Each input line holds a digest and a target in
// hexadecimal, and each output line the verdict. Files: +in=<path> +out=<path>.

`default_nettype none

module tb_compare;
    reg clk = 0;
    always #1 clk = ~clk;

    reg [255:0] digest, target, next_digest, next_target;
    wire valid;

    meets_target dut (
        .clk(clk),
        .digest(digest),
        .target(target),
        .valid(valid)
    );

    reg [8*512-1:0] in_path, out_path;
    integer in, out;

    initial begin
        if (!$value$plusargs("in=%s", in_path) || !$value$plusargs("out=%s", out_path)) $stop;
        in  = $fopen(in_path, "r");
        out = $fopen(out_path, "w");
        @(negedge clk);
        while ($fscanf(in, "%h %h\n", next_digest, next_target) == 2) begin
            // See tb_hash.v.
            digest = next_digest;
            target = next_target;
            repeat (2) @(negedge clk);
            $fdisplay(out, "%b", valid);
        end
        $fclose(out);
        $finish;
    end
endmodule

`default_nettype wire
