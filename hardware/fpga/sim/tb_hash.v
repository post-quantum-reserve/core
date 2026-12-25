// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Feeds pow_hash one counter per clock and writes every digest. Each input line holds a header, a
// context, a first counter and a count, all in hexadecimal. Files: +in=<path> +out=<path>.

`default_nettype none

module tb_hash;
    localparam [63:0] BLAKE3_LATENCY = 168;
    localparam integer LATENCY = 216;

    reg clk = 0;
    always #1 clk = ~clk;

    reg [1151:0] header, next_header;
    reg [255:0] context_hash, next_context;
    reg [63:0] first, counter, outer_counter;
    wire [255:0] digest;

    pow_hash dut (
        .clk(clk),
        .header(header),
        .context_hash(context_hash),
        .counter(counter),
        .outer_counter(outer_counter),
        .digest(digest)
    );

    reg [8*512-1:0] in_path, out_path;
    integer in, out, count, t;

    initial begin
        if (!$value$plusargs("in=%s", in_path) || !$value$plusargs("out=%s", out_path)) $stop;
        in  = $fopen(in_path, "r");
        out = $fopen(out_path, "w");
        while ($fscanf(in, "%h %h %h %h\n", next_header, next_context, first, count) == 4) begin
            // Through a copy: Verilator 5.020 does not update logic that depends on a variable set by $fscanf.
            header = next_header;
            context_hash = next_context;
            // Outside its own clocks each counter input carries a value that no hash may use.
            for (t = 0; t < count + LATENCY; t = t + 1) begin
                @(negedge clk);
                counter = t < count ? first + {32'd0, t} : 64'h5555_5555_5555_5555;
                outer_counter = t >= BLAKE3_LATENCY[31:0] && t < count + BLAKE3_LATENCY[31:0]
                    ? first + {32'd0, t} - BLAKE3_LATENCY : 64'haaaa_aaaa_aaaa_aaaa;
                if (t >= LATENCY) $fdisplay(out, "%h", digest);
            end
        end
        $fclose(out);
        $finish;
    end
endmodule

`default_nettype wire
