// SPDX-License-Identifier: MIT OR Apache-2.0
//
// The proof-of-work hash (rfcs/specs/wave2-tier1-consensus.md, 2.2), one nonce per clock:
//
//     context          = SHA3-256(0x08 || header[32..144])               once per template, on the host
//     pow_hash(header) = SHA3-256(0x07 || BLAKE3(header) || header[0..32] || context)
//
// Byte i of the header is header[8*i +: 8], and likewise for the context. `counter` replaces nonce
// bytes 24..32, little-endian, as in hardware/gpu. `header` and `context` must hold still while
// their hashes are in flight.
//
// `outer_counter` is `counter` as it was BLAKE3_LATENCY clocks ago. The caller knows how its own
// counter moves, so it can supply the value without 168 clocks of delay registers.
//
// `digest` is the hash read as a big-endian number, LATENCY clocks after `counter`.

`default_nettype none

module pow_hash (
    input  wire          clk,
    input  wire [1151:0] header,
    input  wire [ 255:0] context_hash,
    input  wire [  63:0] counter,
    input  wire [  63:0] outer_counter,
    output wire [ 255:0] digest
);
    localparam [31:0] CHUNK_START = 1;
    localparam [31:0] CHUNK_END = 2;
    localparam [31:0] ROOT = 8;

    wire [255:0] cv1, cv2, inner;

    blake3_compress #(
        .COUNTER(1),
        .BLOCK_LEN(64),
        .FLAGS(CHUNK_START)
    ) block0 (
        .clk(clk),
        .cv({
            32'h5be0cd19, 32'h1f83d9ab, 32'h9b05688c, 32'h510e527f,
            32'ha54ff53a, 32'h3c6ef372, 32'hbb67ae85, 32'h6a09e667
        }),
        .m({header[511:256], 64'd0, header[191:0]}),
        .counter(counter),
        .out(cv1)
    );

    blake3_compress #(
        .BLOCK_LEN(64),
        .FLAGS(0)
    ) block1 (
        .clk(clk),
        .cv(cv1),
        .m(header[1023:512]),
        .counter(64'd0),
        .out(cv2)
    );

    blake3_compress #(
        .BLOCK_LEN(16),
        .FLAGS(CHUNK_END | ROOT)
    ) block2 (
        .clk(clk),
        .cv(cv2),
        .m({384'd0, header[1151:1024]}),
        .counter(64'd0),
        .out(inner)
    );

    // One 136-byte block, last byte first: the end of the padding, zeros, the SHA3 suffix, and
    // the 97 message bytes. The other 64 bytes of the state are the capacity.
    wire [1599:0] state = {
        512'd0, 8'h80, 296'd0, 8'h06, context_hash, outer_counter, header[191:0], inner, 8'h07
    };
    wire [1599:0] permuted;

    keccak_f1600 outer (
        .clk(clk),
        .in (state),
        .out(permuted)
    );

    genvar i;
    generate
        for (i = 0; i < 32; i = i + 1) begin : g_digest
            assign digest[8*(31-i)+:8] = permuted[8*i+:8];
        end
    endgenerate

    // The rest of the state is not part of the digest. Synthesis removes the logic behind it.
    wire unused = &{1'b0, permuted[1599:256], header[255:192]};
endmodule

`default_nettype wire
