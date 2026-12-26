// SPDX-License-Identifier: MIT OR Apache-2.0
//
// pow_miner behind a serial port (8 data bits, no parity, 1 stop bit). A board needs only a clock, a
// reset and two pins around it. Everything runs on `clk`.
//
// CLOCKS_PER_BIT may be 4 to 43690.
//
// The host sends a job as 209 bytes:
//
//     0x4a | header (144) | context (32) | target (32, least significant byte first)
//
// The search starts at the counter in header bytes 24..32. Between jobs, bytes other than 0x4a are
// ignored. A bad stop bit, or a silence of IDLE_CLOCKS clocks inside a job, drops that job.
//
// The board answers in messages of 9 bytes, a type and a 64-bit little-endian value:
//
//     0x4a  job loaded. The value is the XOR of the 26 64-bit words of the job, for the host to check
//     0x48  hit, with its counter
//     0x4c  hit, with its counter, and other hits of this job were dropped
//
// Hits before the 0x4a answer belong to the job before, all later ones to the new job.

`default_nettype none

module pow_uart #(
    parameter integer CORES = 1,
    parameter [15:0] CLOCKS_PER_BIT = 2604,  // 300 MHz and 115,200 baud
    parameter [31:0] IDLE_CLOCKS = 40_000_000  // well above the gaps a USB adapter leaves
) (
    input  wire clk,
    input  wire rst,
    input  wire rx,
    output wire tx
);
    localparam integer JOB_BYTES = 144 + 32 + 32;

    reg rst_q;  // the pin may be far from the logic
    always @(posedge clk) rst_q <= rst;

    // ---------------------------------------------------------------- receive one byte

    reg [2:0] rx_sync;
    reg rx_busy;
    reg [15:0] rx_clocks;  // until the next sample
    reg [3:0] rx_bits;  // samples left: 8 data bits and the stop bit
    reg [7:0] rx_byte;
    reg rx_valid, rx_error;

    always @(posedge clk) begin
        rx_sync  <= {rx_sync[1:0], rx};
        rx_valid <= 1'b0;
        rx_error <= 1'b0;
        if (rst_q) begin
            rx_sync <= 3'b111;
            rx_busy <= 1'b0;
        end else if (!rx_busy) begin
            if (rx_sync[2:1] == 2'b10) begin
                // The edge of the start bit. The first data bit is in the middle 1.5 bits later.
                rx_busy   <= 1'b1;
                rx_clocks <= CLOCKS_PER_BIT + {1'b0, CLOCKS_PER_BIT[15:1]} - 16'd2;
                rx_bits   <= 4'd9;
            end
        end else if (rx_clocks != 0) begin
            rx_clocks <= rx_clocks - 16'd1;
        end else begin
            rx_clocks <= CLOCKS_PER_BIT - 16'd1;
            rx_bits   <= rx_bits - 4'd1;
            if (rx_bits != 4'd1) begin
                rx_byte <= {rx_sync[1], rx_byte[7:1]};
            end else begin
                rx_busy  <= 1'b0;
                rx_valid <= rx_sync[1];
                rx_error <= !rx_sync[1];
            end
        end
    end

    // ---------------------------------------------------------------- collect a job

    reg [8*JOB_BYTES-1:0] job;
    reg [63:0] check;
    reg [7:0] missing;  // bytes of the job still to come, 0 between jobs
    reg [31:0] silence;
    reg timed_out;
    reg first;  // rx_byte came between jobs, and may be the 0x4a of one
    reg take, last;  // rx_byte belongs to the job, and is its last byte
    reg load;

    // `take` drives over 1,700 registers, so it comes from a register of its own.
    always @(posedge clk) begin
        silence <= rx_busy ? 32'd0 : silence + 32'd1;
        timed_out <= silence == IDLE_CLOCKS;
        first <= rx_valid && missing == 0;
        take <= rx_valid && missing != 0;
        last <= rx_valid && missing == 8'd1;
        if (rst_q || rx_error || timed_out) missing <= 8'd0;
        else if (rx_valid && missing != 0) missing <= missing - 8'd1;
        else if (rx_valid && rx_byte == 8'h4a) missing <= JOB_BYTES[7:0];

        load <= last && !rst_q;
        if (take) job <= {rx_byte, job[8*JOB_BYTES-1:8]};
        if (take) check <= {check[7:0] ^ rx_byte, check[63:8]};
        else if (first) check <= 64'd0;
    end

    // ---------------------------------------------------------------- search

    wire hit_valid, hits_lost;
    wire [63:0] hit_counter;
    wire hit_ready;

    pow_miner #(
        .CORES(CORES)
    ) miner (
        .clk(clk),
        .rst(rst_q),
        .load(load),
        .job_header(job[1151:0]),
        .job_context(job[1407:1152]),
        .job_target(job[1663:1408]),
        .first_counter(job[255:192]),
        .hit_valid(hit_valid),
        .hit_ready(hit_ready),
        .hit_counter(hit_counter),
        .hits_lost(hits_lost)
    );

    // ---------------------------------------------------------------- send messages

    reg loaded;  // a job was loaded and not yet answered
    reg [63:0] loaded_check;
    reg holding;  // a hit was read and not yet sent
    reg [71:0] held;
    reg [89:0] message;  // 9 frames of a start bit, 8 data bits and a stop bit, next bit in bit 0
    reg sending;
    reg [6:0] tx_bits;  // bits of the message left after this one
    reg [15:0] tx_clocks;

    assign hit_ready = !holding && !loaded;
    assign tx = message[0];

    wire [71:0] next = loaded ? {loaded_check, 8'h4a} : held;
    integer i;

    always @(posedge clk) begin
        if (rst_q) begin
            loaded  <= 1'b0;
            holding <= 1'b0;
            sending <= 1'b0;
            message <= {90{1'b1}};
        end else begin
            if (hit_ready && hit_valid) begin
                holding <= 1'b1;
                held <= {hit_counter, hits_lost ? 8'h4c : 8'h48};
            end
            if (sending) begin
                tx_clocks <= tx_clocks == 0 ? CLOCKS_PER_BIT - 16'd1 : tx_clocks - 16'd1;
                if (tx_clocks == 0) begin
                    tx_bits <= tx_bits - 7'd1;
                    sending <= tx_bits != 0;
                    message <= {1'b1, message[89:1]};
                end
            end else if (loaded || holding) begin
                for (i = 0; i < 9; i = i + 1) message[10*i+:10] <= {1'b1, next[8*i+:8], 1'b0};
                tx_clocks <= CLOCKS_PER_BIT - 16'd1;
                tx_bits   <= 7'd89;
                sending   <= 1'b1;
                if (loaded) loaded <= 1'b0;
                else holding <= 1'b0;
            end
            // Hits read so far belong to the job before. They must not follow the answer to this one.
            if (load) begin
                loaded <= 1'b1;
                loaded_check <= check;
                holding <= 1'b0;
            end
        end
    end
endmodule

`default_nettype wire
