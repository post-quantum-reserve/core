# `hardware/fpga`: open FPGA design

A Verilog design that searches the proof of work of [`wave2-tier1-consensus.md`](../../rfcs/specs/wave2-tier1-consensus.md) §2.2:

```text
context          = SHA3-256(0x08 ‖ header[32..])                               once per template, on the host
pow_hash(header) = SHA3-256(0x07 ‖ BLAKE3(header) ‖ header[0..32] ‖ context)  valid when pow_hash(header) ≤ target
```

It is the FPGA part of [#95](https://github.com/post-quantum-reserve/core/issues/95), licensed `MIT OR Apache-2.0` like the rest of the repository. It is written from the BLAKE3 paper and FIPS 202, and contains no code from another miner or hash library.

**No speed is claimed.** The design has only run in simulators. It has never been on a card. There is a draft for one card, which has not been built with the chip maker's tool.

## Design

One pipeline starts one hash in every clock and finishes it 216 clocks later. It is fully unrolled: three BLAKE3 compressions (4 register stages per quarter round, 56 clocks each), then one Keccak-f[1600] permutation (2 stages per round, 48 clocks). A miner has `CORES` pipelines, which take turns at the counters.

| File | Part |
| --- | --- |
| [`rtl/blake3_g.v`](./rtl/blake3_g.v), [`rtl/blake3_compress.v`](./rtl/blake3_compress.v) | BLAKE3 quarter round and compression |
| [`rtl/keccak_f1600.v`](./rtl/keccak_f1600.v) | Keccak-f[1600] |
| [`rtl/pow_hash.v`](./rtl/pow_hash.v) | `pow_hash` for one counter |
| [`rtl/meets_target.v`](./rtl/meets_target.v) | `digest ≤ target` |
| [`rtl/pow_core.v`](./rtl/pow_core.v) | One search pipeline |
| [`rtl/pow_miner.v`](./rtl/pow_miner.v) | `CORES` pipelines that share a job |
| [`rtl/pow_uart.v`](./rtl/pow_uart.v) | The miner behind a serial port, the top of the design |
| [`boards/axku5`](./boards/axku5) | Draft for the ALINX AXKU5: clock, pins and a Vivado script |
| [`src`](./src) | The program for the computer that the card is connected to |

It is plain Verilog-2005 without vendor parts, so any FPGA tool should read it. The adders use ordinary logic. DSP blocks [gave no gain in a pipelined BLAKE3](https://doi.org/10.24425/ijet.2025.153622) on a smaller FPGA of the same maker.

The header length is fixed at 144 bytes. The 176 bytes considered in [#72](https://github.com/post-quantum-reserve/core/issues/72) also take three blocks, but would need changes to `pow_hash.v`, `pow_core.v`, `pow_miner.v` and `pow_uart.v`.

## Serial link

8 data bits, no parity, 1 stop bit. `CLOCKS_PER_BIT` sets the rate, 115,200 baud at 300 MHz by default. The host sends a job of 209 bytes:

```text
0x4a ‖ header (144) ‖ context (32) ‖ target (32, least significant byte first)
```

The search starts at the counter in header bytes 24 to 32, counts up and wraps at 2⁶⁴. The host chooses the other 24 nonce bytes, so miners can be given separate ranges. The card answers in messages of 9 bytes, a type and a 64-bit little-endian value:

| Type | Value |
| --- | --- |
| `0x4a` | The job was loaded. The value is the XOR of its 26 64-bit words, so the host can check that it arrived intact. |
| `0x48` | A hit, with its counter. |
| `0x4c` | A hit, with its counter. Other hits of this job were dropped, so the target is too easy for the link. |

Hits before the `0x4a` answer belong to the job before, all later ones to the new job. The host must recompute every hit before it uses it.

If the answer to a job is missing or its value is wrong, keep the line silent for more than `IDLE_CLOCKS` (133 ms by default) before sending the job again. Otherwise the board can take a `0x4a` in the middle of the job for its start.

## Run a card

Run this on a machine you own or control, never on a hosted one ([`AGENTS.md`](../../AGENTS.md) §3, item 5). It needs Linux or macOS and a card with the design on it.

| Command | Effect |
| --- | --- |
| `cargo run --release -p pow-fpga -- check --port /dev/ttyUSB0` | Compares the card with the CPU: four headers with 1,048,576 counters each. The smallest hash the CPU finds must be the card's first hit, and must not be one when the target is one lower. |
| `cargo run --release -p pow-fpga -- bench --port /dev/ttyUSB0 --seconds 60` | Checks the card, then measures GH/s from the counters of its hits. Every hit is recomputed on the CPU, and their number must fit the counters passed, so a card that skips work fails. |
| `cargo run --release -p pow-fpga -- mine --port /dev/ttyUSB0 --to ADDRESS --blocks 3` | Mines for a node of the [local test network](../../docs/node-rpc.md) on this computer. **For tests only: its coins have no value.** |

`bench` and `mine` refuse to run when `CI`, `GITHUB_ACTIONS` or `CODESPACES` is set.

### The ALINX AXKU5

This is a suggestion, not a tested setup. Its XCKU5P has 216,960 LUTs, so one pipeline takes about 60%, and the free edition of Vivado supports the chip. The pins are from the [user manual](https://raw.githubusercontent.com/fpgauk/pdf/main/alinx/axku5/AXKU5_1.1_User_Manual.pdf).

```bash
vivado -mode batch -source boards/axku5/build.tcl
```

**The power supply limits this card, not the logic.** The manual gives 25 A for the chip's core, about 21 W at 0.85 V. At 66 to 80 nJ per hash the core would reach that at 270 to 320 MHz, without counting what the chip uses when idle `[estimate]`. The draft therefore runs at 100 MHz, where the same figures give 7 to 8 W. Before you load a bitstream:

1. Read the Vccint current in `build/axku5/power.txt`. Stay well below 25 A.
2. Check in the card's schematic that banks 84 and 87 run at 3.3 V. The manual only says so for the expansion port.
3. Keep the heatsink and fan on the chip. The bitstream asks the chip to turn itself off when it overheats, which is a last resort.

Raise the clock in small steps, and run `check` after each one.

## What is checked

```bash
apt-get install iverilog verilator yosys              # Ubuntu, 12.0, 5.020 and 0.33 were used
cargo test --release -p pow-fpga -- --ignored         # a few minutes
```

- 66,560 hashes in Verilator and 384 in Icarus Verilog, bit for bit, against the CPU reference in [`hardware/gpu`](../gpu/README.md), including counters that carry into the high word and wrap at 2⁶⁴. The first is also checked against a known answer from a separate Python program.
- The comparison with the target against all 99 `pow` rows of [`chain_vectors.json`](../../vectors/chain_vectors.json), which Lean exports from `ChainSpec`, and against 65 pairs that cover each byte of the number.
- The hits of one and three pipelines against the CPU: jobs loaded back to back, a target equal to a hash and one below it, a host that reads too slowly, and a reset in the middle of a job.
- The serial link with the host's clock 1.6% fast, exact and 1.6% slow, including noise, a pause inside a job, a job that stops halfway, a bad stop bit, a flood of hits and a reset.
- `check` of the host program against the simulated design, alone and in the AXKU5 wrapper, starting while the card waits for the rest of a broken job.
- Verilator's lint without warnings, and Yosys on the wrapper with the names, ports and parameters of the chip's real cells.

The simulation of the wrapper leaves out the real clock and pins. Vivado has never seen the draft.

CI has none of these tools, so **CI does not test the design**. It does test the host program, against a stand-in for the card written in Rust and a pseudoterminal: damaged jobs, a card in an unknown state, false and missing hits, and three blocks mined for a local test node. Run the command above after every change. The tests hash a small fixed number of headers and are fine on a hosted machine.

## Size, speed and power

Everything here except the cell count is an estimate. **None of it was measured on a card.**

| Figure for one pipeline | Value | Basis |
| --- | --- | --- |
| Logic | 131,169 LUTs, 160,091 flip-flops, 384 shift registers, no DSP or block RAM | Counted by Yosys 0.33 for UltraScale+ with [`synth/area.sh`](./synth/area.sh), before placement. Vivado will differ. |
| Clock | 350 to 500 MHz `[estimate]`, if the card can power it | Published [single-round cores](https://doi.org/10.24425/ijet.2026.1716) on Kintex UltraScale+ reach 364 and 488 MHz for BLAKE3 with two and three stages per quarter round, and 777 MHz for Keccak with two per round. This design has four per quarter round and two per Keccak round. A full pipeline can be slower than a single round. |
| Rate | 0.35 to 0.5 GH/s `[estimate]`. On the AXKU5 at most 0.27 to 0.32 | One hash per clock. The AXKU5 figure is from its core supply, see above |
| Power | 30 to 45 W for a whole card at that rate `[estimate]` | 66 to 80 nJ per hash, calculated from the three-stage and two-stage BLAKE3 cores of the same paper, plus the idle power of the card |
| Efficiency | about 0.01 GH/J `[estimate]` | The two rows above |

No path through the design has been timed on UltraScale+. As a rough check, two parts were placed and routed for another maker's small chip, a Lattice ECP5-85 in speed grade 8, with nextpnr 0.6. Its timing report gives 199 MHz for the control logic and serial link with four pipelines and the hash left out, and 253 MHz for two quarter rounds in a row `[estimate]`.

## What is missing

- A build of the AXKU5 draft with Vivado, which shows whether it fits, its timing and its power.
- The measured rate and power on a named card, which Mainnet waits for (#95). Measure only on hardware you own or control ([`AGENTS.md`](../../AGENTS.md) §3, item 5).

## Known room for improvement

The design is written to be read and checked first.

- The first BLAKE3 steps that do not depend on the counter could be computed once per job, and the last Keccak steps that do not reach the first digest word could be left out.
- Commercial mining cards run the chip below its normal voltage, which saves much of the power.
- Splitting the pipeline for a chip made of several dies is left to the tools.

Any change must pass the same checks.
