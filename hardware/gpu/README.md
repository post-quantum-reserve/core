# `hardware/gpu`: open reference GPU kernel

An OpenCL C 1.2 kernel for the proof of work of [`wave2-tier1-consensus.md`](../../rfcs/specs/wave2-tier1-consensus.md) §2.2:

```text
context          = SHA3-256(0x08 ‖ header[32..])                               once per template, on the host
pow_hash(header) = SHA3-256(0x07 ‖ BLAKE3(header) ‖ header[0..32] ‖ context)  valid when pow_hash(header) ≤ target
```

Each counter costs 3 BLAKE3 compressions and one Keccak-f[1600] permutation. The context leaves out only the nonce, so a new timestamp costs a new context. Rolling timestamps instead of counters therefore saves nothing while a permutation costs more than two compressions, which published GPU and ASIC rates put at 3 to 8.5.

It is the GPU part of [#95](https://github.com/post-quantum-reserve/core/issues/95), licensed `MIT OR Apache-2.0` like the rest of the repository. It is written from the BLAKE3 paper and FIPS 202, and contains no code from another miner or hash library. It is not a miner yet: there is no node to fetch work from and nothing submits a block.

**No speed is claimed.** The kernel has not been timed on any graphics card.

## Measure a card

Run this on a machine you own or control, never on a hosted one ([`AGENTS.md`](../../AGENTS.md) §3, item 5):

```bash
cargo run --release -p pow-gpu -- bench
```

You need Rust and a driver with OpenCL support for the card, but no OpenCL SDK. On Ubuntu, AMD and Intel cards may need a separate package (`mesa-opencl-icd` or `intel-opencl-icd`). The command checks the card against the CPU, hashes for 30 seconds and prints GH/s. During the measurement it looks for hashes below 2²³², recomputes each one on the CPU, and fails if there are too few or too many for the work it claims. It refuses to run on a CPU driver, or when `CI`, `GITHUB_ACTIONS` or `CODESPACES` is set.

| Command | Effect |
| --- | --- |
| `cargo run --release -p pow-gpu -- list` | Lists the OpenCL devices and their numbers. |
| `cargo run --release -p pow-gpu -- check --device 1` | Only the comparison with the CPU, for device 1. |
| `cargo run --release -p pow-gpu -- bench --device 1 --seconds 60` | Another device or duration (1 to 600 seconds). |

For GH/J, read the card's power while `bench` runs, for example with `nvidia-smi --query-gpu=power.draw --format=csv -l 1`, and divide GH/s by the watts. That is the power of the card, not of the whole computer. Report it with the card, the driver and any power limit.

## What is checked

`check` runs these comparisons, for a 144-byte and a 176-byte header:

- 4,096 hashes, bit for bit, against the pinned `blake3` and `sha3` crates, including counters that carry into the high word and wrap at 2⁶⁴;
- the kernel's comparison against all 99 `pow` rows of [`chain_vectors.json`](../../vectors/chain_vectors.json), which Lean exports from `ChainSpec`, and against 65 pairs that cover each byte of the number;
- the hits of `search` against the CPU, with a target equal to one of the hashes and one below it, with a full and an overflowing hit buffer, and over 70,001 counters in one batch.

`ChainSpec` treats the hash as an unknown function, so its vectors test the comparison and not the hash. The CPU reference is tested against known answers from a separate Python program and against the second implementations in [`crypto-diff`](../../crates/crypto-diff).

```bash
cargo test -p pow-gpu                 # CPU reference only; this is what CI runs
cargo test -p pow-gpu -- --ignored    # the kernel, on every OpenCL device of the machine
```

CI has no OpenCL driver, so **CI does not test the kernel**. After a change to it, run the second command. A CPU driver is enough (`apt-get install pocl-opencl-icd` on Ubuntu), and the tests are short enough for a hosted machine.

## Interface

`search` in [`kernels/pow.cl`](./kernels/pow.cl) takes the header and its context as little-endian 32-bit words, the first counter, and the target as four 64-bit words, most significant first. It tries one counter per work item and returns the offsets of all hits. The counter is the last 8 of the 32 nonce bytes, little-endian. The host chooses the first 24, so miners can be given separate ranges.

The header length is the build constant `HEADER_BYTES`. Every length from 132 to 192 bytes that is a multiple of 4 takes three BLAKE3 blocks and needs no other change. That includes the 176 bytes considered in [#72](https://github.com/post-quantum-reserve/core/issues/72).

## Known room for improvement

The kernel is written to be read and checked first. It computes the whole digest for every counter, although a miner can skip the parts of the last Keccak round that do not reach the first digest word. It also repeats the first-round BLAKE3 steps that do not depend on the counter. Any such change must pass the same checks.
