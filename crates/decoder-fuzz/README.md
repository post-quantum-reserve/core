# Decoder fuzzing

[ARCHITECTURE.md §8](../../ARCHITECTURE.md) requires fuzzing of every consensus decoder before Mainnet. This crate does that for `core_types::codec` and `core_types::block`, and also for the peer-to-peer messages in `node::p2p`.

It can find a wrong decoder. It cannot show that a decoder is right.

## What runs

Three checks share the same inputs:

| Check | How it runs | What it catches |
| --- | --- | --- |
| Rules in [`src/check.rs`](./src/check.rs) | [`fuzz.sh`](./fuzz.sh) with AFL++, which keeps inputs that reach new code. `cargo test` runs the same rules on thousands of repeatable inputs | Panics, overflow, large allocations, slow inputs, a second encoding of one value, a block accepted with other roots than its own, a wrong weight limit |
| Lean, [`reference/Decode.lean`](./reference/Decode.lean) | [`compare.sh`](./compare.sh) decodes the same bytes with `CodecSpec.lean` itself | A consensus decoder that accepts or refuses something the specification does not |
| Python, [`reference/decode_p2p.py`](./reference/decode_p2p.py) | `compare.sh`, with a decoder written from [`docs/p2p-wire.md`](../../docs/p2p-wire.md) and the wave 2 specification alone | The same for the peer-to-peer messages |

The rules alone miss a wrong limit: a decoder that allowed 81 bytes in a burn would still pass them. The comparison is what catches that.

There are four targets: `block`, `transaction`, `message` (all 20 message types) and `parts` (the seven smaller consensus objects). [`src/input.rs`](./src/input.rs) explains the short form of a signature in an input and why the fuzzer needs it.

## Running it

```bash
crates/decoder-fuzz/install.sh                          # once: AFL++
crates/decoder-fuzz/fuzz.sh 60 /tmp/decoder-fuzz        # seconds, working directory
crates/decoder-fuzz/compare.sh 1000 1 /tmp/decoder-fuzz # changed inputs per object, random seed, corpus
```

`compare.sh` needs Lean and works without a corpus too. A failing input is copied to `/tmp/decoder-fuzz/failures/<target>/`. To try it again:

```bash
cargo run -p decoder-fuzz --bin decoder-fuzz -- check <target> <file>
```

Fix a bug with a test in the crate that has it (`repro-first-bugfix`), not here.

CI ([`decoder-fuzz.yml`](../../.github/workflows/decoder-fuzz.yml)) fuzzes for 5 minutes when a pull request changes a decoder, and for an hour every night. The nightly run keeps its corpus for the next one.

## Limits

- The comparison sees whether a decoder accepts the bytes, and what it writes back. It cannot notice two fields read in each other's place. Nor does it cover the rules of `read_block` about roots and weight. [`src/check.rs`](./src/check.rs) checks those, but it takes the expected roots from `core_types` itself, so a wrong way to compute them passes. The vector tests of `core-types` cover both.
- `cargo afl` compiles in release mode, but always turns on overflow checks and debug assertions. So an overflow stops the fuzzer instead of wrapping. The comparison and `cargo test --release` run without them, as a node would.
- `compare.sh` leaves out objects over 50,000 bytes, so it does not reach the largest counts and sizes. The Lean vectors have a case on each side of those that apply to consensus objects, and `crates/node/tests/p2p.rs` tests the ones of messages.
- The connection state machine, the handshake and the block storage are not fuzzed.

## Why AFL++ 4.40c

`cargo-fuzz` links `libfuzzer-sys`, which is under the NCSA licence, and [`deny.toml`](../../deny.toml) does not allow that one. AFL++ was under Apache-2.0 up to 4.x and is under the AGPL from 5.00c on. So `cargo-afl` and `afl` stay at 0.18.2, the last version tried here that brings AFL++ 4.x. [`install.sh`](./install.sh) checks the licence text, because `cargo deny` does not see installed programs.

Two details of 4.40c: its `CITATION.cff` has named the AGPL since 4.00c in 2022, although every release up to 4.40c has the Apache-2.0 `LICENSE`. That is an old mistake in AFL++. And it has plugins for GCC under the GPL, which are built where GCC's plugin headers are installed. Nothing here uses them, and `install.sh` deletes them.

The `afl` feature is off by default, so no other build compiles the `afl` crate.
