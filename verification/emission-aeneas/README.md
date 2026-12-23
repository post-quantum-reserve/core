# Proof about the emission code

`crates/core-types/src/emission.rs` is translated to Lean by [Charon and Aeneas](https://github.com/AeneasVerif/aeneas). `EmissionAeneas/Equivalence.lean` then proves that for every `u64` height the translated `scheduled_supply_after` and `subsidy_at_height`:

- return a value, so they never overflow, underflow or divide by zero, and
- return the value that `EmissionSpec.lean` defines.

The theorem is `emission_matches`. It uses only `propext`, `Classical.choice` and `Quot.sound`.

## Run it

On x86_64 Linux:

```bash
./install.sh /tmp/emission-tools      # pinned tools, about 5 GB with the Rust nightly
export PATH=/tmp/emission-tools/bin:$PATH
./check.sh
```

The first run compiles the parts of Mathlib that Aeneas needs, about 13 minutes on 4 cores. Later runs take seconds.

After any change to `emission.rs`, including comments that move lines, run `./check.sh --bless` and commit the new `Generated.lean`. Never edit that file by hand. If the proof fails, the Rust may be wrong, or it may only be written differently: for example, replacing `checked_sub` with an `if` needs a new proof step.

## What this does not show

The proof is about the Lean text that Aeneas writes. It trusts:

- Charon, Aeneas and Aeneas's Lean model of Rust integers.
- **That two Rust compilers agree.** Charon reads the code through the nightly compiler pinned in `install.sh`. Gate G3 tests it, and users build it, with stable Rust. Nothing here proves that both give `emission.rs` the same meaning.
- The compiler that turns the code into the real binary.

The G3 tests run `vectors/emission_vectors.json` on stable Rust, in debug and release, and the Kani harnesses do not use Charon or Aeneas. They check samples and small ranges of heights, but they cover part of that gap, so keep them.

It does not admit `emission.rs` to consensus use (`ARCHITECTURE.md` §8(a)).

## Why it is not under `lean/`

Gate G2 builds every package under `lean/` on every pull request. This one needs Mathlib and has its own workflow, `.github/workflows/emission-aeneas.yml`, which runs when the code, the spec or this folder changes. The dependency goes one way: nothing under `lean/` may import this package, so `EmissionSpec.lean` stays free of Mathlib, as the spec manifest requires.

The workflow does not cache compiled files. It runs only when one of its paths changes, which is when a full rebuild is wanted. A pull request could also fill its own cache with altered files that a later run would trust.

## Credit

@georgeonweb3 pinned a working set of tool versions in #113 and built the first translate-and-compare check and proof there, for the old halving schedule. The Aeneas release, Rust nightly and Lean version here are the ones from that pull request. The scripts and the proof were written for the new schedule.
