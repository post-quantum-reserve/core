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

## What guards it

The job is not a required check, so a failure does not block a merge. It also runs on `main` after a merge that touches these files. The theorem's statement and `Axioms.lean` are not under the G1 lock. `Axioms.lean` checks that the statement mentions both generated functions and both definitions in `EmissionSpec.lean`, but it cannot catch every way to weaken it, so review any change to `EmissionMatchesStmt`.

## Why it is not under `lean/`

Gate G2 builds every package under `lean/` on every pull request. This one needs Mathlib and has its own workflow, `.github/workflows/emission-aeneas.yml`, which runs when the code, the spec or this folder changes. The dependency goes one way: nothing under `lean/` may import this package, so `EmissionSpec.lean` stays free of Mathlib, as the spec manifest requires.

The workflow does not cache compiled files. It runs only when one of its paths changes, which is when a full rebuild is wanted. A pull request could also fill its own cache with altered files that a later run would trust.

## Credit

This follows the approach @georgeonweb3 worked out in #113 for the old halving schedule. That pull request contained a working set of pinned tool versions, scripts and a workflow that translate the code and compare the result, the generated Lean, and equivalence proofs. The arithmetic part of those proofs compiles. The part about the translated functions was a draft that George could not compile at the time, as its README said.

The Aeneas release, Rust nightly and Lean version used here are the ones pinned in #113. The scripts and the proof were written for the new schedule.
