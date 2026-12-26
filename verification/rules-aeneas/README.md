# Proofs about the rule code

The state of [Proofs of the Rust rule code](../../docs/roadmap.md#proofs-of-the-rust-rule-code): steps 1 and 2 are done.

[Charon and Aeneas](https://github.com/AeneasVerif/aeneas) translate the Rust in `crates/core-types` to Lean. The proofs then show that, for every input, each translated function returns (no panic, no overflow, no endless loop, apart from running out of memory) and gives the value the rules define:

| Rust | Equal to | Theorem |
| --- | --- | --- |
| `scheduled_supply_after` and `subsidy_at_height` in `emission.rs` | `scheduledSupplyAfter` and `subsidyAtHeight` in `EmissionSpec.lean`, for every `u64` height | `scheduled_supply_matches`, `subsidy_matches` |
| `U256::div_rem` in `u256.rs` | Division of natural numbers. `None` only for a zero divisor | `div_rem_matches` |
| `Wire::read` for `BlockHeader` in `codec.rs` | `headerCodec` in `CodecSpec.lean`: accepts the same bytes, reads the same fields, leaves the same bytes unread | `header_read_matches` |
| `domain_merkle_root` in `merkle.rs` | `root` in `DomainMerkleSpec.lean` | `merkle_root_matches` |
| `expand` and `compress` in `asert.rs`, which the header reader uses | `expand`, `canonicalNBits` and `compress` in `CodecSpec.lean` | `expand_matches`, `compress_matches` |

Every row is checked by the `Rule Code Proofs` job and holds for every input. One row has a condition: `merkle_root_matches` assumes that the hash and the leaf encoding always return, and give the same answer for the same input. All rows rest on the translation tools, as listed [below](#what-this-does-not-show).

Read [`RulesAeneas/RustSpec.lean`](./RulesAeneas/RustSpec.lean) for exactly what is claimed. It adds no rule. It says that the Rust follows the rules in the locked specs, so it is evidence and not part of the frozen specification (`consensus_spec_files`). The translation adds no axioms, and the proofs use only `propext`, `Classical.choice` and `Quot.sound`. They found no bug in the Rust.

## What guards it

- The `Rule Code Proofs` job ([`rules-aeneas.yml`](../../.github/workflows/rules-aeneas.yml)) runs `check.sh` on every pull request and merge queue entry that changes `crates/core-types`, `lean/`, `verification/` or the build settings. It fails if `Generated.lean` is not what the Rust translates to, or if a proof fails. On other pull requests it finishes in seconds. On all of them it refuses a file name that is another file on macOS or Windows, such as `EMISSION.rs` next to `emission.rs`, because users there could then build a file that Charon never read.
- `RustSpec.lean`, `Axioms.lean`, `check.sh`, `install.sh` and the Lake files are G1-locked. `RustSpec.lean` holds the statements and every definition they use, so none of them can be weakened without a maintainer's approval. The proofs and `Generated.lean` are not locked, because the job checks them.
- `Axioms.lean` checks that each statement is a condition applied to the translated function, that users get this function at the path in the claim, that its theorem proves exactly that, and that `Refutations.lean` has a wrong function that fails the same condition. It refuses any `sorry` or axiom in the package or in what the proofs use. It looks in every module, because Lean keeps only one proof when two modules have the same theorem, and `sorry` could be in the other one.
- `Axioms.lean` also refuses names in the Rust that change what the translation says. Aeneas writes them as they are, so with a Rust function `emission::ok`, Lean would read every `ok` in `emission.rs` as that function. A name of the Rust may therefore not be, or end in, a name from the Lean libraries or from another place in `core-types`. The same goes for a variable or a field of a constant that Lean could take for the start of another name, and for a variable in a pattern that Lean could take for a variant. If it reports a harmless one, rename it in the Rust, or add it to `harmless` there if Aeneas never writes that name alone.
- `leanchecker` then gives every module of this repository that the proofs use to Lean's kernel again, one at a time. `check.sh` finds these modules with the function that Lake itself uses to read imports, and compares them with the ones that Lean really loaded. That includes the ones under `lean/`, because a proof file can run code that adds a theorem without a valid proof.
- `check.sh` first refuses what could make the job prove something else, because none of these files is locked:
  - Build settings that can give users other code: a `.cargo` folder or toolchain file that would apply to the crate, and in `core-types` anything but the library (a program, a build script, a dependency, `package.metadata`) and a source file outside `src`.
  - Code that asks how or for which system it is compiled. The compiler works out array lengths, `const` blocks and types such as `c_long` before Charon reads the code, so the translation shows only the answer for one system. `check.sh` therefore translates twice, for the system of the released programs and for 32-bit Windows, and refuses a difference. A third system can still differ from both. So the source may name nothing from the standard library except `core::cmp::Ordering` and, for Kani, `core::sync::atomic`. It may not use the few words that Rust also knows without a path, such as `size_of`, `file!`, `env!` and `to_ne_bytes`, nor `debug_assert!`, nor `cfg` except in `#[cfg(test)]` and `#[cfg(kani)]`. If a rule needs another name, add it to `allowed` in `check.sh` only if it means the same on every system. A macro could take a word from where it is allowed, so the compiler lists what every macro reads and writes, and none of these words may be in it.
  - `unsafe` and `#[no_mangle]`, because a function named `bcmp` would replace the comparison of arrays in the finished program.
  - Words in a proof file that run code while it is built, such as `run_cmd`, `#eval`, `initialize` and `elab`. Such code could also change the tools or the build output. This is a list of words, not a sandbox, so reviewers should still ask why a proof needs a new `macro`, `notation` or `prefix`.
  - A locked file that imports an unlocked one other than `Generated.lean`, an imported name with other characters than letters, digits and `_`, and names of Lean files, here and under `lean/`, that do not belong to one module.
  - A string or a `char` in the translated Rust, and a name with other characters than letters, digits and `_`. Aeneas writes them as they are, so a string could go on as Lean code, and `impl X<'/', '-'>` would start a comment.
  - A symbolic link in `crates/core-types`, `lean/` or this folder, because the job is skipped when only the target of a link changes.

  [`test_rules_aeneas_check.py`](../../scripts/test_rules_aeneas_check.py) plants each of these and expects a refusal.

The job compiles Mathlib and Aeneas each time. A cache would save about 15 minutes, but the proofs would then rest on files that an earlier run left behind. The package is outside `lean/` because Gate G2 builds everything there on every pull request, and nothing under `lean/` may import it, so the locked specs stay free of Mathlib.

## Run it

On x86_64 Linux:

```bash
./install.sh /tmp/rules-tools      # pinned tools, about 5 GB with the Rust nightly
export PATH=/tmp/rules-tools/bin:$PATH
./check.sh
```

The first run compiles the parts of Mathlib that Aeneas needs: 12 to 18 minutes on 4 cores, longer if they are busy. Later runs take under a minute.

After any change to the translated Rust, including comments that move lines, run `./check.sh --bless` and commit the new `Generated.lean`. Never edit that file by hand. If a proof then fails, the Rust may be wrong, or only written differently.

## What this does not show

- The kind of error is not compared. The header proof says that a bad header is refused, not which `CodecError` comes back.
- `domain_merkle_root` is proved for any hash function and any leaf type whose calls always return, and give the same answer for the same input. A Rust closure that counts its calls does not have to. It answers `None` for more than half the address space of leaves, where the specification still has a root. A block has at most 4,096 transactions.
- "No panic" leaves out running out of memory. A `Vec` in the translation can hold more than a real one, which `domain_merkle_root` would reach only above 2^57 leaves.
- Charon reads the code with the nightly compiler pinned in `install.sh`, as a debug build. Gate G3 tests it, and users build it, with stable Rust. The proofs trust that both give the code the same meaning. The vector tests run on stable Rust in debug and release and cover part of that gap. This also goes for what the compiler works out before Charon reads the code.
- The proofs trust Charon, Aeneas, the compilers, and Aeneas's Lean models of the standard library: integers with `checked_sub` and the other checked operations, slices, `Vec`, `split_at`, `copy_from_slice`, `chunks_exact`, `leading_zeros`, the byte conversions, ranges and the iterators over them, `?` on a `Result`, and the default comparisons.
- The proofs are about `core-types` alone. Nothing here checks that the node uses this crate, and unsafe code in another crate of the node could still replace or overwrite parts of it.
- It does not admit this code to consensus use (`ARCHITECTURE.md` §8(a)).

Kani checks most of the same functions without Charon, Aeneas or Lean: `div_step_is_exact`, `header_read_takes_each_field_from_its_bytes` and `domain_root_is_the_padded_tree`, the last for one to four leaves.

## Do the proofs notice a wrong rule?

Fifteen faults were put into the Rust one at a time, then translated again. The proofs stopped compiling for every one, and still compiled for a change that only moved lines. For three of them (`shl` losing the carry, padding hashed as a leaf, last leaf repeated) the first error was only a missing name or a changed signature. A [separate review session](https://github.com/post-quantum-reserve/core/pull/594#pullrequestreview-6494717629), also Claude, then ran all fifteen faulty versions against the locked rules and found, for each one, an input that gives a different answer.

| Part | Faults |
| --- | --- |
| `div_rem` | Skips the last bit, reads the wrong bit, `shl` loses the carry |
| `expand`, `compress` | Refuses the largest target, refuses exponent 32, moves the threshold for the sign bit |
| `BlockHeader::read` | Swaps two fields, refuses the last valid timestamp, accepts one version only, refuses input that ends exactly at the header |
| `domain_merkle_root` | Wrong node tag, children in the wrong order, padding hashed as a leaf, one level too many, last leaf repeated instead of padding |

A proof can also fail when the code is right but written differently, so a failure is a reason to look, not a verdict.

## What resisted

Nothing was left unproved. These parts cost extra:

- **The translator, not the proofs, forced the Rust changes.** It has no model for `?` on an `Option`, `Iterator::position`, `map` with `collect`, `checked_shl`, `split_at_checked` or `split_first_chunk`. About ten small rewrites removed all of them. None changes a result.
- **Shifts with a carry took the most proof**, more than the division. `shl` and `shr` share a loop shape but not a proof, because one runs up and the other down.
- **The library has gaps**: no lemma for a reversed range, for comparing arrays, or for the numeric value of bytes. They are in `DivRem.lean` and `BytesMath.lean` for the next proofs.

One limit remains, though these three parts did not meet it: the translator does not support `return` inside a nested loop.

## What the rest will cost

This trial covers about 300 lines of Rust with about 2,100 lines of Lean, so 7 lines of proof for each line of Rust. An AI agent wrote it in about an hour, including the set-up. The estimate below is a judgement from that, not a measurement. The axiom counts are for each rule function named as the start of the translation. Naming a whole file instead adds 2 for each derived `Hash`, so `chainwork.rs` then has 4 and `u256.rs` has 2.

| Step in the roadmap | State now | Left | Pull requests |
| --- | --- | --- | --- |
| 3. `timestamps.rs`, `chainwork.rs` | 4 axioms in `timestamps.rs`, 2 of them also in `chainwork.rs`, all removable by the rewrites used here | Small loops over at most 11 timestamps, a carry loop, and `block_work`, which can now use `div_rem_matches` | 1 |
| 4. `u256.rs`, `asert.rs` | `u256.rs` translates with none, `asert_next_target` with 6: signed 128-bit division and narrowing conversions | `mul_wide` (a loop inside a loop) and the ASERT formula. **The hardest part left** | 2 |
| 5. The rest of `codec.rs` and `merkle.rs` | The whole `Block` decoder now translates, with 5 axioms. `txid` and `wtxid` have the same 5. `tx_merkle_root` and `witness_commitment_root` have 3, because they pass the hash function by reference. `block_id` and `verify_domain_merkle_proof` have none | Many types with one repeated shape, the counted lists, and the encoders that the ids hash | 2 to 3 |
| 6. Weight, spending and the four `ChainRules` methods | The Rust is merged (#619, #639) | The proofs. The changes to the coin set are the largest unknown | 3 to 5 |

In all, 8 to 11 pull requests, 5,000 to 9,000 lines of Lean, and 10 to 25 hours of agent work before review. Review will probably take longer than the proofs. Step 6 could move this most. Two habits keep it cheap: write rule code without the constructs listed above, and prove each function in the pull request that adds it.

## Credit

@georgeonweb3 worked out this approach in #113 for the old emission schedule: pinned versions of the tools, scripts and a workflow that translate the code and compare the result, and a first draft of the proofs. The Aeneas release, Rust nightly and Lean version used here are the ones pinned there. The proofs and scripts here were written later.
