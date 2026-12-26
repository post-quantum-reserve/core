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
- `Axioms.lean` checks that each statement is a condition applied to the translated function, and that users get this function at the path in the claim. Then it writes down what has to be proved: each statement, and for each condition that some function fails it (`Refutations.lean`), so that no condition is empty.
- A Lean file can run any code while it is built. So `check.sh` first builds the statements, from locked files and `Generated.lean` alone. It then builds the proofs in a sandbox, where they can change no other file, and takes only a text with the proofs out of it. `lake comparator`, a part of Lean, compares this text with what has to be proved: the same theorems, the same meaning of every definition that they use, and no `sorry` or other axiom. A theorem without a proof that nothing here depends on is not refused. Lean's kernel and five other checkers then check every proof in it. Gate G2 also builds the proofs under `lean/` in a sandbox and gives them to these checkers.
- `Axioms.lean` has the list of all library definitions that the translation may use (`models`). Aeneas wrote these models by hand and nobody has proved them right, so a new one needs a comparison with the Rust standard library and a maintainer's approval.
- `Axioms.lean` also refuses names in the Rust that change what the translation says. Aeneas writes them as they are, so with a Rust function `emission::ok`, Lean would read every `ok` in `emission.rs` as that function. A name of the Rust may therefore not be, or end in, a name from the Lean libraries or from another place in `core-types`. The same goes for a variable or a field of a constant that Lean could take for the start of another name, and for a variable in a pattern that Lean could take for a variant. If it reports a harmless one, rename it in the Rust, or add it to `harmless` there if Aeneas never writes that name alone.
- `check.sh` first refuses what could make the job prove something else, because none of these files is locked:
  - Build settings that can give users other code: a `.cargo` folder or toolchain file anywhere in the repository, a workspace other than the one at the top, and in `core-types` anything but the library (a program, a build script, a dependency, `package.metadata`) and a source file outside `src`. In [`release-toolchain.env`](../../scripts/release-toolchain.env) it allows only comments and three plain values. The release script reads that file with the same few lines of code and never runs it, so it cannot tell the two different things.
  - Code that means something else in another build. The compiler works out names, array lengths and `const` blocks before Charon reads the code, so the translation shows only the answer of one compiler for one system. `check.sh` therefore translates for the system of the released programs and for 32-bit PowerPC, which differs from it in the size of `usize`, the order of bytes and the atomics, and refuses a difference. It also refuses a difference between how Charon's compiler and the one of the released programs understood `core-types`. Both print every function with the full name of everything that it uses, the types of its variables and all constants. This text leaves out code that never runs, which can still decide a type, so `check.sh` refuses such code. It also refuses a type with a name such as `u64`, and a call that a later Rust could give to a new method of the standard library, where the compiler warns about it.
  - Code that asks how it is compiled, because a third system could give another answer than these two. The source may name nothing from the standard library except `core::cmp::Ordering` and, for Kani, `AtomicU64`. It may not use the few words that Rust also knows without a path, such as `size_of`, `file!`, `env!` and `to_ne_bytes`, nor `debug_assert!`, nor `cfg` except in `#[cfg(test)]` and `#[cfg(kani)]`. A macro could take a word from where it is allowed, so the compiler lists what every macro reads and writes, and none of these words may be in it.
  - What the translation leaves out: every attribute but the few that change nothing (such as `#[derive(Clone)]` and `#[inline]`), `Drop` and `unsafe`. For example, a function with `#[no_mangle]` and the name `bcmp` would replace the comparison of arrays in the finished program.
  - A trait of the standard library that is implemented by hand, except `Ord` and `PartialOrd`. Aeneas's models fit only the ordinary ones: in Lean `vec![x; 3]` clones `x` three times, and in Rust two times.
  - A statement that imports an unlocked file other than `Generated.lean`, because the statements are built outside the sandbox.
  - A string or a `char` in the translated Rust, and a name with other characters than letters, digits and `_`. Aeneas writes them as they are, so a string could go on as Lean code, and `impl X<'/', '-'>` would start a comment.
  - A symbolic link in `crates/core-types`, `lean/` or this folder, because the job is skipped when only the target of a link changes.

  [`test_rules_aeneas_check.py`](../../scripts/test_rules_aeneas_check.py) plants each of these and expects a refusal.

### What it promises, and what it leaves to people

If a pull request changes one of the functions in the table so that it gives another result than the rules in the released programs, the job must fail by itself. The same goes for a change to anything that these functions use, to the build settings or to a proof. So where it can, the job names what is allowed and refuses the rest. Two lists name what is forbidden instead: the words that Rust knows without a path, and three warnings of the compiler that the comparison of the two compilers needs.

It cannot promise more than its tools. Four things are left to people:

- **The label.** The job takes the locked files as given: the statements, `models`, what `check.sh` allows, and the pinned tools. A mistake there makes the job pass wrongly, so a change to them needs a maintainer's approval.
- **The reviews.** Someone who knows a mistake in Charon, in Aeneas, in a compiler or in a listed model could write Rust that runs into it on purpose. The same goes for Rust written on purpose so that two compilers read it differently and still print the same text. The lists leave little room for that, but they cannot rule it out. Reviewers should still read the Rust, and ask why a rule needs an unusual way to write something.
- **The release script.** [`repro_build.sh`](../../scripts/repro_build.sh) builds the released programs, and it also runs the build scripts of the libraries that they use. The job does not check what these do, so nothing here would notice a script that changes the source or the compiler first. The tests check only that it reads its settings as `check.sh` does.
- **Other builds.** The comparison covers the compiler and the system of the released programs. Someone who builds with another version of Rust, or for another system, relies on that compiler to give the code the same meaning.

The job compiles Mathlib and Aeneas each time. A cache would save about 15 minutes, but the proofs would then rest on files that an earlier run left behind. The package is outside `lean/` because Gate G2 builds everything there on every pull request, and nothing under `lean/` may import it, so the locked specs stay free of Mathlib.

## Run it

On x86_64 Linux, with bubblewrap (`sudo apt-get install bubblewrap`). Ubuntu 24.04 blocks its sandbox by default, and 26.04 does not.

```bash
./install.sh /tmp/rules-tools      # pinned tools, about 5 GB with the Rust nightly
export PATH=/tmp/rules-tools/bin:$PATH
./check.sh
```

The first run compiles the parts of Mathlib that Aeneas needs: 12 to 18 minutes on 4 cores, longer if they are busy. Later runs take two to three minutes.

After any change to the translated Rust, including comments that move lines, run `./check.sh --bless` and commit the new `Generated.lean`. Never edit that file by hand. If a proof then fails, the Rust may be wrong, or only written differently.

A new `RUST_VERSION` for the released programs can make the comparison of the two compilers fail on code that did not change, because a compiler can write the same code down in another way. Then pin a newer Charon in `install.sh`, or add an exception to `check.sh`. Both files are locked. A proof can use the parts of Mathlib that Aeneas uses. For another part, add it to the first build in `check.sh`.

## What this does not show

- The kind of error is not compared. The header proof says that a bad header is refused, not which `CodecError` comes back.
- `domain_merkle_root` is proved for any hash function and any leaf type whose calls always return, and give the same answer for the same input. A Rust closure that counts its calls does not have to. It answers `None` for more than half the address space of leaves, where the specification still has a root. A block has at most 4,096 transactions.
- "No panic" leaves out running out of memory. A `Vec` in the translation can hold more than a real one, which `domain_merkle_root` would reach only above 2^57 leaves.
- Charon reads the code with the nightly compiler pinned in `install.sh`. The job compares how that compiler and the one of the released programs understood the code, but not the machine code that they make of it. The vector tests run in debug and release and cover part of that gap.
- The proofs trust Charon, Aeneas, the compilers, and Aeneas's Lean models of the standard library: integers with `checked_sub` and the other checked operations, slices, `Vec`, `split_at`, `copy_from_slice`, `chunks_exact`, `leading_zeros`, the byte conversions, ranges and the iterators over them, `?` on a `Result`, and the default comparisons. The full list is `models` in `Axioms.lean`.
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
