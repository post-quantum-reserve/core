# Trial proofs about the rule code

This is step 2 of [Proofs of the Rust rule code](../../docs/roadmap.md#proofs-of-the-rust-rule-code): the three parts picked as the hardest, to learn what the rest will cost.

[Charon and Aeneas](https://github.com/AeneasVerif/aeneas) translate the Rust in `crates/core-types` to Lean. The proofs then show that, for every input, each translated function returns (no panic, no overflow, no endless loop, apart from running out of memory) and gives the value the rules define:

| Rust | Equal to | Theorem |
| --- | --- | --- |
| `U256::div_rem` in `u256.rs` | Division of natural numbers. `None` only for a zero divisor | `div_rem_matches` |
| `BlockHeader::read` in `codec.rs` | `headerCodec` in `CodecSpec.lean`: accepts the same bytes, reads the same fields, leaves the same bytes unread | `header_read_matches` |
| `domain_merkle_root` in `merkle.rs` | `root` in `DomainMerkleSpec.lean` | `merkle_root_matches` |
| `expand` and `compress` in `asert.rs`, which the header reader uses | `expand`, `canonicalNBits` and `compress` in `CodecSpec.lean` | `expand_matches`, `compress_matches` |

Read [`RulesAeneas/Statements.lean`](./RulesAeneas/Statements.lean) for exactly what is claimed. The translation adds no axioms, and the proofs use only `propext`, `Classical.choice` and `Quot.sound`. They found no bug in the Rust.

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

- **No CI job runs this yet**, so `Generated.lean` can fall behind the Rust. The job should be shared with the emission proof (#541), which needs the same libraries.
- The statements are not under the G1 lock. `ARCHITECTURE.md` §8 asks for that before the freeze.
- The kind of error is not compared. The header proof says that a bad header is refused, not which `CodecError` comes back.
- `domain_merkle_root` is proved for any hash function and any leaf type whose calls always return. It answers `None` for more than half the address space of leaves, where the specification still has a root. A block has at most 4,096 transactions.
- "No panic" leaves out running out of memory. A `Vec` in the translation can hold more than a real one, which `domain_merkle_root` would reach only above 2^57 leaves.
- The proofs trust Charon, Aeneas, the compilers, and Aeneas's Lean models of the standard library: integers, slices, `Vec`, `split_at`, `copy_from_slice`, `chunks_exact`, `leading_zeros`, the byte conversions, ranges and the iterators over them, `?` on a `Result`, and the default comparisons.
- It does not admit this code to consensus use (`ARCHITECTURE.md` §8(a)).

Kani checks the same functions without Charon, Aeneas or Lean: `div_step_is_exact`, `header_read_takes_each_field_from_its_bytes` and `domain_root_is_the_padded_tree`, the last for one to four leaves.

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
| 6. Weight, spending and the four `ChainRules` methods | Not written | The Rust and its proof together. The changes to the coin set are the largest unknown | 3 to 5 |

In all, 8 to 11 pull requests, 5,000 to 9,000 lines of Lean, and 10 to 25 hours of agent work before review. Review will probably take longer than the proofs. Step 6 could move this most, because its Rust does not exist yet. Two habits keep it cheap: write rule code without the constructs listed above, and prove each function in the pull request that adds it.
