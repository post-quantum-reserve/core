# Trial proof of an SLH-DSA verifier

[`crates/slh-verify`](../../crates/slh-verify/src/lib.rs) is a small verifier for `SLH-DSA-SHA2-128s` and `SLH-DSA-SHAKE-128s`. **No other crate uses it.** The node checks signatures with the `slh-dsa` crate. This trial asks what it would take to have a verifier that is proved to follow FIPS 205, and it answers with a finished proof of everything except SHA-256 and SHAKE256 themselves.

[Charon and Aeneas](https://github.com/AeneasVerif/aeneas) translate the Rust to Lean. The proofs then show that, for every public key, message and signature, the translated function returns (no panic, no overflow, no endless loop, apart from running out of memory) and gives the answer of the standard:

| Rust | Equal to | Theorem |
| --- | --- | --- |
| `verify_internal` | `slh_verify_internal`, Algorithm 20 | `verify_internal_matches` |
| `verify` | `slh_verify`, Algorithm 24, for a 32-byte message and the empty context | `verify_matches` |
| `hashes::Sha2` | The hash functions of §11.2.1, from SHA-256 | `sha2_implements` |
| `hashes::Shake` | The hash functions of §11.1, from SHAKE256 | `shake_implements` |
| `verify_sha2_128s` | Algorithm 24 for `SLH-DSA-SHA2-128s`, for a 32-byte message and the empty context | `verify_sha2_matches` |
| `verify_shake_128s` | The same for `SLH-DSA-SHAKE-128s` | `verify_shake_matches` |

On the way they cover the checksum and chains of WOTS+ (Algorithms 5 and 8), the climb up a tree (Algorithm 11), the hypertree (Algorithm 13), FORS (Algorithm 17), the conversions and addresses of §4, the compressed address (§11.2) and MGF1.

The first two theorems hold for any hash functions that always return and that compute the functions named in the standard. The other four assume the same of SHA-256 or SHAKE256 only: it always returns, and gives one function of all the bytes it was fed, however they were split. [`NonVacuous.lean`](./SlhVerifyAeneas/NonVacuous.lean) shows that such functions exist for every hash with the right output size, that no verifier with a constant answer passes, and that an adapter that hashes the whole address instead of the compressed one is refused.

To know what is claimed, read [`Statements.lean`](./SlhVerifyAeneas/Statements.lean) and [`Fips205.lean`](./SlhVerifyAeneas/Fips205.lean). The translation adds no axioms, and the proofs use only `propext`, `Classical.choice` and `Quot.sound`.

## Run it

It uses the tools and the library versions of [`rules-aeneas`](../rules-aeneas/README.md). On x86_64 Linux:

```bash
../rules-aeneas/install.sh /tmp/rules-tools
export PATH=/tmp/rules-tools/bin:$PATH
./check.sh
```

The first run compiles Mathlib and Aeneas, 12 to 28 minutes on 4 cores. Later runs take about a minute. After any change to `lib.rs` or `hashes.rs`, run `./check.sh --bless` and commit the new `Generated.lean`.

## What this does not show

- **SHA-256 and SHAKE256 are not proved.** They stay §8(b) primitives. The tests take them from the `sha2` and `shake` crates through the short wrappers in [`tests/support/hashes.rs`](../../crates/slh-verify/tests/support/hashes.rs), which are not proved either. FIPS 180-4 defines SHA-256 only below 2^61 bytes. Beyond that, the theorems speak of whatever function the given code computes.
- **It says nothing about `slh-dsa`**, which the node uses. The tests compare the two on valid and damaged signatures.
- **No person has compared `Fips205.lean` with the standard's PDF.** A second AI agent did, from the PDF's text, in the [review of #637](https://github.com/post-quantum-reserve/core/pull/637#pullrequestreview-6504049137), and found no difference. That review came before §11 was added. The author of §11 compared it with the PDF's text, and it was run, unproved, on the 24 NIST and one-check vectors whose context fits in 255 bytes, with a separate SHA-256 and SHAKE256 written in Lean. All verdicts were right. The first agent wrote the rest and compared it, algorithm by algorithm, with the independent Lean transcription in note 14 of [`anthropics/crypto-notes`](https://github.com/anthropics/crypto-notes) (commit `a9d52cd`). The file is not under the G1 lock.
- **No CI job runs the proof**, so `Generated.lean` can fall behind the Rust. CI does run the Rust tests.
- The proofs trust Charon, Aeneas, the compilers and Aeneas's Lean models of the standard library.
- It does not admit this code to consensus use (`ARCHITECTURE.md` §8).

## Why a new verifier

The existing crates do not translate (tried with nightly-2026.12.07, unmodified):

| Route | Result |
| --- | --- |
| `slh-dsa` 0.2.0 | Charon extracts it, Aeneas stops with 199 errors. Every key and signature is a `hybrid_array::Array`, whose traits refer to each other in a circle |
| `fips205` 0.5.0 | Refused: the hash functions are function pointers in a struct |
| Rattle (#274, closed without a trial) | Not tried. By its own README a research preview, with x86-64 only and known soundness holes in the checker |
| This crate, about 480 lines | Translates without axioms |

## Do the tests and proofs notice a mistake?

Fourteen faults were put into the Rust one at a time. The crate's tests failed for each, so each one is a real mistake, and the proofs stopped compiling for each:

- WOTS+: the checksum adds the wrong amount, one of its digits is not masked, a chain stops one step early, the key is hashed with the wrong address type
- Trees: left and right swapped, the height off by one, the layer left out of the address, the tree index one bit too long, the leaf index one bit too short
- FORS: the tree number left out of the leaf index, the last tree skipped, the key pair left out of the last address
- The end: the last byte of the root not compared (caught by the one-check vectors and by a test with constant hash functions), a wrong context prefix

Nineteen more were put into the hash functions of `hashes.rs`, with the same result:

- SHA2: a wrong layer, tree or type byte in the compressed address, no compression, 47 zeros of padding instead of 48, the end of the digest instead of its start, only the first part of the message read, left and right swapped
- `H_msg` for SHA2: the root or the message left out of the inner hash, the randomizer, the seed or the counter left out of MGF1, the counter starting at 1, the mask taken from byte 2
- SHAKE: the address or the seed left out, left and right swapped, the seed and the root swapped in `H_msg`

In a few cases the first error was only a missing name or step. A harmless rewrite of one checksum digit also stopped the proof, while the tests still passed.

So a failed proof is a reason to look, not a verdict.

## Speed

Medians of 200 verifications in each of three runs on a shared cloud machine, so only a rough comparison:

| | `slh-verify` | `slh-dsa` |
| --- | --- | --- |
| SHA2-128s | 208 to 227 µs | 168 to 181 µs |
| SHAKE-128s | 929 to 941 µs | 987 to 997 µs |

Both use the same hash crates. Moving the hash functions into the crate, behind the two traits, made SHA2 about a tenth slower: the old code took 189 to 203 µs in alternating runs on the same machine. SHAKE did not change.

## What a full proof would take

About 1,900 lines of Lean prove about 480 lines of Rust. Nothing between the two hash primitives and the verdict is left. What remains is an estimate:

1. **Lock and check.** A person compares `Fips205.lean` with the PDF, it goes under the G1 lock, and the proof joins the CI job of the rule code proofs (#600). One pull request.
2. **Use it in the node**, with `slh-dsa` and `fips205` kept as the two independent references in the tests. One pull request, only if the maintainer decides to change the verifier that consensus uses. §8 does not require it.
