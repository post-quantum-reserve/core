# L1 500-Year Hash Security Bounds (`tools/hash-margins`)

Offline, zero-dependency Python 3 calculator that recomputes the 500-year hash security margins of the Continuon / PQR Layer 1 (`SHA3-256` protocol commitments and the `BLAKE3`-inside-`SHA3-256` `pow_hash` Proof of Work) using exact integer / rational arithmetic (`int`, `fractions.Fraction`) and 100-digit `decimal.Decimal` logarithms, relying strictly on generic query/birthday/Grover bounds and published proofs. Notes `000094` and `000095` are cited from [anthropics/crypto-notes](https://github.com/anthropics/crypto-notes) at commit `a9d52cd52f439085d5bcb306a8c318cd258878e9`; "proved" means proved in the note, with its authors' Lean proofs, which were not rebuilt here.

## Usage

```bash
# Print the human-readable report and summary table
python3 tools/hash-margins/hash_margins.py

# Print machine-readable JSON
python3 tools/hash-margins/hash_margins.py --json

# Override horizon or bounds from a local JSON file (strict exact integers only)
python3 tools/hash-margins/hash_margins.py --config config.json

# Run deterministic unit tests
python3 -m unittest discover -s tools/hash-margins -p 'test_*.py' -v
```

The tool never opens a network connection and rejects malformed or untrusted `--config` files (including floats, booleans, duplicate JSON keys, invalid UTF-8, or unsafe target bounds) with a non-zero exit code and a single `error:` message on `stderr`.

## Summary of Results & Epistemic Classification

1. **Targets over 500 nominal Julian years (`rfcs/specs/wave2-tier1-consensus.md` §§2, 3.3.1, 4.1–4.5, 5; `DomainMerkleSpec.lean`):**
   - At `T = 120 s` (`262,980` blocks per `365.25`-day Julian year), 500 years produce **`131,490,000`** mined blocks (`131,490,001` including unmined Genesis, `2^27.0`) `[computed (spec)]`.
   - Each consensus-valid block (`block_weight <= 2,097,152`) holds at most **`264`** transactions (`1` `12 B` `Coinbase` + `263` minimal `7,956 B` `Spend`s = `2,092,587` weight), yielding at most **`34,713,360,001`** transactions (`2^35.0`), or **`538,583,040,001`** (`2^39.0`) under the wire framing limit `MAX_BLOCK_TXS = 4,096` `[computed (spec)]`.
   - Across all L1 256-bit `SHA3-256` and `BLAKE3` calls (`block_id`, `BLAKE3(header)`, the `0x08` and `0x07` `pow_hash` stages, `0x00`/`0x01`/`0x02`/`0x03`/`0x04` Merkle digests, `0x10` `txid`, `0x11` `witness_hash`, `0x12` `wtxid`, `0x21..0x25` shared sighash sub-digests, `0x20` `SighashPreimage`, and `0x30` `locking_digest`), a single consensus-valid block creates at most **`4,100`** distinct new digests (`539,109,000,020 ≈ 2^39.0` over 500 years, reached at `5` txs and `4,033` `Spendable` outputs) and performs at most **`4,227`** 256-bit hash evaluations (`555,808,230,008 ≈ 2^39.0`, reached at `257` txs and `120` `Spendable` outputs) `[computed (spec)]`.
   - **Safe round upper bound:** **`M = 2^50`** (`1,125,899,906,842,624`) `[assumed]`. This clean even power of two provides `> 2,088×` headroom over the 500-year consensus-valid L1 digest ceiling (absorbing orphaned forks, unconfirmed mempool relay, off-consensus `0x40..0x4F` proof transcripts, and multi-millennium chain life), `> 159×` over the `4,096`-tx wire framing ceiling (`7.04 × 10^12 ≈ 2^42.7`), and `> 8.2×` even if all `<= 1,027,752` internal FIPS 205 `SLH-DSA-128s` primitive compressions per block (`1.36 × 10^14 ≈ 2^47.0`) are added. Treating all `M` digests as a single target pool is also strictly conservative because `wave2` §2.3 prefixes every L1 `SHA3-256` preimage with a unique 1-byte domain tag.

2. **Multi-target second-preimage costs (`N = 2^256`, `M = 2^50`):**
   - **Classical:** `N / M = 2^206.0` expected queries (`50%` success at `(ln 2) * 2^206 ≈ 2^205.5`) `[generic, classical random-oracle model; Biham 2002, HRS16 §2, FIPS 205 §1.3]`.
   - **Grover (unbounded sequential depth):** `sqrt(N / M) = 2^103.0` query scale (`⌊(π / 4) * 2^103⌋ ≈ 2^102.7` single-run optimal rotation; `≈ 2^101.7` Zalka `p = 1/2` lower bound) `[generic, quantum query model with free M-target lookup; BBBV97, BBHT98 §§2 & 4, Zalka 1999 §II]`.
   - **Sequential depth limit `MAXDEPTH = D = 2^64`:** `N / (M * D) = 2^142.0` query scale across `P = N / (M * D^2) = 2^78.0` parallel runs (`(π^2 / 16) * 2^142 ≈ 2^141.3`) `[generic, parallel quantum query ceiling with free M-target lookup; Zalka 1999 §IV, JMdW17]`. When `D = 2^64` counts step depth without free coherent lookup across `2^50` targets, single-target parallel Grover costs `N / D = 2^192.0` queries (`NIST PQC §4.A.5`), and Banegas–Bernstein (`SAC 2017` §7) sits strictly between `2^142` and `2^192`.

3. **Joint quantum bound of the SHA-3 family (`anthropics/crypto-notes` Note `000094`):**
   - Theorem 1.1 / Theorem 10.4 and Corollary 10.7 (§10.4) prove in the **quantum ideal-permutation indifferentiability model** (superposition forward/inverse queries to a uniform random `1600`-bit permutation `φ, φ⁻¹` and superposition sponge hash queries, single-stage game with one stateful quantum adversary and no permutation-dependent advice, counting total real-world `φ, φ⁻¹` calls `q`) that any collection of distinct SHA-3 / SHAKE / cSHAKE functions is jointly indifferentiable from independent random oracles with distinguisher advantage at most `15 * q * sqrt((q + 4) / 2^c)`, where `c` is the smallest capacity in use `[proved]`:
     - **`c = 512` bits** (current PQR L1: `SHA3-256` has `c = 512` in FIPS 202 Table 4, and `SLH-DSA-SHAKE-128s` uses `SHAKE256` with `c = 512` in FIPS 205 §11.1): **`2^167.3`** queries for advantage `<= 1/2` rounded down (matching Note `000094` Table 1; exact root `2^167.4` to nearest tenth; inner-collision attack ceiling `c / 3 = 170.7`).
     - **`c = 256` bits** (if `SHAKE128` / `cSHAKE128` were ever added alongside `SHA3-256` / `SHAKE256`): **`2^82.0`** queries for advantage `<= 1/2` rounded down (matching Note `000094` Table 1; exact root `2^82.1` to nearest tenth; inner-collision attack ceiling `c / 3 = 85.3`).

4. **Quantum collisions and memory (`anthropics/crypto-notes` Note `000095`):**
   - In the **quantum random-oracle (black-box uniform random function) query model** for `N = 2^256`, collision probability `>= 1/2`, and arbitrary domain size `M`, where memory `S` counts **both qubits and classical bits** held across queries `[proved, Note 000095 Theorem 10.3, Proposition 6.18, Tables 2 & 3]`:
     - With **`S = 2^20` bits** of memory: **`> 2^91.1`** queries (`+5.8` bits / `~54.4×` above the cube-root figure `2^85.3`).
     - With **`S = 2^40` bits** of memory: **`> 2^87.3`** queries (`+2.0` bits / `~3.9×` above `2^85.3`).
     - **Scope:** these floors hold for a black-box random function only. Note `000095` (after its Table 2) says they are not proved for `SHA3-256` or `BLAKE3` as built, even with an ideal permutation or block cipher, because indifferentiability does not preserve memory bounds, so they cannot be combined with section 3. Section 5 tags them as assumed where it uses them.
     - By contrast, the often-quoted cube-root figure `N^(1/3) = 2^(256/3) ≈ 2^85.3` (Brassard–Høyer–Tapp 1998; Zhandry 2015) requires storing a table of `~2^85.3` values (Corollary 10.2), and Note `000095`'s proved lower bound stays strictly above `2^(256/3)` up to `S = 2^53` bits of memory.

5. **One proof of work for two blocks (`wave2` §§2.1, 2.2, 3.2, 3.3; `BLAKE3` 2020 §§2.1–2.4 & Table 3):**
   - `header_144B` (`144 B <= 1,024 B`) occupies one BLAKE3 chunk (`t = 0`) of three `64 B` compression blocks:
     - **Block 0 (`[0..64]`, `b = 64`, `d = CHUNK_START = 1`):** `nonce[0..32]` `||` `prev_hash[32..64]`
     - **Block 1 (`[64..128]`, `b = 64`, `d = 0`):** `tx_merkle_root[64..96]` `||` `witness_commitment_root[96..128]`
     - **Block 2 (`[128..144]` + `48 B` zero-pad, `b = 16`, `d = CHUNK_END | ROOT = 10`):** `timestamp_u64le[128..136]` `||` `n_bits_u32le[136..140]` `||` `version_u32le[140..144]`
   - `SHA3-256` stages (`wave2` `v5.7`): `pow_hash(header) = SHA3-256(0x07 || BLAKE3(header_144B) || header[0..32] || context)` with `context = SHA3-256(0x08 || header[32..144])` (`97 B` and `113 B < 136 B` rate, `1` `Keccak-f[1600]` permutation each; the context is computed once per template and timestamp); `block_id(header) = SHA3-256(0x06 || header_144B)` (`145 B`, `2` permutations).
   - The outer input fixes the nonce and a digest of every other field, so two different headers with one `pow_hash` give a `SHA3-256` collision on their `0x07` or `0x08` inputs, whatever `BLAKE3` does (`PowBindsStmt` in `CodecSpec.lean`). Reusing a single PoW across two different parents therefore requires a 256-bit collision or second-preimage failure in `SHA3-256`; no `BLAKE3` collision or claw is enough. The costs below assume a generic `BLAKE3` unless they say otherwise:
     - Cheapest generic path (a target-filtered collision of the `97 B` outer inputs): costs `2^128 * sqrt(W_max)` classically (`>= 2^128`; `~2^86.3 * W_max^(1/6)` BHT quantum, an attack cost rather than a proved lower bound, and the `2^20` and `2^40` memory floors of Note `000095` are not proved for `SHA3-256` as built). Each header must still carry its own parent's `n_bits` (§3.3), a valid `timestamp` (§3.2) and its height's transactions (§4.2).
     - If `BLAKE3` gave no protection at all (a constant function), one `0x08` collision on `header[32..144]` makes the two outer inputs equal for every shared nonce. The two headers may sit on any two parents with their own `n_bits` and heights, because the whole of `header[32..144]` is inside the `0x08` input. `SHA3-256` alone then gives the floor `2^128 + W_max` classically (`2^85.3 + (π/4)sqrt(W_max)` BHT), still more than mining two blocks whenever `W < 2^128`.
     - A second preimage against an already-mined block costs `2^256` classically (`2^128` Grover; `2^192` under `MAXDEPTH = 2^64`). Every generic-`BLAKE3` path costs more than mining two separate blocks honestly (`W_1 + W_2`) whenever `W < 2^254`. Before `v5.7` the cheapest path was a `BLAKE3` Block-0 `cv_0` claw plus one shared PoW grind, `2^128 + W` classically.
