# Threat Model — continuon-org/core

- **Status:** Phase 0 (pre-mainnet, no live funds at risk; Testnet v0 sprint).
- **Purpose:** Concise, repository-grounded threat model and security review guidance for automated scanners (including Codex Security Review) and human/agent reviewers.
- **Governance precedence:** This document is non-binding security context. Where it disagrees with [`CONSTITUTION.md`](../CONSTITUTION.md), the Constitution wins.
- **Canonical sources:** [`CONSTITUTION.md`](../CONSTITUTION.md), [`ARCHITECTURE.md`](../ARCHITECTURE.md) (§2, §4, §7, §8), [`REVIEW.md`](../REVIEW.md) (§4), [`SECURITY.md`](../SECURITY.md), and [`.github/workflows/ci-gates.yml`](../.github/workflows/ci-gates.yml).

---

## 1. System Overview & Critical Assets

### Repository Layout

- [`crates/core-types/`](../crates/core-types/) — Consensus-candidate Rust primitives: emission schedule ([`emission.rs`](../crates/core-types/src/emission.rs)), Merkle verification ([`merkle.rs`](../crates/core-types/src/merkle.rs)), Mersenne31 prime-field arithmetic ([`mersenne31.rs`](../crates/core-types/src/mersenne31.rs)), and value-conservation helper ([`lib.rs`](../crates/core-types/src/lib.rs) `verify_value_conservation`).
- `crates/node/` *(upcoming Testnet v0)* — Consensus block and transaction validation, UTXO state transition, heaviest-work fork choice, and peer networking.
- [`crates/pq-bench/`](../crates/pq-bench/) & [`crates/adversary-sim/`](../crates/adversary-sim/) — Offline, non-consensus cryptographic benchmarks and adversary simulation harnesses (`A1` rental, `A2` partition DAA, `A3` constrained-link relay).
- [`lean/`](../lean/) — Isolated Lean 4 formal verification packages (`*Spec.lean`, `*Proofs.lean`, [`lean/CoreLemmas/`](../lean/CoreLemmas/), `AxiomCheck.lean`, `ExportVectors.lean`, plus statement-only [`lean/open-challenges/`](../lean/open-challenges/)).
- [`vectors/`](../vectors/) — Deterministic Lean ↔ Rust differential test vectors ([`verified_vectors.json`](../vectors/verified_vectors.json), [`emission_vectors.json`](../vectors/emission_vectors.json), [`mersenne31_vectors.json`](../vectors/mersenne31_vectors.json)).
- [`.github/workflows/`](../.github/workflows/) & [`scripts/`](../scripts/) — CI verification gates (`G0`–`G3`) and deterministic [`LEDGER.json`](../LEDGER.json) validation/leaderboard generation ([`scripts/generate_leaderboard.py`](../scripts/generate_leaderboard.py)).

### Critical Assets

1. **Monetary & value-conservation integrity:** Deterministic emission schedule with a hard 21M supply cap, strict `sum(outputs) <= sum(inputs) + subsidy` conservation (coinbase bounded by subsidy + fees), and zero unbacked inflation or arithmetic wraparound.
2. **Cryptographic & Merkle binding soundness:** Post-quantum, hash-only Layer 1 (zero elliptic curves, discrete-log assumptions, lattices, or trusted setups), canonical wire encodings, and strict domain separation across Merkle leaves, internal nodes, padding sentinels, sighashes, and `scheme_id` dispatch.
3. **Consensus determinism & availability:** Identical consensus behavior across debug and `--release` builds, platform-independent decoding and arithmetic, and bounded CPU/memory verification work against DoS.
4. **Verification-gate & governance integrity:** Integrity of CI gates (`G0` license audit, `G1` Spec-Lock, `G2` Lean 4 standard-axiom proofs and byte-for-byte vector parity, `G3` Rust debug + release tests), [`LEDGER.json`](../LEDGER.json) accounting, and GitHub Actions workflow/token isolation.

---

## 2. Entry Points & Untrusted Inputs

### Consensus & Decoding Boundaries (`crates/core-types/`, future `crates/node/`)

Treat every caller, network peer, block, and transaction payload as untrusted and adversarially crafted:

- **Block headers & difficulty inputs:** 144-byte baseline header fields (`nonce`, `prev_hash`, `tx_merkle_root`, `witness_commitment_root`, `timestamp_u64`, `n_bits_u32`, `version_u32`), `MTP-11` timestamp windows, and 256-bit ASERT difficulty state.
- **Transactions, UTXOs & witnesses:** Input/output lists, atomic `Amount` (`u64`) values, coinbase/subsidy/fee claims, spend templates, `scheme_id` tags, `SLH-DSA` public keys and 7,856-byte signatures, and serialized byte slices.
- **Merkle proofs & field elements:** Arbitrary `leaf_bytes`, `leaf_index`, untrusted prover-supplied `leaf_count` (must come from committed header/transaction data instead), sibling digests, and 32-bit Mersenne31 wire values.
- **Expected input hazards:** Arbitrarily large lengths, zero-length/empty inputs, trailing bytes, non-canonical representations, out-of-range indices, integer overflow inputs, and malformed cryptographic encodings.

### Public Fork PRs & Supply Chain (`.github/workflows/`, `scripts/`, `Cargo.toml`, `lean/*/lakefile.*`)

External contributors and autonomous agent swarms submit PRs from public forks:

- **Untrusted PR inputs:** Code diffs, PR titles, PR bodies, PR comments, branch/ref metadata, Cargo dependency additions, `build.rs` build scripts, proc-macros, and Lean `lakefile.lean` / `lakefile.toml` scripts.
- **CI execution context:** [`.github/workflows/ci-gates.yml`](../.github/workflows/ci-gates.yml) triggers on `pull_request` targeting `main` with `permissions: contents: read`. Build scripts (`build.rs`, proc-macros, Lake builds) execute untrusted code during CI runs; `on: pull_request` runs workflow definitions and checked-out scripts from the candidate PR tree, so read-only credentials limit GitHub write blast radius without making PR-controlled policy verdicts trustworthy.

---

## 3. Trust Boundaries, Security Assumptions & Phase 0 Scope Limits

### Boundary 1: Wire Input → Consensus Primitives

- Every consensus check, bounds check, and canonical-encoding validation **must** execute in **both debug and `--release` builds**. Never guard consensus invariants with `debug_assert!` or rely on debug-only overflow traps.
- **Mersenne31 boundary rule ([`mersenne31.rs`](../crates/core-types/src/mersenne31.rs)):** Internal field arithmetic helpers accept any `u32` and call `canonicalize` to prevent release-mode state corruption, **only** as internal arithmetic hygiene. Every wire, serialization, or consensus decoding boundary **must** call `from_canonical` (`a < P`) and reject `a >= P` so no field element has multiple valid encodings.
- **Merkle `leaf_count` commitment boundary ([`merkle.rs`](../crates/core-types/src/merkle.rs)):** `verify_domain_merkle_proof` does **not** authenticate `leaf_count` — distinct counts sharing a tree depth (such as `5` and `8`) accept identical proofs. Every consensus caller **must** derive `leaf_count` from committed header or transaction data covered by PoW or signature, never from the prover.

### Boundary 2: Prototype vs. Admitted Consensus Code (`ARCHITECTURE.md` §8)

Consensus code (anything in `crates/node/` or workspace dependencies deciding block/tx validity or heaviest-work chain selection) admits components strictly through one of two paths:

- **(a) Protocol-specific consensus logic** (emission, coinbase maturity, fee accounting, Merkle binding, 256-bit ASERT DAA, `n_bits` expansion/canonicity and PoW comparison, `MTP-11`/locktime bounds, `B_max`, canonical header/tx encodings, sighash construction and domain tags, spend-template and `scheme_id` dispatch, UTXO state transition, fork choice) may be admitted **only when**:
  1. A `*Spec.lean` statement is merged and spec-locked (`G1`).
  2. Its proofs pass `G2` with standard axioms only.
  3. Rust ↔ Lean differential vectors for it are checked in CI.
  - **In-tree prototype & test-only boundaries today:**
    - `merkle::verify_merkle_proof` and `merkle::test_mix_hash` in [`merkle.rs`](../crates/core-types/src/merkle.rs) are **abstract differential-vector-test helpers only** (non-cryptographic, no domain separation, no tree-depth validation) and **must never** be called from consensus code.
    - `merkle::verify_domain_merkle_proof` has a locked Lean spec, proofs and CI differential vectors with a toy hash ([`lean/domain-merkle`](../lean/domain-merkle/DomainMerkle/DomainMerkleSpec.lean)) but remains a **prototype** until an admission PR registers it in [`consensus-registry.yaml`](../lean/consensus-registry.yaml).
    - [`lib.rs`](../crates/core-types/src/lib.rs) `verify_value_conservation` remains a **Rust-only prototype**: it has no CI differential vectors and no admission under §8(a) (the full rule is planned for `SpendSpec`).
- **(b) Standardized cryptographic primitives** (`SHA3-256`, `SLH-DSA-SHA2-128s` / `SLH-DSA-SHAKE-128s`, and any `RFC-002` second hash family) require:
  1. Pinned, [`deny.toml`](../deny.toml)-compliant (`G0`) implementations.
  2. Official known-answer tests in CI (NIST CAVP/ACVP or designer vectors).
  3. CI differential testing on **both valid and malformed inputs** against an independent reference implementation (only this independent differential-testing requirement is waivable, strictly for a **newly standardized** primitive with only one implementation, requiring an external audit and maintainer `spec-lock-approved` sign-off; official KATs and `G0`/pinning are never waivable).
  - Wrappers, mode/parameter selection, `scheme_id` dispatch, message encoding, and domain tags around primitives are protocol logic under **(a)**.

### Boundary 3: Formal Specs vs. Proofs & Vector Parity

- `*Spec.lean` files and everything of ours they import are G1-locked; proofs belong in `*Proofs.lean` or [`lean/CoreLemmas/`](../lean/CoreLemmas/).
- All non-exempt Lake packages under [`lean/`](../lean/) must build with **zero `sorry` / `sorryAx`**, **zero custom `axiom` declarations**, and transitive axioms strictly within `{propext, Classical.choice, Quot.sound}` verified by each package's `Axioms.lean`, which `G2` runs on the replayed files (`lake exe axioms` runs the same check locally).
- Rust implementations must remain semantically faithful to the Lean models they mirror and match CI-checked [`vectors/verified_vectors.json`](../vectors/verified_vectors.json), [`vectors/emission_vectors.json`](../vectors/emission_vectors.json) and [`vectors/mersenne31_vectors.json`](../vectors/mersenne31_vectors.json) byte-for-byte.

### Boundary 4: Untrusted PRs vs. Governance & CI

- **G1-locked files:** [`CONSTITUTION.md`](../CONSTITUTION.md), [`deny.toml`](../deny.toml), [`LEDGER.json`](../LEDGER.json), [`INCENTIVES.md`](../INCENTIVES.md), `.github/workflows/*`, the consensus registry and specification manifest, the `*Spec.lean`, `Axioms.lean` and Lake configuration of every package under `lean/` and of `verification/rules-aeneas`, and the scripts G2 judges them with (full list: `G1_GLOBS` in [`scripts/check_review_passes.py`](../scripts/check_review_passes.py)) may not be modified without maintainer `spec-lock-approved` authorization.
- **Trusted-ref enforcement boundary:** Required lock, policy, and Spec-Lock gates are **only** fail-closed against malicious PRs when the enforcing workflow and checker execute from a **trusted base ref** (treating the candidate PR commit/tree strictly as data) and never execute candidate-controlled policy scripts.
- **Zero secrets:** No API keys, private keys, seed phrases, RPC tokens, or credentials may be committed to the repository.

### Phase 0 Scope Limits

- No live Mainnet or Testnet funds and no deployed node exist today. [`crates/node`](../crates/node/), [`crates/node-rpc`](../crates/node-rpc/), [`crates/devnet`](../crates/devnet/) and the wallet crates are prototypes for local tests. The RPC server accepts connections from the same computer only, and wallet files are not encrypted.
- [`crates/pq-bench/`](../crates/pq-bench/) and [`crates/adversary-sim/`](../crates/adversary-sim/) are offline benchmarking and simulation tools, not consensus or network services.
- Public PR review findings are publicly visible on GitHub.

---

## 4. Adversary Model (Aligned with `ARCHITECTURE.md` §2)

| ID | Adversary Capability | Threat & Target Component | Mitigations & Verification Anchor |
| --- | --- | --- | --- |
| **A1** | **Rented general-purpose compute** (cloud GPUs/FPGAs, off-peak hyperscaler capacity) | Cold-start or sustained 51% reorgs with zero sunk cost (`RFC-002`, `crates/adversary-sim/`, future `crates/node/`) | Nonce-first 144 B header (removes midstate shortcut), candidate single/dual-family hash PoW, cost-model evaluation (`a1_rental.rs`). |
| **A2** | **Network partition (40–60% hashrate)** | Difficulty stalls, arithmetic overflow/inversion, or split divergence on rejoin (`RFC-001`, future `crates/node/`) | 256-bit integer fixed-point ASERT DAA with checked signed drift, `MTP-11` timestamps, `a2_partition.rs` simulation. |
| **A3** | **Constrained-link / high-latency network** | Structural miner centralization via high orphan rates or large witness propagation (`RFC-001`, `RFC-003`) | `T = 120 s` / `B_max = 2 MiB` baseline, bounded block/witness budgets, `a3_starlink.rs` relay simulation. |
| **A4** | **Quantum & AI-assisted cryptanalysis** | Shor break of signatures, single-hash-family break, trusted-setup compromise (`CONSTITUTION.md` §2, `RFC-003`) | Zero elliptic curves/lattices/trusted setups; stateless hash-only signatures with dual-family `scheme_id` agility (`0x01` `SLH-DSA-SHA2-128s`, `0x02` `SLH-DSA-SHAKE-128s`). |
| **A5** | **Consensus implementation & encoding bugs** | Panics/DoS, integer overflow, debug/release divergence, non-canonical encodings, Merkle forgery (`crates/core-types/`, `crates/node/`) | Release-checked arithmetic and canonical decoders (`from_canonical`), domain-separated depth-checked Merkle, Lean specs/proofs (`G2`), debug + release tests (`G3`). |
| **A6** | **Verification-gate, Lean-soundness & CI supply-chain attacker** | `G0`–`G3` bypass, `*Spec.lean` weakening/vacuity, GitHub Actions script injection / `pull_request_target` abuse, malicious `build.rs`/proc-macro/`lakefile`, candidate-controlled policy scripts, PR prompt injection | `G1` locked-path enforcement and `G2` Lake discovery, proof replay and axiom audit (`scripts/lean_check.py`; fail-closed against malicious PRs only when the enforcing workflow and checker execute from a trusted base ref treating the candidate tree strictly as data), `cargo deny` (`G0`), read-only `pull_request` permissions, `scripts/generate_leaderboard.py --check`. |

### Named threat: one farm gets the first chips (exclusive first-batch chip capture)

**What happens.** The first dedicated chips for `pow_hash` (`BLAKE3` of the header inside `0x07`-tagged `SHA3-256`) go to a single operator, because it designed them privately or bought the whole first batch. Everyone else still mines on GPUs and FPGAs. If the operator's hashrate exceeds everyone else's combined, it finds most blocks, collects most of the new coins, and can censor or reorganise the chain until enough competing hashrate arrives.

**Why A1 does not cover it.** A1 is rented, general-purpose hardware with no sunk cost, used for hours. This operator owns single-purpose hardware and can hold its lead for months. Its sunk cost is a reason not to destroy the coin's value. It is no protection against concentrated issuance or censorship.

**Why it is plausible.**

- With the current inputs of [`a1_rental.rs`](../crates/adversary-sim/src/a1_rental.rs), a dedicated chip does about 315 times the hashes per watt of an RTX 4090 GPU and about 56 times those of a tuned FPGA miner `[estimate]`. Published FPGA figures range widely and give a lead of roughly 30 to 180 times over an FPGA `[estimate]`. None of these rates is measured on our proof of work yet: the GPU row has no source, and the chip and FPGA rows are derived from miners for other coins. Measuring the GPU rate is part of #95. An operator with `M` times the hashrate of all other miners finds about `M / (M + 1)` of the blocks if it mines honestly `[computed]`. Once `M > 1` it can ignore rival blocks and take all of them.
- The proof-of-work rule is public, so chip design can start as soon as the rule is final. It need not wait for the launch.
- Tari is a recent parallel. Its mainnet [went live on 6 May 2025](https://github.com/tari-project/universe/blob/main/CHANGELOG.md), and one maker [announced the first dedicated chip](https://www.goldshell.com/goldshell-to-launch-the-first-asic-miner-for-tari-xtm) for its SHA3-based mining lane in September 2025. That machine cannot mine CTN, whose proof of work has a BLAKE3 step. The example shows how soon chips can follow a launch. It does not show that one farm captured them.

**What limits it, and what does not.**

| Measure | Effect on this threat |
| --- | --- |
| ASERT difficulty (`T = 120 s`, half-life 172,800 s) | Keeps total issuance near schedule: when an operator with `M` times everyone else's hashrate joins and stays, about `1,440 · log2(M + 1)` blocks are brought forward in total `[computed]`. It does not change the operator's share of blocks. |
| Conservative `GENESIS_NBITS` (`F_safety ≥ 10`) | Limits early blocks at launch. No effect on share. |
| `BLAKE3` step in the proof of work | Stops chips built for plain SHA3-256 coins from mining CTN. It does not stop a chip built for Continuon. |
| Open RTL, FPGA and GPU kernels before launch (#95) | The main mitigation, not yet built. It lowers the design cost for a second supplier and narrows the gap between private and public miners. It does not give anyone foundry capacity or an equal place in the queue. |

**Residual risk.** Consensus cannot prevent this or reliably detect it, because an operator can spread its blocks over many `miner_tag` values and addresses. How many coins are exposed depends on how long the lead lasts and on the emission schedule (#126).

---

## 5. High-Priority Review Areas (What to Flag)

### `crates/core-types/` and future `crates/node/`

- **Panics & DoS on untrusted bytes:** Any `unwrap()`, `expect()`, unchecked indexing (`slice[i]`), panicking `split_at`, unbounded allocations (`Vec::with_capacity` from wire lengths), unbounded recursion/loops, or un-metered signature/Merkle verification work.
- **Arithmetic & debug/release divergence:** Unchecked `+`, `-`, `*`, `/` on supply/fees/weights/heights/targets, shift counts `>= bitwidth`, truncating or sign-changing `as` casts, `debug_assert!`-only invariant enforcement, or nondeterminism (floats, `HashMap`/`HashSet` iteration order, platform-dependent `usize` serialization).
- **Non-canonical encodings & malleability:** Calling `mersenne31::canonicalize` instead of `from_canonical` at decoding boundaries, failing to enforce `compress(expand(n_bits)) == n_bits`, accepting non-minimal varints, or ignoring trailing bytes in decoders.
- **Merkle, sighash & domain-separation flaws:** Missing `0x00` leaf / `0x01` node / `0x02` padding sentinel separation, last-leaf duplication (CVE-2012-2459), **accepting `leaf_count` from the prover instead of committed header/transaction data** (counts sharing a depth such as `5` and `8` accept identical proofs), missing proof-length check (`proof.len() == expected_merkle_depth(leaf_count)` derived from that committed count), missing `genesis_hash` replay protection or `scheme_id` binding in sighashes, or calling `verify_merkle_proof` / `test_mix_hash` from consensus paths.
- **Consensus admission & constitutional violations:** Importing unverified consensus logic into `crates/node/` without satisfying [`ARCHITECTURE.md`](../ARCHITECTURE.md) §8, introducing elliptic-curve/lattice/trusted-setup primitives on L1, or secret-dependent branching/timing in signing/key-handling code.

### `.github/workflows/` and `scripts/`

- **Workflow injection & privilege escalation:** Interpolating untrusted `${{ github.event.* }}` values (PR titles, branches, bodies, commit messages, labels) directly into shell `run:` blocks, introducing `pull_request_target` with untrusted head code checkouts or execution of candidate scripts, widening `permissions:` beyond `contents: read`, using unpinned third-party actions, or exposing secrets to fork PR builds.
- **CI gate & trusted-ref bypasses:** **Flag any required policy, Spec-Lock, or grading gate whose workflow definition or checker script executes from the untrusted PR candidate tree rather than a trusted base ref (treating the candidate commit/tree strictly as data).** Also flag skipping new `lean/<pkg>/` packages in `G2` auto-discovery (e.g., nested directories past `-maxdepth 2` or another package that rule L007 of `scripts/repo_lint.py` exempts from `axioms`), masking `lake exe axioms` failures, weakening `G1` locked-path globs or `spec-lock-approved` enforcement, or omitting `--locked` / `--release` from `G3`.
- **Ledger & script integrity:** Arithmetic, `Decimal`, or schema-validation bugs in [`scripts/generate_leaderboard.py`](../scripts/generate_leaderboard.py) (especially silent false-passes in `--check` mode), path traversal, or unsafe subprocess/shell execution in future CI or grader scripts.

### `lean/` and `vectors/`

- Weakening or altering `*Spec.lean` theorem statements, introducing vacuous/contradictory hypotheses or under-constrained predicates, adding `sorry` / `sorryAx` or custom `axiom` declarations, using `@[implemented_by]` / `@[extern]` / `unsafe` escapes, omitting theorems from `AxiomCheck.lean`, or breaking Lean ↔ Rust differential parity against [`vectors/`](../vectors/).

### Dependencies (`Cargo.toml`, `Cargo.lock`, `deny.toml`)

- Adding dependencies with copyleft or unlisted licenses outside [`deny.toml`](../deny.toml), unpinned or git-branch dependencies in consensus paths, or suspicious `build.rs` / proc-macro code executing arbitrary commands or network/filesystem reads.

---

## 6. Historical Vulnerability Classes (Regression Checklist)

All documented historical breaks from [`ARCHITECTURE.md`](../ARCHITECTURE.md) §7 must remain regression-protected:

1. **Merkle second-preimage & odd-tree last-leaf forgery (`#46`):** Require `0x00` leaf / `0x01` node / `0x02` sentinel padding tags, proof length strictly equal to `expected_merkle_depth(leaf_count)` **derived from a committed `leaf_count` (never prover-supplied)** (with single-leaf depth `0`), and never duplicate the last leaf (CVE-2012-2459).
2. **Debug-only consensus bounds (`#46`):** `mersenne31.rs` previously relied on 7 `debug_assert!` sites that vanished in release builds; every consensus check must execute in `--release` (`G3`).
3. **PoW midstate shortcut & non-canonical `n_bits` (`#43`):** Keep the nonce in the first 32 bytes of the 144 B header (inside SHA3-256's 136 B rate block) and enforce `compress(expand(n_bits)) == n_bits`.
4. **DAA `u128` overflow causing monotonicity inversion (`#41`):** Perform ASERT target arithmetic in full 256-bit precision with checked signed drift.
5. **Rich spend-template exploits (`#50`):** HTLC/richer script drafts exhibited fee-siphoning, supply-minting, sighash, and timelock breaks; keep Testnet v0 restricted to the single P2PKH-equivalent spend template until richer templates are formally specified.

---

## 7. De-Prioritize / Out-of-Scope Noise

Do **not** clutter PRs with findings in these categories unless they introduce a concrete security or CI vulnerability:

- Formatting, naming, or lint style nits already enforced deterministically by CI (`rustfmt` / `clippy`).
- Non-consensus modeling simplifications inside [`crates/adversary-sim/`](../crates/adversary-sim/) or offline timing/allocation helpers in [`crates/pq-bench/`](../crates/pq-bench/) (unless they introduce `unsafe`, supply-chain risks, or are imported into consensus code).
- `merkle::test_mix_hash` and `merkle::verify_merkle_proof` being non-cryptographic or undomained **when strictly confined to Lean ↔ Rust differential vector tests** (flag immediately as high/critical if ever called by consensus or node validation code).
- Generic prose-only hardening advice on [`rfcs/`](../rfcs/) without a concrete attack vector, failure input, or spec contradiction (see [`REVIEW.md`](../REVIEW.md) §2.5 and [`SECURITY.md`](../SECURITY.md)).
