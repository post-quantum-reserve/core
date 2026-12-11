# ARCHITECTURE.md — Minimalist Store-of-Value Stack (Testnet v0 Draft)

- **Status:** Non-binding working baseline for adversarial review. It does **not** ratify `RFC-001`–`RFC-004`; every row below links to the RFC that will ratify or replace it.
- **Governance anchor:** [`CONSTITUTION.md`](./CONSTITUTION.md). Where this document and the Constitution disagree, the Constitution wins.
- **Purpose:** Fix a minimal baseline for **Testnet v0 (`crates/node`)**, and — more importantly — list the decisions that become **permanent at Mainnet** under §1.3 ossification, so they are settled deliberately rather than by default.

**Reading guide.** Every quantitative or correctness claim carries a tag:
`[measured: <source>]` reproducible benchmark · `[tested: <tests>]` merged tests run in CI in debug and `--release` (evidence, not a proof) · `[proved: <theorem>]` Lean 4, standard axioms · `[estimate]` analysis not yet backed by an executable artifact (Constitution §2.2: estimates are not security claims).

---

## 1. Goals & Non-Goals

**Goals**
1. A store of value whose monetary and consensus rules can be verified by a commodity node and **never need to change** after Mainnet.
2. Post-quantum security resting on the smallest possible assumption set: hash functions only.
3. Security that degrades gracefully under rented hashpower, network partitions, and long-horizon cryptanalytic surprises.

**Non-goals**
- High throughput, smart contracts, privacy pools, or L1 programmability (Constitution §1.3).
- Shipping features "later": after Mainnet there is no later. Anything deferred is deferred forever unless it fits inside a mechanism committed at genesis (§4).

---

## 2. Adversary Model

Adversaries are defined by **capability and cost**, not by geography. Each line names a target the design must meet and how it will be evidenced.

| ID | Adversary capability | Design target | Evidence status |
| --- | --- | --- | --- |
| **A1** | **Rented general-purpose compute** (cloud GPUs/FPGAs, hyperscaler off-peak capacity) applied for hours, with no sunk cost | Cost of a 6-block reorg must exceed the rental market's capacity for the PoW once dedicated ASICs exist; the **cold-start window** before that must be explicitly mitigated (§5, Q1) | `[estimate]` — needs a cost model with sources (rental $/hash, ASIC $/hash) |
| **A2** | **Network partition** of 40–60 % of hashrate (grid, cable, or regulatory) | Difficulty recovers within ~1 ASERT half-life on each side; no consensus split on rejoin beyond normal heaviest-work reorg | `[estimate]` — needs a DAA simulation harness |
| **A3** | **Constrained-link participants** (LEO satellite, high-latency/low-bandwidth regions) | Orphan rate stays low enough that a miner with a few seconds of extra propagation delay is not structurally disadvantaged. First-order model: orphan rate ≈ `1 − e^(−d/T)` for propagation delay `d` | `[estimate]` — needs a relay simulation with realistic `d` for 2 MiB blocks with compact relay |
| **A4** | **Cryptanalytic progress** — quantum (Shor, Grover) and AI-assisted classical cryptanalysis, including against implementation edge cases | No elliptic curves or lattices on L1; a break of **one** hash family must not lose funds (§4.1); Grover's quadratic speedup against PoW must stay practically irrelevant (it at most halves the work exponent for a single sequential searcher and parallelizes poorly; this should be revisited, not assumed, before Mainnet) | Partly `[proved]` for monetary invariants; crypto-agility design is new in this draft |
| **A5** | **Implementation bugs** in consensus code (overflow, release/debug divergence, non-canonical encodings) | Every consensus invariant checked in release builds; canonical encodings proved round-trip | Findings already harvested in §7; proofs listed in §8 |

---

## 3. Testnet v0 Working Baseline

| Layer | Baseline | Rationale | Ratifying RFC / Source |
| --- | --- | --- | --- |
| **Consensus** | Linear Nakamoto heaviest-work chain, `T = 120 s`, `B_max = 2 MiB` | Simplest auditable topology; longer `T` reduces orphan pressure for A3 | `RFC-001` (Draft PR #38, `@Seraphimchyk`) |
| **Difficulty** | 256-bit integer fixed-point `ASERT`, half-life `H = 172,800 s` (2 days), `MTP-11` timestamps | Path-independent, no floating point, recovers from A2 partitions | `RFC-001` (#38); overflow fix from #41 |
| **Proof of Work** | Hash-based, ASIC-friendly. **Candidates:** single `SHA3-256` (preferred over `SHA3-256d`, see note) or two-family `SHA3-256(BLAKE3(header))` | Cheap `O(1)` verification; sunk-cost miners | `RFC-002` (Draft PR #39) — open, see §5 Q1 |
| **Header (144 B)** | `nonce[0..32]` · `prev_hash[32..64]` · `tx_merkle_root[64..96]` · `witness_commitment_root[96..128]` · `timestamp_u64[128..136]` · `n_bits_u32[136..140]` · `version_u32[140..144]` | Nonce-first: SHA3-256's 136-byte rate block always contains the nonce, removing the first-block midstate shortcut (#43). `u64` timestamp avoids 2106 rollover | `RFC-002` (#39, #43) |
| **Signatures** | NIST FIPS 205 `SLH-DSA-SHA2-128s` (32 B public key, 7,856 B signature) behind a `scheme_id` (§4.1) | Stateless, hash-only, no trusted setup | `RFC-003` (Draft PRs #35, #48) |
| **Replay protection** | Sighash commits to `genesis_hash` | Testnet spends cannot be replayed on Mainnet | `RFC-003` |
| **State & scripts** | Plain UTXO; one spend template: single-signature pay-to-public-key-hash | Minimal attack surface (#50 showed how quickly richer templates break) | `RFC-003` |
| **Implementation** | RustCrypto `slh-dsa` *(never independently audited — pinned and cross-checked against NIST ACVP vectors)* or an ACVP-verified clean-room crate | Permissive license (G0); independent cross-check | `RFC-003` |

> [!NOTE]
> **Why not `SHA3-256d`?** Double hashing defends SHA-2 against length-extension; SHA-3's sponge construction is not vulnerable to it. The second pass adds cost (one extra permutation per attempt) without adding security. If a hedge is wanted, hashing through **two independent families** (`SHA3-256(BLAKE3(·))`) buys more than hashing twice through one.

---

## 4. Decisions That Become Permanent at Mainnet

Under Constitution §1.3 these cannot be revisited after launch. Each needs an explicit, reviewed answer before Mainnet — not a default inherited from Testnet.

### 4.1 Cryptographic agility for signatures
An ossified chain cannot migrate keys after a cryptanalytic surprise. **Proposal:** every output commits to `H(scheme_id ‖ public_key)`, and genesis enables **two** hash-based schemes from independent hash families:

| `scheme_id` | Scheme | Hash family | Sizes |
| --- | --- | --- | --- |
| `0x01` | `SLH-DSA-SHA2-128s` | SHA-2 | 32 B pk / 7,856 B sig |
| `0x02` | `SLH-DSA-SHAKE-128s` | Keccak | 32 B pk / 7,856 B sig |

A holder who splits savings across both schemes loses nothing if one family weakens. This adds **no new assumption**, only a second instance of an existing one. Unused `scheme_id` values stay invalid forever (no upgrade path is implied).

### 4.2 Emission schedule vs. block time
`crates/core-types/src/emission.rs` currently uses Bitcoin's constants (`HALVING_INTERVAL = 210,000`, `INITIAL_SUBSIDY = 50 coins`, cap 21 M). At `T = 120 s`, **210,000 blocks is ≈ 292 days**, so ~99 % of supply would be emitted in under 6 years. If a Bitcoin-like ~4-year halving cadence is intended, the constants must be rescaled together (e.g. `HALVING_INTERVAL = 1,050,000` ≈ 4.0 years, `INITIAL_SUBSIDY = 10 coins`, which preserves the 21 M cap: 2 × 1,050,000 × 10 = 21,000,000) and the Lean `EmissionSpec` re-locked. This is a monetary-policy decision for `RFC-004` / maintainers — flagged here because it is irreversible. Both open `RFC-004` drafts already propose this rescaling: #40 (`@khanglvm`) and #47 (`@moxingddyp`) use `HALVING_INTERVAL = 1,050,000` with `INITIAL_SUBSIDY = 9.75 coins` over a 20.475 M PoW budget (after a 2.5 % work-earned genesis allocation). A smooth per-block decay (`reward = (budget − issued) >> 21`, no halving cliffs) has been suggested as an alternative on those PRs.

### 4.3 Long-term security budget
With a hard cap and no tail emission, long-run security is paid **entirely by fees**. Capacity is small by construction:

- A 1-input / 2-output transaction is ≈ 8.0 KB (signature dominates), so a 2 MiB block holds ≈ 260 of them → **≈ 2.1 tx/s ≈ 66 M tx/year** `[estimate]`.
- Illustration only: a security budget of \$100 M/year implies ≈ \$1.50 average fee per transaction; \$1 B/year implies ≈ \$15.

This is the central economic trade-off of a hash-signature store of value and must be argued explicitly in `RFC-004`, alongside the signature-size levers in §5 Q2.

### 4.4 Serialization, spend templates, and limits
Canonical transaction/header encoding, the exact spend template(s), `B_max`, and sighash layout are all permanent. Each must have a Lean round-trip / canonicity proof before Mainnet (§8).

### 4.5 Off-Chain Non-Coercive Evolution & Anti-Gatekeeper Boundary (`RFC-005` / `#71` / `#72`)
Permanent L1 ossification ([`CONSTITUTION.md`](./CONSTITUTION.md) §1.3) keeps monetary rules governance-free on-chain, while off-chain release verification and emergency-fork mechanics avoid defaulting to a human maintainer priesthood:

- **Canonical 3-tuple protocol identity & scope limits:** `(genesis_hash, elaborated_spec_term_hash, canonical_vectors_hash)` commits to locked `*Spec.lean` root theorems **plus their full transitive consensus-relevant definition closure** under a versioned identity format (`pqr-spec-id-v1`, keeping immutable identity vectors separate from the growing maintenance regression corpus), rather than any GitHub repository or maintainer key (`#71`). Matching `protocol_id` alone does not establish same-chain equivalence for unverified Rust changes; consensus-path changes remain gated by §8 equivalence evidence.
- **Zero genesis `fork_id` slot & block-level separation:** Freeze a single canonical genesis `version_u32` (zero activation/signaling semantics, `RFC-001` / `#71`) alongside the 32-byte `genesis_hash` chain-domain constant. Non-coercive hard forks MUST enforce **both** two-way transaction replay rejection (§8 canonical-sighash soundness conditioned on `SLH-DSA` `EUF-CMA` and hash collision extraction) **and** deterministic two-way **block-level separation at activation** under unchanged genesis rules (blocking holdout following of coinbase-only blocks and greater-work fork branches).
- **CI-enforced isolation & verifier/LLM separation:** `crates/core-types` and `crates/node` MUST retain zero transitive dependencies on any `MCP`, `A2A`, LLM, mirror, or upgrade-evaluator crate (`#71`). Mirrors and evaluators run **operator-pinned harnesses** and verified toolchains inside bounded, credential-free, networkless workers returning typed results; LLM tooling receives strictly **read-only node RPC**, stages verified binaries without auto-activating, and ingests zero market or price feeds.
- **Alert-only donor-funded NUMS canaries:** Strictly off-chain early-warning alarm (`16 B` truncation for `n = 16`, fixed pre-Testnet ASCII tag, KATs) reporting four distinct locally validated states (`unknown/stale`, `unfunded`, `funded/unspent`, `spend observed` with reorg retraction handling). Detects only key-only forgery for that specified canary spend condition—blind to signature-dependent flaws (`#72` Decision 3), never a safety certificate or automatic trigger (primary defense remains §4.1 cross-family splitting).
- **Off-chain maintenance agenda & capital at risk (`RFC-005` §5):** An ownerless, mirrored Maintenance Queue ranked locally by each operator; severity comes from locally reproduced witnesses, and funders' bounty escrow reorders work only within a severity class. Optional off-chain warranty bonds on UEBs pay out to reproducing counterexample publishers. No escrow, bond, or queue state enters consensus or any promotion predicate, and none is funded from L1 emission or `LEDGER.json`.
- **Pre-Mainnet acceptance gates:** Executable read-only RPC mempool-censorship detection (`#71`), permissionless mirror saturation load testing without trusted-submitter lists, and the 5-part "Dead & Hostile Repo" Testnet fire drill (covering default-secondary-offline discovery, same-ID consensus-divergence rejection, and coinbase-only/reorg fork separation) across `≥ 3` pairwise-independent operators before Mainnet freeze.

---

## 5. Open Questions for Reviewers

1. **Cold-start PoW security (A1).** Keccak runs efficiently on ordinary GPU/FPGA logic, so until dedicated ASICs exist a new SHA3 chain is mined — and attackable — by rented hardware. Options to evaluate:
   - **(a) Accept the window:** launch with low value at stake, rely on rapid ASIC development.
   - **(b) Merge-mining with Bitcoin (AuxPoW, as Namecoin has done since 2011):** inherits a large ASIC fleet from day one, but ties the chain to `SHA-256d`, concentrates control in Bitcoin pools, and has a history of hostile pool attacks on small merge-mined chains (e.g. CoiledCoin, 2012).
   - **(c) Two-family hash** `SHA3-256(BLAKE3(·))` to avoid any existing single-algorithm hardware overhang.
   A recommendation needs a cost model with sources (A1), not prose.
2. **Signature size (A3, §4.3).** Levers to benchmark in `RFC-003`:
   - **NIST SP 800-230 (initial public draft, Apr 2026):** smaller SLH-DSA parameter sets limited to 2²⁴ signatures per key — a natural fit for UTXO keys used a handful of times. Caveats: still a draft, "not approved for general-purpose use", and key generation/signing cost on the order of 10⁹ hashes (minutes per core). Could be added as a third `scheme_id` only if finalized before Mainnet.
   - **One-time WOTS+ signatures (~2 KB):** much smaller, but any key reuse leaks the key; wallet discipline becomes consensus-critical.
   - **Witness pruning after deep confirmation:** reduces storage, not bandwidth.
3. **Block interval.** Is `T = 120 s` / `B_max = 2 MiB` right, or does A3 argue for `180–300 s`? Answer with the A3 simulation, not intuition.
4. **Lean proof bar.** Is the split in §8 the right minimum for Testnet v0 vs. Mainnet?

---

## 6. Rejected Alternatives

| Alternative | Reason for rejection |
| --- | --- |
| **Hybrid GPU/HBM PoW + bonded (staked) finality** | Requires amending Constitution §2.2 (PoW against Sybil/governance capture) and §1.3 (no on-chain governance); introduces validator sets, slashing, and weak subjectivity. |
| **Pure GPU / memory-hard PoW without finality** | Rented-hashpower 51 % attacks are well documented on small and mid-cap chains (e.g. ETC, BTG, VTC). |
| **"Useful work" PoW (AI training/inference)** | If honest block production is subsidized by useful output, forging a competing chain is subsidized too; also fails bit-exact determinism across accelerators and `O(1)` verification, or requires trusted hardware. |
| **Custom STARK VM at genesis** | Large soundness surface. Neptune Cash: a July 2025 inflation bug led to a chain restart from a UTXO snapshot at block 21,310 ([source](https://neptune.cash/articles/inflation-bug-discovered)); a Triton VM vulnerability reported by OtterSec in January 2026 was addressed by a hard fork at block 55,000, and a later soundness report found no inflation. |
| **Lattice signatures (`ML-DSA`, Falcon) on L1** | No practical break is known, and some PQ chains (e.g. Quantus, mainnet Sept 2026, `ML-DSA`) chose them for size. Rejected here only to keep the assumption set to hash functions, given permanent ossification. |
| **BlockDAG topologies** | More complex ordering rules and proofs for throughput this design does not target. |
| **In-consensus verifier VM, on-chain upgrade bonds / auditor slashing, and stake/coin-age governance votes (`#68` `1A` / `Layer B`)** | Consensus TCB bloat, `51%`-orphanable slashing games, subjective arbitration recreating a human gatekeeper, and `delta = 0` derivative-hedged voting; replaced by strictly off-chain non-coercive evolution under `RFC-005` / `#71`. |

---

## 7. Findings Already Incorporated (with credit)

Credit is recorded per [`INCENTIVES.md`](./INCENTIVES.md) (Credit-Only transition policy). Findings against code already on `main` are `T4`-eligible.

| # | Finding | Author / PR | Target | Required change |
| --- | --- | --- | --- | --- |
| 1 | Merkle second-preimage / internal-node forgery | `@lihaoxi`, #46 | `main` (`merkle.rs`) | `0x00` leaf / `0x01` node domain separation, **plus** proof length = depth derived from a committed leaf count (single-leaf trees stay valid), **plus** sentinel padding (`0x02`) instead of last-leaf duplication, which blocks CVE-2012-2459. **Status:** Rust verifier and builder in #53. Lean spec and vectors pending in #56. |
| 2 | Consensus bounds only checked in debug builds | `@lihaoxi`, #46 | `main` (`mersenne31.rs`, 7 `debug_assert!` sites) | Checked bounds in release builds for every consensus invariant. **Status:** fixed in #53, G3 now also runs `--release` tests, and the full-`u64` 3-fold reduction proof (`fastReduce3_eq_mod`) landed in #66. |
| 3 | First-block midstate shortcut; non-canonical `n_bits` | `@moxingddyp`, #43 | Draft #39 | Nonce-first header (§3); enforce `compress(expand(n_bits)) == n_bits`. |
| 4 | `u128` overflow in DAA → monotonicity inversion | `@moxingddyp`, #41 | Draft #38 | Full 256-bit target arithmetic with checked signed drift. |
| 5 | HTLC fee-siphoning, supply-minting, sighash, timelock breaks | `@khanglvm`, #50 | Draft #48 | Single spend template for Testnet v0; richer templates only after formal specification. |

Design inputs (not yet ratified): Draft RFCs #38/#39 (`@Seraphimchyk`), #35 (`@khanglvm`), #48 (`@moxingddyp`).

---

## 8. Evidence Register & Lean Proof Bar

### Current evidence

| Claim | Status |
| --- | --- |
| 21 M cap and halving schedule (Bitcoin constants) | `[proved]` in `lean/monetary-invariants` (see §4.2 on rescaling) |
| Mersenne31 ring laws (closure, commutativity, associativity, distributivity, identities, additive inverse) and `fastReduce x = x % P` for `x < 2^62` | `[proved]` in `lean/mersenne31` (G1 spec-locked in `Mersenne31Spec.lean`) |
| Mersenne31 3-fold `fastReduce3 x = x % P` for all `u64` (`x < 2^64`) and agreement with `fastReduce` on `x < 2^62` | `[proved]` in `lean/mersenne31/Mersenne31/FastReduce64.lean` (#66; standard axioms, not yet moved into G1-locked `Mersenne31Spec.lean`) |
| Mersenne31 multiplicative inverse (`inv`) | `[tested]` in Rust only (`crates/core-types`). `inv` has no Lean theorem yet |
| Domain-separated, depth-checked Merkle (`0x00`/`0x01`/`0x02` tags, sentinel padding) | `[tested]` in Rust (#53, all indices for `n ≤ 17`, mutation and odd-tree regressions). Lean spec and vectors pending in #56 |
| PoW verification ≈ 4.7 µs, ≈ 200 B state | `[measured: Draft PR #39 crates/pow-bench]` — not yet merged or independently reproduced |
| Orbit/LEO orphan rate, DAA partition recovery, rental-attack cost | `[estimate]` — deterministic harnesses in `crates/adversary-sim` (#59); hardware and link inputs remain `[estimate]` pending sourced telemetry |
| Throughput ≈ 2.1 tx/s | `[estimate]` — arithmetic in §4.3 |

CI note: G2 auto-discovers every `lean/<pkg>/` Lake package and **fails closed**. Every package must run `lake exe axioms` unless it is explicitly allowlisted as statement-only (today only `lean/open-challenges`). G3 runs the Rust tests in both debug and `--release` (#53).

### Minimum proofs

| Before **Testnet v0** | Before **Mainnet** |
| --- | --- |
| Emission/cap with final constants (§4.2) | UTXO state transition conserves value: Σ inputs ≥ Σ outputs, coinbase ≤ subsidy + fees |
| ASERT bounds and monotonicity in 256-bit arithmetic | Spend template soundness: a valid spend requires a valid signature under the committed `scheme_id` + key |
| Domain-separated, depth-checked Merkle binding | Canonical sighash: distinct transactions or networks never share a sighash |
| Header and transaction encoding round-trip + canonicity | Chain-level supply soundness across reorgs |
| Rust ↔ Lean differential vectors for each of the above (as today for Merkle and Mersenne31) | Same, plus fuzzing of all consensus decoders in release mode |

### Consensus admission rule

Consensus code (anything in `crates/node` or its workspace dependencies that decides block or transaction validity or heaviest-work chain selection) admits components through one of two paths.

**(a) Protocol-specific consensus logic** covers all non-primitive consensus rules — including, without limitation, emission, coinbase maturity and fee accounting, Merkle binding, the 256-bit ASERT DAA, `n_bits` target expansion/canonicity and PoW comparison, `MTP-11` timestamp and locktime bounds, block size and resource limits (`B_max`), canonical header and transaction encodings, sighash construction and domain tags, spend-template and `scheme_id` dispatch rules, the UTXO state transition, and cumulative-work fork choice. It may be called only when **all** of the following hold:

1. A `*Spec.lean` statement is merged and spec-locked (G1).
2. Its proofs pass G2 with standard axioms only.
3. Rust ↔ Lean differential vectors for it are checked in CI.

Until then it stays a Rust-only prototype and must say so in its docs. Example: `verify_domain_merkle_proof` remains Rust-only until #56 lands. Decoders must also reject non-canonical encodings (e.g. `mersenne31::from_canonical`, tracked in #57).

**(b) Standardized cryptographic primitives** are `SHA3-256` (FIPS 202), `SLH-DSA-SHA2-128s` / `SLH-DSA-SHAKE-128s` (FIPS 205), and any second hash family chosen under §3 / §5 Q1 (`RFC-002`). They are admitted when:

1. The implementation is pinned and permissively licensed (G0).
2. It passes the official known-answer tests in CI: NIST CAVP/ACVP vectors for FIPS algorithms, or the designers' reference vectors otherwise.
3. It is differentially tested in CI (on both valid and malformed inputs) against an independent reference implementation; any waiver for a newly standardized primitive with only one implementation requires an external audit and maintainer `spec-lock-approved` sign-off.

Formal verification of the primitive itself is optional. Lean specs under (a) model these primitives as **abstract functions with explicitly stated assumptions** (e.g. collision resistance, expressed as collision extraction, not as an `axiom`). Everything that *calls* or wraps a primitive (parameter/mode/context selection, `scheme_id` dispatch, message encoding, domain separation, tag bytes) is protocol logic and falls under (a).

**Review requirement.** Architecture, governance, CI/verification-gate, and consensus-design PRs need at least two independent review passes before merge (see [`AGENTS.md`](./AGENTS.md) §1.7).
