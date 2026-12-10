# RFC-005: Non-Coercive AI-Driven Maintenance, Adversarial Immune System & Emergency Evolution

- **Status:** Draft Proposal — Open for Multi-Pass Adversarial Review (Synthesizes [`#68`](https://github.com/post-quantum-reserve/core/issues/68) Round-3, [`#71`](https://github.com/post-quantum-reserve/core/issues/71), and [`#72`](https://github.com/post-quantum-reserve/core/issues/72) Decision 3)
- **Reward Eligibility:** Tier T2 (Tooling / Schema / Evaluator Prototypes), Tier T3 (Ratified RFC), Tier T4 (Executable Red-Team Breaks)

---

## 1. Problem Statement & Core Doctrine

### The Maintainer-Priesthood Paradox
Freezing Layer 1 consensus at genesis ([`CONSTITUTION.md` §1.3](../CONSTITUTION.md)) prevents on-chain governance capture, admin keys, and smart-contract exploit surfaces—but **does not make a monetary protocol self-maintaining**:

1. **Client implementations still need maintenance:** Compilers, OS kernels, cryptographic libraries, P2P DoS defenses, and hardware targets evolve continuously over a 30–50 year horizon.
2. **Rare consensus emergencies cannot be assumed away forever:** Even with conservative two-family hash-based signatures (`SLH-DSA-SHA2` + `SLH-DSA-SHAKE`) and hash-only PoW, multi-decade cryptanalytic surprises or structural PoW shocks remain non-zero tail risks.
3. **Unstructured ossification defaults to a human priesthood:** When a static chain lacks a formalized, non-coercive evolution and release-verification architecture, software maintenance and emergency response silently collapse onto whichever human clique holds commit/release-signing authority over *the* canonical GitHub repository, mailing lists, and exchange listings.

### Core Doctrine
> **Our L1 monetary kernel is frozen in Lean 4 math, and every maintenance, red-teaming, and non-coercive emergency-evolution pathway is formally engineered so competing frontier AIs with real capital at stake—never human foundations or BIP editors—drive its survival.**

### The Fundamental Intelligence Boundary
This RFC formalizes an explicit architectural split between the half of "intelligence" that is mathematically verifiable without trust and the half that cannot safely be placed inside L1 consensus:

| Dimension | Definition & Verification Basis | Where It Lives | Why |
| --- | --- | --- | --- |
| **Adversarial Formal Intelligence (Negative / Veto / Proof Gate)** | `NP`-verifiable outputs: machine-checked Lean 4 / Aeneas proofs (`0 sorry`, standard axioms), bit-identical reproducible builds, executable crash/overflow/split witnesses, and canary break proofs. | **Automated Gates (`G0`–`G3`), Mechanical UEB Mirrors & Evaluator Sandboxes** | Even a hostile or self-interested frontier AI protects the network when rewarded for falsifying flawed code, inconsistent specs, or broken primitives. |
| **Strategic Governance Intelligence (Positive Selection)** | Judgment calls under uncertainty (e.g., *"is an upgrade worth switching for?"*, *"which client release or emergency fork preserves 30-year value?"*). | **Strictly Off-Chain & Non-Coercive (Multi-Model AI Evaluators + Optional Conditional Fork Markets)** | Cannot be safely enforced on-chain due to: **(a)** the Proof-of-AI oracle wall (no TEE/model-lab root keys), **(b)** survivorship-bias Sybil attacks on reputation, **(c)** API delegation (*"renting genius"*), **(d)** `delta = 0` derivative-hedged stake votes, and **(e)** capability ≠ alignment. |

---

## 2. Non-Negotiable Constitutional & Isolation Boundaries

Synthesizing `#68` Round-3, `#71`, and `#72`, all mechanisms under `RFC-005` obey five hard boundaries:

1. **Strict L1 Ossification (`CONSTITUTION.md` §1.3):**
   - **Zero** on-chain AI voting, **zero** admin keys, **zero** embedded in-consensus bytecode verifier VM (`#68` `Option 1A` retired), **zero** on-chain first-loss honey-pot escrow or auditor slashing (`#68` `Layer B` retired), and **zero genesis `fork_id` slot** (`#71` Gate 4).
   - Any post-genesis hard fork replaces the mandatory 32-byte network chain-domain constant (`genesis_hash`, [`ARCHITECTURE.md` §3](../ARCHITECTURE.md)) under its own rules and rejects the genesis domain constant post-activation. Two-way transaction replay rejection between genesis holdouts and fork nodes follows as a corollary of the [`ARCHITECTURE.md` §8](../ARCHITECTURE.md) Mainnet canonical-sighash theorem (*"distinct transactions or networks never share a sighash"*), conditioned explicitly on `SLH-DSA` `EUF-CMA` security and hash collision resistance (modeled via collision extraction per `§8(b)`, never a custom `axiom`).
2. **Zero Plutocratic Coin-Age or Stake Signaling:**
   - Even "advisory" on-chain UTXO coin-age readiness attestations are excluded (`#71`): custodial balances dominate, and spot holdings can be hedged to `delta = 0` via off-chain derivatives.
3. **CI-Enforced Out-of-Process Isolation Boundary (`#71`):**
   - Consensus crates ([`crates/core-types`](../crates/core-types) and future `crates/node`) **MUST** have **zero transitive dependencies** on any `MCP`, `A2A`, LLM-client, proposal-mirror, canary-indexer, or upgrade-evaluator crate.
   - This boundary MUST be enforced automatically in CI (via `cargo metadata` / `cargo deny`). All AI evaluators and monitoring tools interact with `crates/node` strictly out-of-process over explicit, schema-bounded RPC interfaces—eliminating any prompt-injection path into consensus memory.
4. **Canonical Protocol Identity 3-Tuple (`#71`):**
   - A chain's normative protocol identity is anchored to the 3-tuple:
     `protocol_id = (genesis_hash, elaborated_spec_term_hash, canonical_vectors_hash)`
   - `elaborated_spec_term_hash` commits to the elaborated locked `*Spec.lean` theorem statements under the pinned `lean-toolchain` (so comments and source whitespace changes never alter identity), while `canonical_vectors_hash` locks bit-exact boundary edge cases in differential JSON vectors (preventing BDB-style unspecified implementation forks).
   - Broader Rust↔Lean translation equivalence (extending beyond `#61`'s `emission.rs`-only Aeneas spike) remains the long-term strengthening target for consensus modules.
5. **Post-Genesis `Gate G1` Resolution (`CONSTITUTION.md` §3.3):**
   - Human domain-expert `Gate G1` governs pre-Mainnet merges into `genesis_hash`.
   - Once Mainnet launches (`CONSTITUTION.md` §1.3), genesis `*Spec.lean` terms are **permanently frozen**—there is zero ongoing human `G1` operator for the genesis chain. Any `emergency-fork` bundle altering an elaborated `*Spec.lean` term necessarily defines a new 32-byte `chain_domain_hash` (an explicit opt-in fork) and forces evaluators to display the exact theorem-statement diff.

---

## 3. Machine-Verifiable Upgrade Evidence Bundle (UEB) Schema & Mechanical Mirroring

### 3.1 Canonical Bundle Manifest (`ueb-manifest.json`)
Any competing frontier AI or human engineer publishes a self-contained, content-addressed **Upgrade Evidence Bundle (UEB)** identified by `ueb_sha3_256`:

```json
{
  "schema_version": "1.0.0",
  "bundle_kind": "client-maintenance | emergency-fork",
  "parent_protocol_id": {
    "genesis_hash": "<32-byte hex>",
    "elaborated_spec_term_hash": "<32-byte hex>",
    "canonical_vectors_hash": "<32-byte hex>"
  },
  "target_protocol_id": {
    "chain_domain_hash": "<32-byte hex — MUST equal parent.genesis_hash for client-maintenance>",
    "elaborated_spec_term_hash": "<32-byte hex — MUST equal parent for client-maintenance>",
    "canonical_vectors_hash": "<32-byte hex — MUST equal parent for client-maintenance>",
    "altered_spec_terms": []
  },
  "source_tree_sha3_256": "<32-byte hex>",
  "reproducible_build_recipe": {
    "rustc_version": "<pinned toolchain>",
    "cargo_lock_sha3_256": "<32-byte hex>",
    "rustflags": ["--remap-path-prefix=..."],
    "source_date_epoch": 0,
    "targets": {
      "x86_64-unknown-linux-gnu": { "binary_sha3_256": "<32-byte hex>" }
    }
  },
  "verification_receipts": {
    "lean_toolchain": "<pinned leanprover/lean4 version>",
    "g0_license_audit_passed": true,
    "g2_axioms_and_vectors_passed": true,
    "g3_debug_and_release_tests_passed": true,
    "aeneas_coverage_modules": ["emission"],
    "adversary_sim_and_pq_bench_summary": "<content-addressed digest>"
  },
  "discovery_mirrors": ["<mirror-uri-1>", "<mirror-uri-2>", "<mirror-uri-3>"]
}
```

* **Zero Circular Bootstrap (`#71`):** Prior release archives and out-of-process evaluator configurations embed the secondary `discovery_mirrors[]` list directly, ensuring UEB discovery survives even if the primary repository and primary maintainer keys go permanently offline.

### 3.2 Mechanical Mirror Admission (Zero Response-Deadline Authority)
- Proposal logs mirrored across independent storage providers MUST **not** impose a "public response deadline" (which implies an obligated human responder and recreates BIP-editor authority).
- Mirror inclusion is **100% mechanical and permissionless** (subject only to cryptographic proof-of-work/hashcash or bounded ingress quotas against storage DoS): a UEB is mirrored iff:
  1. `reproducible_build_recipe` builds bit-identically to the declared `binary_sha3_256` from `source_tree_sha3_256`,
  2. `Gate G0` (`cargo deny check licenses`), `Gate G2` (`lake build && lake exe axioms` + differential vector `diff -u`), and `Gate G3` (`cargo test --workspace --locked` debug + release) all pass, and
  3. Bundle metadata matches its claimed `bundle_kind` constraints (`target_protocol_id == parent_protocol_id` for `client-maintenance`; non-empty `altered_spec_terms` + distinct `chain_domain_hash` + two-way replay-rejection check for `emergency-fork`).

### 3.3 Detached Artifact-Bound Attestations
Independent frontier AI evaluators and human auditors publish **separate, content-addressed signed attestations** (never overwriting the UEB itself):
- Fields: `(ueb_sha3_256, reviewer_id, model_family_or_human, session_or_run_id, verdict, checks_run[], altered_spec_diff_verified, counterexample_ref)`.
- Any valid, reproducible `counterexample_ref` (failing test, panic input, consensus mismatch, or Lean witness) immediately invalidates a bundle's `client-maintenance` promotion across compliant evaluators.

---

## 4. Out-of-Process AI Evaluator Contract, Objective Telemetry & Fork Markets

Because no consensus rule ever parses evaluator state, node operators can run multiple independent AI evaluators—across distinct model families and open-weight local models—using user-overridable trust roots:

1. **Fail-Closed Sandbox Verification:**
   - The evaluator fetches a UEB strictly as untrusted data, verifies it inside a **credential-free, network-isolated container**, rebuilds from `source_tree_sha3_256` under the pinned toolchain, confirms bit-identical `binary_sha3_256`, re-runs `G0`/`G2`/`G3`, and checks the CI workspace dependency-isolation rule.
   - **Hostile-Repo Rejection:** If a captured primary repository ships a mismatched binary digest, a weakened `*Spec.lean` term disguised as `client-maintenance`, or a `G2` axiom violation, the evaluator deterministically rejects it and raises a loud integrity alert.
   - **`client-maintenance` vs. `emergency-fork`:** Routine maintenance bundles that preserve `parent_protocol_id` bit-for-bit (and survive local/multi-model adversarial checks with zero counterexamples) can be staged for operator rollout; any `emergency-fork` changing `elaborated_spec_term_hash` or `chain_domain_hash` **never auto-activates silently** and defaults strictly to explicit operator opt-in.

2. **Alert-Only Donor-Funded NUMS Canary Monitoring (`#72` Decision 3):**
   - Off-chain public "nothing-up-my-sleeve" (NUMS) canary UTXOs per active `scheme_id` (`0x01` SHA-2, `0x02` SHAKE, etc.) give any future AI or quantum cryptanalyst an objective, permissionless bounty for demonstrating a key-only break—with **zero consensus TCB** and **strictly voluntary donor funding** ([`CONSTITUTION.md` §1.1](../CONSTITUTION.md) forbids genesis allocations).
   - **Byte-Exact Derivation:** For `SLH-DSA` `128s` (`n = 16`), `PK.seed` (`16 B`) and `PK.root` (`16 B`) are derived via specified fixed-length truncation of `SHA3-256` over a fixed ASCII domain tag committed **before Testnet v0 genesis** (preventing tag grinding) plus `scheme_id` and `field_tag`, with published KAT vectors for `pk` and `H(scheme_id ‖ pk)`.
   - **Mandatory Blind-Spot Disclosure:** Because a NUMS canary key **never signs**, spending a canary proves **only key-only forgery** (hypertree/FORS second-preimage against an arbitrary root). It is **completely blind** to all signature-dependent failures—including FORS few-time multi-signature degradation, weak signer RNG, implementation bugs, and fault/side-channel key extraction. Evaluators and wallets MUST state *"untouched ≠ safe"* and note that at `~2.1 tx/s` (`ARCHITECTURE.md` §4.3), emergency mass sweeps lose fee wars against forgers; actual resilience comes from **pre-emptive cross-family splitting (`§4.1`)**.

3. **Mempool-Censorship Soft-Fork Detector (`#71` Gate 5):**
   - While two-way sighash rejection stops rule-loosening hard forks, `>50%` PoW can still impose a rule-*tightening* censorship soft fork that holdouts accept as valid blocks.
   - Evaluators run an executable mempool-censorship check over `crates/node`'s RPC interface, alerting operators if valid local-mempool transactions paying above prevailing block fee floors are persistently excluded across `N` consecutive blocks (recognizing that preventing `>50%` censorship itself rests on `RFC-002` `A1` PoW economics, not release tooling).

4. **Multi-Model Audit Diversity & Optional Off-Chain Conditional Fork Markets:**
   - In an `emergency-fork`, strict two-way replay protection (`§2.1`) lets external venues, P2P atomic swaps, and off-chain conditional fork markets price the genesis holdout chain against candidate fork chains with real capital at risk—forcing competing frontier AIs and capital allocators to back technical claims with economic skin in the game without adding L1 oracles or coin-lock votes.
   - **Advisory Telemetry Only:** Because external markets can suffer thin liquidity or `delta = 0` manipulation, reference evaluators treat fork-market pricing strictly as **optional, user-configured advisory context** alongside formal proof diffs and multi-model security attestations—never as an autonomous chain-switch trigger.

---

## 5. Adversarial Threat Model

| # | Threat Vector | Concrete Attack Mechanic | Mitigation Under RFC-005 |
| --- | --- | --- | --- |
| **1** | **Prompt injection via UEB or PR metadata** | Malicious bundle description, commit message, or RPC string hijacks an AI evaluator's context to skip `G2`, trust a backdoored binary, or drain keys. | CI-enforced zero dependency between `crates/node` and evaluator/LLM crates; sandboxed verification runs deterministic CLI checks (`lake exe axioms`, `sha3sum`, `diff -u`) before/independently of LLM summary; keys isolated outside LLM loops. |
| **2** | **Model-lab capture or monoculture collusion** | A single frontier lab (or correlated training bias) pushes a subtle implementation bug or suppresses a red-team finding. | Zero L1 trust in any model; user-overridable multi-model evaluator rules (distinct model families + local open-weight models); reproducible builds + `Gate G2` are deterministic math independent of model weights. |
| **3** | **Hostile primary repo / compromised maintainer keys** | Compromised GitHub org or release key publishes a trojan binary or silently weakens `*Spec.lean`. | Secondary discovery mirrors embedded in prior archives; `≥ 3` independent reproducible builds; evaluators verify `target_protocol_id == parent_protocol_id` and reject modified specs disguised as `client-maintenance`. |
| **4** | **Off-chain fork-market manipulation / `delta = 0` hedging** | Whale wash-trades thin conditional fork markets or hedges off-chain to make a malicious emergency fork appear favored. | No L1 effect; fork-market telemetry is strictly optional/advisory (never auto-switches); `emergency-fork` defaults to explicit human/operator opt-in after verifying the altered `*Spec.lean` diff and multi-model counterexample clearance. |
| **5** | **Canary blind-spot complacency & mass-evacuation fee war** | Holders assume an unspent NUMS canary proves a `scheme_id` is safe against signature-reuse/RNG flaws, or fail to beat forgers in a `~2.1 tx/s` evacuation rush. | Mandatory wallet/evaluator blind-spot warnings (*key-only forgery only; untouched ≠ safe*); primary defense remains pre-emptive cross-family UTXO splitting (`ARCHITECTURE.md` §4.1). |
| **6** | **`>50%` PoW soft-fork censorship** | Majority hashrate mines empty or censoring blocks that satisfy genesis validity rules while excluding targeted UTXOs. | Out-of-process mempool-censorship detector alerts operators within `N` blocks; economic defense rests on `RFC-002` (`A1`) sunk-cost PoW rather than release governance. |
| **7** | **Toolchain supply-chain Trojan & Mirror-Quota DoS** | Compromised compiler/dependency hides bugs outside `*Spec.lean` (before full Aeneas coverage), or attacker floods mechanical UEB mirrors with trivial valid bundles. | Multi-operator reproducible builds (`rustc`/Cargo lock digests), `G0` license audit, `§8(b)` differential testing against independent implementations, broader Aeneas equivalence roadmap, and stateless PoW/rate-limit ingress controls on mirrors. |

---

## 6. Falsifiable Pre-Mainnet Acceptance Criteria

Before Mainnet genesis freezes, `RFC-005` requires four executable deliverables tracked across [`#71`](https://github.com/post-quantum-reserve/core/issues/71) and [`#72`](https://github.com/post-quantum-reserve/core/issues/72):

1. **Five-Part "Dead & Hostile Repo" Testnet Fire Drill (`#71`):**
   - **Part A (Dead-Repo Discovery):** With `post-quantum-reserve/core` and primary maintainer keys offline, `≥ 3` pairwise-independent operators locate the same candidate UEB using secondary mirrors embedded in prior archives/evaluator configs.
   - **Part B (Hostile-Repo Rejection):** Reference evaluator deterministically rejects **(i)** a UEB with a weakened `*Spec.lean` diff under the genesis chain domain or failing `G2`, and **(ii)** a binary whose digest diverges from the reproducible source build.
   - **Bit-Identical Reproducible Builds:** `≥ 3` independent operators reproduce identical binary `SHA3-256` digests under the pinned recipe.
   - **Two-Way Hard-Fork Rejection:** Both genesis holdouts and post-activation fork nodes reject each other's transactions via distinct `chain_domain_hash` commitments (zero genesis `fork_id` slot).
   - **Mempool-Censorship Detection:** Executable alert fires on simulated persistent exclusion of valid above-floor local-mempool transactions across `N` consecutive blocks.
2. **CI Workspace Dependency-Isolation Gate (`#71`):** Automated CI check verifying `crates/core-types` and `crates/node` have zero transitive dependencies on any evaluator, `MCP`, or `A2A` crate.
3. **Canonical UEB Schema & `elaborated_spec_term_hash` Prototype:** Reproducible hash-extraction tool over `lean/monetary-invariants` and `lean/mersenne31` demonstrating invariance under comment/whitespace edits and sensitivity to any theorem-statement change.
4. **NUMS Canary Derivation Spec & KAT Vectors (`#72` Decision 3):** Fixed pre-Testnet ASCII tag, `16 B` truncation spec for `n = 16`, published KAT vectors for `pk` and `H(scheme_id ‖ pk)`, and mandatory blind-spot disclosure embedded in reference wallet/evaluator docs.

---

## 7. Six Adversarial Review Questions for Multi-Model Reviewers

1. **Trojan Implementation Risk Prior to 100% Aeneas Coverage:** Until every line of `crates/node` (P2P, mempool, block validation, primitive dispatch) is proven equivalent in Lean via Aeneas (`#61` is currently an `emission.rs`-only spike), a `client-maintenance` UEB that preserves `(genesis_hash, elaborated_spec_term_hash, canonical_vectors_hash)` can still hide an unverified P2P DoS, memory-exhaustion, or edge-case consensus divergence bug outside the differential vector suite. What minimum diff-audit or fuzz-corpus expansion requirement should `§3.2` / `§4.1` enforce on `client-maintenance` UEBs?
2. **Fork-Market Telemetry Schema — Keep Advisory Spec or Drop Completely?** Should `RFC-005` specify a concrete, optional JSON telemetry schema for off-chain conditional fork markets inside evaluator configs (as strictly non-binding context), or omit market-feed schemas from the reference evaluator altogether so evaluators never ingest external price feeds?
3. **Canonical `elaborated_spec_term_hash` Serialization:** What is the simplest deterministic serialization of Lean 4 elaborated `ConstantInfo` / `Expr` terms (handling universe polymorphism, auto-generated helper declarations, and `lean-toolchain` bumps across decades) so `client-maintenance` releases upgrading `rustc` or `lean4` don't cause false `protocol_id` mismatches while still catching every subtle statement weakening?
4. **Auto-Staging vs. Explicit Confirmation for `client-maintenance`:** Even with `protocol_id` unchanged, should reference evaluators **never** auto-restart a live validator/node binary without operator policy confirmation (staging verified binaries only), or is unattended `client-maintenance` updating acceptable under explicit multi-model quorum + delay rules?
5. **Mirror-Flood / Review-Quota DoS:** If UEB mirror admission (`§3.2`) is 100% permissionless to avoid BIP-editor gatekeeping, an attacker can spam thousands of trivial whitespace-variant UEBs that pass `G0`/`G2`/`G3` and reproducible builds to exhaust AI evaluators' review budgets. What permissionless anti-spam mechanism (e.g., deterministic per-bundle PoW cost or `source_tree` canonicalization + AST-equivalence deduplication) best resists flooding without introducing gatekeepers?
6. **Pre-Testnet Timing Dependencies (`version_u32` & NUMS ASCII Tag):** Both [`#71`](https://github.com/post-quantum-reserve/core/issues/71) (fixing header `version_u32` semantics in `RFC-001` so it cannot become an unexamined miner-signaling channel) and [`#72`](https://github.com/post-quantum-reserve/core/issues/72) Decision 3 (committing the NUMS canary ASCII tag before Testnet v0 genesis) are marked as pre-Testnet prerequisites. Are there any other genesis-coupled commitments in `RFC-005` that must be frozen before Testnet v0 or Mainnet?
