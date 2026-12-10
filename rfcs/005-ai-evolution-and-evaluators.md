# RFC-005: Non-Coercive AI-Driven Maintenance, Adversarial Immune System & Emergency Evolution

- **Status:** Draft Proposal (Revision 2) — Open for Independent Multi-Pass Adversarial Review (Synthesizes [`#68`](https://github.com/post-quantum-reserve/core/issues/68) Round-3, [`#71`](https://github.com/post-quantum-reserve/core/issues/71), [`#72`](https://github.com/post-quantum-reserve/core/issues/72) Decision 3, and [PR `#78` security design review](https://github.com/post-quantum-reserve/core/pull/78#issuecomment-7589468502))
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
| **Strategic Governance Intelligence (Positive Selection)** | Judgment calls under uncertainty (e.g., *"is an upgrade worth switching for?"*, *"which client release or emergency fork preserves 30-year value?"*). | **Strictly Off-Chain & Non-Coercive (Multi-Model AI Evaluators; Separate Read-Only External Fork-Market Dashboards Outside the Evaluator)** | Cannot be safely enforced on-chain due to: **(a)** the Proof-of-AI oracle wall (no TEE/model-lab root keys), **(b)** survivorship-bias Sybil attacks on reputation, **(c)** API delegation (*"renting genius"*), **(d)** `delta = 0` derivative-hedged stake votes, and **(e)** capability ≠ alignment. |

---

## 2. Non-Negotiable Constitutional & Isolation Boundaries

Synthesizing `#68` Round-3, `#71`, `#72`, and the `#78` security design review, all mechanisms under `RFC-005` obey five hard boundaries:

1. **Strict L1 Ossification (`CONSTITUTION.md` §1.3) & Two-Way Block-Level Fork Separation:**
   - **Zero** on-chain AI voting, **zero** admin keys, **zero** embedded in-consensus bytecode verifier VM (`#68` `Option 1A` retired), **zero** on-chain first-loss honey-pot escrow or auditor slashing (`#68` `Layer B` retired), and **zero genesis `fork_id` slot** (`#71` Gate 4).
   - **Transaction replay rejection alone is insufficient for holdout separation:** Changing only the sighash `chain_domain_hash` leaves **coinbase-only blocks** (which contain no ordinary spend signatures) valid under unchanged genesis header, PoW, and coinbase rules. If a fork branch accumulates more cumulative work, an unchanged genesis node can follow that fork's empty blocks without opting in, even when signed-transaction replay tests fail in both directions.
   - Accordingly, any post-genesis `emergency-fork` advertised as non-coercive MUST enforce **both**:
     1. **Two-way transaction replay rejection:** Replaces the mandatory 32-byte network chain-domain constant (`genesis_hash`, [`ARCHITECTURE.md` §3](../ARCHITECTURE.md)) in canonical sighash under its own rules and rejects the genesis domain constant post-activation (following as a corollary of the [`ARCHITECTURE.md` §8](../ARCHITECTURE.md) Mainnet canonical-sighash theorem, conditioned explicitly on `SLH-DSA` `EUF-CMA` security and hash collision resistance modeled via collision extraction per `§8(b)`, never a custom `axiom`).
     2. **Deterministic two-way block-level separation at activation under unchanged genesis rules (zero genesis `fork_id` slot):** Every fork block at or after the activation point (including coinbase-only blocks) MUST deterministically fail an unchanged genesis block-validity invariant (for example, failing strict equality against the single canonical genesis `version_u32` constant frozen pre-Testnet and/or committing a domain-separated fork PoW hash/header rule), while post-activation fork nodes deterministically reject every genesis block at or after activation.
2. **Zero Plutocratic Coin-Age or Stake Signaling:**
   - Even "advisory" on-chain UTXO coin-age readiness attestations are excluded (`#71`): custodial balances dominate, and spot holdings can be hedged to `delta = 0` via off-chain derivatives.
3. **CI-Enforced Out-of-Process Isolation & Verifier/LLM Separation (`#71`):**
   - Consensus crates ([`crates/core-types`](../crates/core-types) and future `crates/node`) **MUST** have **zero transitive dependencies** on any `MCP`, `A2A`, LLM-client, proposal-mirror, canary-indexer, or upgrade-evaluator crate.
   - This boundary MUST be enforced automatically in CI (via `cargo metadata` / `cargo deny`). All AI evaluators and monitoring tools interact with `crates/node` strictly out-of-process over explicit, schema-bounded RPC interfaces—eliminating any prompt-injection path into consensus memory.
   - **Candidate vs. Verifier Separation:** Both UEB mirrors (`§3.2`) and AI evaluators (`§4.1`) MUST run **operator-pinned verification harnesses** against verified toolchain artifacts inside **bounded, credential-free, networkless workers**, returning **typed verification results**. Raw bundle text, self-reported manifest fields, candidate-supplied test scripts, commit messages, and build logs are strictly untrusted/advisory data.
   - **Strict Least-Privilege LLM Boundary:** Any LLM component inside an evaluator receives strictly **read-only node RPC** and **zero authority** to install binaries, restart processes, sign transactions or attestations, or switch chains.
4. **Canonical Protocol Identity 3-Tuple (`#71`) & Consensus-Equivalence Limits:**
   - A chain's normative protocol identity is anchored to the 3-tuple:
     `protocol_id = (genesis_hash, elaborated_spec_term_hash, canonical_vectors_hash)`
   - **Local Baseline Derivation:** Mirrors and evaluators MUST derive `target_protocol_id` independently against a **locally pinned baseline**—never trusting a bundle manifest's claimed `protocol_id` or self-reported verification receipts.
   - **Versioned Canonical Lean Identity Format (`pqr-spec-id-v1`):** `elaborated_spec_term_hash` uses a frozen, versioned, domain-separated serialization over a **named root set** of locked `*Spec.lean` theorem declarations **plus their full transitive consensus-relevant definition closure** (including referenced helper definitions, inductives, structures, and recursors, so mutating a referenced `def` cannot escape detection). The format uses explicit type/node tags, byte lengths, stable declaration references, and canonical binder and universe numbering, while **excluding proof bodies and source metadata** (comments, spans, whitespace). A pinned reference identity extractor and published golden identity vectors anchor the format before Mainnet; newer Lean releases may build or check code, but MUST NOT redefine genesis identity.
   - **Immutable Identity Vectors vs. Growing Regression Corpus:** `canonical_vectors_hash` commits strictly to the **immutable genesis identity vector set** locking bit-exact boundary cases. The **growing maintenance regression and fuzz corpus** is maintained separately so adding regression tests for maintenance releases never alters `protocol_id`.
   - **Matching `protocol_id` Does Not Establish Same-Chain Equivalence:** Until 100% of `crates/node` consensus paths (P2P, mempool, block validation, primitive dispatch) are formally proven equivalent in Lean via Aeneas (`#61` is an `emission.rs`-only spike), a reproducible binary with matching `protocol_id` and passing tests can still diverge on an uncovered Rust edge case. Therefore, **any change reachable from validation or fork choice remains governed by [`ARCHITECTURE.md` §8](../ARCHITECTURE.md)**: tests and reviewer quorum alone are insufficient—require scoped formal equivalence evidence or exclude the change from `client-maintenance`.
5. **Post-Genesis `Gate G1` Resolution (`CONSTITUTION.md` §3.3):**
   - Human domain-expert `Gate G1` governs pre-Mainnet merges into `genesis_hash`.
   - Once Mainnet launches (`CONSTITUTION.md` §1.3), genesis `*Spec.lean` root theorems and their consensus-relevant definition closure are **permanently frozen**—there is zero ongoing human `G1` operator for the genesis chain. Any `emergency-fork` bundle altering a root theorem or any declaration in its transitive consensus-relevant definition closure necessarily defines a new 32-byte `chain_domain_hash` (an explicit opt-in fork) and forces evaluators to display the exact theorem- and definition-level diff.

---

## 3. Machine-Verifiable Upgrade Evidence Bundle (UEB), Two-Stage Mirroring & Detached Attestations

### 3.1 Canonical Bundle Manifest (`ueb-manifest.json`)
Any competing frontier AI or human engineer publishes a self-contained, content-addressed **Upgrade Evidence Bundle (UEB)** identified by `ueb_sha3_256`:

```json
{
  "schema_version": "1.1.0",
  "identity_format_version": "pqr-spec-id-v1",
  "bundle_kind": "client-maintenance | emergency-fork",
  "announcement_pow": {
    "algorithm": "sha3-256",
    "nonce": "<hex>",
    "target_bits": 20
  },
  "parent_protocol_id": {
    "genesis_hash": "<32-byte hex>",
    "elaborated_spec_term_hash": "<32-byte hex>",
    "canonical_vectors_hash": "<32-byte hex>"
  },
  "target_protocol_id": {
    "chain_domain_hash": "<32-byte hex — MUST equal parent.genesis_hash for client-maintenance>",
    "elaborated_spec_term_hash": "<32-byte hex — MUST equal parent for client-maintenance>",
    "canonical_vectors_hash": "<32-byte hex — MUST equal parent for client-maintenance>",
    "altered_spec_terms": [],
    "block_separation_rule": "<null for client-maintenance; activation rule & genesis-invalid block invariant for emergency-fork>"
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
  "self_reported_claims": {
    "lean_toolchain": "<pinned leanprover/lean4 version>",
    "consensus_path_touched": false,
    "aeneas_coverage_modules": ["emission"],
    "regression_corpus_sha3_256": "<32-byte hex>",
    "adversary_sim_and_pq_bench_summary": "<content-addressed digest>"
  },
  "discovery_mirrors": ["<mirror-uri-1>", "<mirror-uri-2>", "<mirror-uri-3>"]
}
```

* **Untrusted Manifest Claims:** All fields inside `ueb-manifest.json`—especially `target_protocol_id`, `block_separation_rule`, and `self_reported_claims`—are **untrusted submitter claims**, never authoritative verification receipts. Mirrors and evaluators independently recompute protocol identity and verification verdicts using pinned harnesses.
* **Zero Circular Bootstrap (`#71`):** Prior release archives and out-of-process evaluator configurations embed the secondary `discovery_mirrors[]` list directly (with user-overridable mirror lists and auditor trust roots), ensuring UEB discovery survives even if the primary repository, primary maintainer keys, and default secondary control plane go permanently offline.

### 3.2 Two-Stage Mechanical Mirror Admission (Zero Response-Deadline Authority)
Proposal logs mirrored across independent storage providers MUST **not** impose a "public response deadline" (which implies an obligated human responder and recreates BIP-editor authority). To remain permissionless without letting cheap bundle variants saturate verification queues, mirror admission separates **cheap bounded announcement** from **verified promotion**:

- **Stage 1 — Cheap, Bounded Permissionless Announcement (Anti-Spam):**
  - Admission into a mirror's bounded ingress queue requires only a valid digest-bound `announcement_pow` over the canonical manifest digest (`sha3-256` meeting `target_bits` before expensive work begins).
  - Mirrors perform **exact content deduplication** on `ueb_sha3_256` / `source_tree_sha3_256`, cache previously verified inputs (immutable dependency archives, pinned toolchains, verified Cargo lock trees), and enforce **independent resource budgets** for network fetch, sandboxed build, storage, and review queues.
  - Mirrors MUST **not** depend on AST equivalence for correctness or admission and MUST **not** use trusted-submitter whitelists; ingress sizing must preserve legitimate candidate throughput under saturation.
- **Stage 2 — Operator-Pinned Sandboxed Verification & Promotion Rules:**
  - Every mirror verification worker and evaluator MUST execute **operator-pinned verification harnesses** against verified toolchain artifacts inside **bounded, credential-free, networkless workers** (never running candidate-supplied test scripts or build runners as sources of truth), producing **typed verification results**:
    1. `reproducible_build_recipe` builds bit-identically to the declared `binary_sha3_256` from `source_tree_sha3_256`.
    2. Independent local derivation of `target_protocol_id` (root set + full transitive consensus-relevant definition closure via the pinned `pqr-spec-id-v1` extractor) against a locally pinned baseline, plus `Gate G0` (`cargo deny check licenses`), `Gate G2` (`lake build && lake exe axioms` + frozen `canonical_vectors_hash` diff), `Gate G3` (`cargo test --workspace --locked` debug + release), the CI workspace dependency-isolation check, and release-mode differential tests against the frozen reference + growing regression corpus.
    3. Bundle kind gates:
       - **`client-maintenance`:** Locally derived `target_protocol_id == parent_protocol_id`; independent non-author diff audit covering source edits, **transitive dependencies, and build inputs**; release-mode differential tests against the frozen reference and a regression corpus covering changed behavior and boundary cases. **Consensus-path restriction (`ARCHITECTURE.md` §8):** for any change reachable from validation or fork choice, tests and reviewer quorum alone are insufficient—require scoped formal equivalence evidence or exclude the change from `client-maintenance`.
       - **`emergency-fork`:** Non-empty `altered_spec_terms`, distinct `chain_domain_hash`, two-way transaction replay rejection, **and** a demonstrated deterministic two-way **block-level separation rule at activation** under unchanged genesis rules (verified across coinbase-only blocks, greater-work branches, and activation-boundary reorgs).

### 3.3 Detached Artifact-Bound Attestations
Independent frontier AI evaluators and human auditors publish **separate, content-addressed signed attestations** (never overwriting the UEB itself):
- Fields: `(ueb_sha3_256, verifier_policy_sha3_256, harness_and_toolchain_digests, reviewer_id, model_family_or_human, session_or_run_id, verdict, typed_checks_run[], altered_spec_diff_verified, counterexample_ref)`.
- Binding every attestation to `verifier_policy_sha3_256` and `harness_and_toolchain_digests` prevents stale or weakened-harness attestations from masquerading as policy-compliant approvals.
- **Zero Universal Veto:** No particular mirror, signer, model vendor, or counterexample curator holds a universal veto. A published `counterexample_ref` (failing test, panic input, consensus mismatch, or Lean witness) invalidates `client-maintenance` promotion locally **only after the evaluator deterministically reproduces that counterexample inside its local, operator-pinned sandbox under the operator's pinned policy**.

---

## 4. Out-of-Process AI Evaluator Contract, Canary Alert Semantics & External Fork Markets

Because no consensus rule ever parses evaluator state, node operators can run multiple independent AI evaluators—across distinct model families and open-weight local models—using user-overridable trust roots:

1. **Fail-Closed Sandbox Verification & Stage-Only Default:**
   - The evaluator fetches a UEB strictly as untrusted data, verifies it using an **operator-pinned harness and verified toolchain artifacts** inside a **bounded, credential-free, networkless worker**, independently derives `target_protocol_id` against its locally pinned baseline, confirms bit-identical `binary_sha3_256`, runs `G0`/`G2`/`G3`, release-mode differential tests against the frozen reference + regression corpus, and the CI workspace dependency-isolation check, and emits **typed verification results**. Raw bundle text and build logs stay strictly advisory, and any LLM component has **read-only node RPC** only (zero authority to install binaries, restart nodes, sign transactions/attestations, or switch chains).
   - **Hostile-Repo Rejection:** If a captured primary repository ships a mismatched binary digest, a weakened `*Spec.lean` theorem or referenced helper definition disguised as `client-maintenance`, a `G2` axiom violation, or a reproducible same-`protocol_id` consensus divergence, the evaluator deterministically rejects it and raises a loud integrity alert.
   - **Stage-Only Default (`client-maintenance` vs. `emergency-fork`):** Routine maintenance bundles that pass all local pinned checks, satisfy the `§3.2` consensus-path equivalence boundary, and have zero locally reproduced counterexamples are **staged only by default**. A model quorum plus delay confers **zero deployment authority**; activation requires explicit operator confirmation (or a separately configured operator-owned deployment policy outside the evaluator). Any `emergency-fork` changing `elaborated_spec_term_hash`, `chain_domain_hash`, or consensus block rules **never auto-activates** and defaults strictly to explicit operator opt-in.

2. **Alert-Only Donor-Funded NUMS Canary Monitoring (`#72` Decision 3):**
   - Off-chain public "nothing-up-my-sleeve" (NUMS) canary UTXOs per active `scheme_id` (`0x01` SHA-2, `0x02` SHAKE, etc.) give any future AI or quantum cryptanalyst an objective, permissionless bounty for demonstrating a key-only break—with **zero consensus TCB** and **strictly voluntary donor funding** (ordinary voluntary on-chain spends; [`CONSTITUTION.md` §1.1](../CONSTITUTION.md) forbids genesis allocations).
   - **Byte-Exact Derivation & KATs:** For `SLH-DSA` `128s` (`n = 16`), `PK.seed` (`16 B`) and `PK.root` (`16 B`) are derived via specified fixed-length truncation of `SHA3-256` over a fixed ASCII domain tag committed **before Testnet v0 genesis** (preventing tag grinding) plus exact byte encodings for `scheme_id` and `field_tag`. Exact input bytes, truncation order, `pk`, and locking digest `H(scheme_id ‖ pk)` MUST be pinned in published KAT vectors.
   - **Four-State Locally Validated Monitor Semantics & Reorg Handling:** To prevent an unfunded canary or stalled node from masquerading as "no spend," off-chain canary monitors MUST distinguish four states backed by locally validated chain evidence (never collapsing stale or unfunded checks into safe status):
     1. `unknown/stale` — local node unsynced, unreachable, or tip age exceeds freshness threshold.
     2. `unfunded` — locally validated active chain shows no confirmed unspent funding UTXO for that canary.
     3. `funded/unspent` — locally validated active chain holds a confirmed funding UTXO for that canary and no active-chain spend.
     4. `spend observed` — locally validated active chain contains a spend of the canary UTXO (reporting confirmation depth). Under a **chain reorganization**, if a spend occurred only on a branch later reorganized out, the monitor MUST update its active state back to the active chain's validated state (`funded/unspent` or `unfunded`) rather than continuing to report a confirmed active-chain spend, while preserving forensic logs of the orphaned witness.
   - **Mandatory Scope & Blind-Spot Disclosures:** Because a NUMS canary key **never signs**, spending a canary proves **failure for that specified canary spend condition** (hypertree/FORS second-preimage against an arbitrary root)—not necessarily a break of every wallet key in that family—and is **completely blind** to all signature-dependent failures (FORS few-time multi-signature degradation, weak signer RNG, implementation bugs, and fault/side-channel key extraction). Evaluators and wallets MUST state *"untouched ≠ safe"*; **no canary state is a safety certificate or an automatic sweep or fork trigger**; monitoring and interpretation stay strictly off-chain; and at `~2.1 tx/s` (`ARCHITECTURE.md` §4.3), emergency mass sweeps lose fee wars against forgers, so actual resilience comes from **pre-emptive cross-family splitting (`§4.1`)**.

3. **Mempool-Censorship Soft-Fork Detector (`#71` Gate 5):**
   - While two-way sighash rejection plus `§2.1`'s block-level separation at activation stop rule-loosening and coinbase-only empty-block hard forks, `>50%` PoW can still impose a rule-*tightening* censorship soft fork that holdouts accept as valid blocks.
   - Out-of-process evaluators run an executable mempool-censorship check over `crates/node`'s **read-only RPC** interface, alerting operators if valid local-mempool transactions paying above prevailing block fee floors are persistently excluded across `N` consecutive blocks (recognizing that preventing `>50%` censorship itself rests on `RFC-002` `A1` PoW economics, not release tooling).

4. **Multi-Model Audit Diversity & Omission of Fork-Market Telemetry From Evaluators:**
   - **Multi-Model Diversity:** Operators combine attestations from distinct model families, local open-weight models, and independent human auditors under user-overridable trust roots.
   - **Zero Market Feeds Inside Reference Evaluators:** Thin or hedged conditional fork markets can distort prices, and an external feed can misidentify which fork (`chain_domain_hash` + activation point) it prices. Accordingly, `RFC-005` **omits fork-market telemetry schemas and external price/venue feeds from the reference evaluator entirely**: **no price, market outcome, or external venue belongs in a promotion predicate**. External P2P atomic swaps, exchanges, and conditional fork markets remain strictly independent off-chain venues; operators who wish to inspect them may consult a separate read-only external dashboard keyed explicitly to `(chain_domain_hash, activation_height)`.

---

## 5. Adversarial Threat Model

| # | Threat Vector | Concrete Attack Mechanic | Mitigation Under RFC-005 |
| --- | --- | --- | --- |
| **1** | **Prompt injection, untrusted test runners, or compromised verifier boundary** | Malicious bundle text, `build.rs`/candidate test script, or raw build log hijacks an evaluator's context, spoofs a "passed" receipt, or invokes live node RPCs. | CI-enforced zero dependency between `crates/node` and evaluator/LLM crates; both mirrors and evaluators run **operator-pinned harnesses** and verified toolchains in bounded, credential-free, networkless workers returning typed results; manifest receipts/logs stay advisory; LLM gets **read-only node RPC**, zero install/restart/sign/chain-switch authority, and **stage-only default**. |
| **2** | **Model-lab capture or monoculture collusion** | A single frontier lab (or correlated training bias) pushes a subtle implementation bug or suppresses a red-team finding. | Zero L1 trust in any model; user-overridable multi-model + open-weight evaluator rules; deterministic math (`G0`–`G3`, reproducible builds, `pqr-spec-id-v1`) independent of model weights. |
| **3** | **Hostile primary repo, helper-`def` mutation, or same-ID consensus Trojan** | Compromised repo/keys publish a mismatched binary, alter a helper `def` referenced by `*Spec.lean`, or ship a reproducible same-`protocol_id` binary diverging on an uncovered Rust edge case. | Secondary mirrors with user-overridable lists; independent local derivation of `target_protocol_id` over root theorems **plus transitive definition closure** (`pqr-spec-id-v1`); `ARCHITECTURE.md` §8 consensus-path equivalence restriction; non-author diff audit (incl. transitive deps & build inputs) + release differential tests + growing regression corpus; stage-only default. |
| **4** | **Coinbase-only empty-block fork following & external market manipulation** | A fork changes sighash domain only so holdouts follow its heavier coinbase-only blocks; or thin/hedged markets / misidentified feeds skew fork appearance. | Non-coercive hard forks MUST enforce deterministic **block-level separation at activation** (`§2.1`) blocking coinbase-only following under unchanged genesis rules; reference evaluators **omit all fork-market telemetry** (zero market signal in promotion predicates; optional separate read-only dashboard keyed to exact fork + activation point). |
| **5** | **Ambiguous canary status, reorged spends, blind-spot complacency & fee wars** | Stale/unfunded monitor looks like "no spend," reorged spend triggers false panic, or holders assume an untouched canary guarantees signature safety during a `~2.1 tx/s` rush. | Four distinct locally validated states (`unknown/stale`, `unfunded`, `funded/unspent`, `spend observed`) with reorg handling; KAT-pinned derivation; mandatory scope & blind-spot warnings (*canary condition only; untouched ≠ safe; no auto-triggers*); primary defense remains pre-emptive cross-family UTXO splitting (`ARCHITECTURE.md` §4.1). |
| **6** | **`>50%` PoW soft-fork censorship** | Majority hashrate mines empty or censoring blocks that satisfy genesis validity rules while excluding targeted UTXOs. | Out-of-process **read-only RPC** mempool-censorship detector alerts operators within `N` blocks; economic defense rests on `RFC-002` (`A1`) sunk-cost PoW rather than release governance. |
| **7** | **Mirror-queue saturation, shared secondary control plane & curator veto** | Attacker floods mirrors with distinct-digest bundles, all operators share one default secondary mirror/auditor, or a malicious curator publishes fake counterexamples to DoS upgrades. | Two-stage mirror admission (cheap digest-bound `announcement_pow` before bounded queue, exact dedup, verified-input cache, independent fetch/build/storage/review caps, no AST-equivalence reliance, saturation load test); Part A drill tests default-secondary unavailability; counterexamples block local promotion **only when locally reproduced under operator-pinned policy**. |

---

## 6. Falsifiable Pre-Mainnet Acceptance Criteria & Commitment Freeze Schedule

Before Mainnet genesis freezes, `RFC-005` requires four executable deliverables tracked across [`#71`](https://github.com/post-quantum-reserve/core/issues/71) and [`#72`](https://github.com/post-quantum-reserve/core/issues/72):

1. **Five-Part "Dead & Hostile Repo" Testnet Fire Drill (`#71`):**
   - **Part A (Dead-Repo & Independent Secondary Discovery):** With `post-quantum-reserve/core`, primary maintainer keys, **and the default secondary discovery/auditor control plane** unavailable, `≥ 3` pairwise-independent operators locate and fetch the same candidate UEB using embedded prior-archive / local-config mirror lists.
   - **Part B (Hostile-Repo Rejection):** Using an **operator-pinned harness** and **locally pinned baseline** inside a bounded, credential-free, networkless worker, the reference evaluator deterministically rejects **(i)** a UEB altering a `*Spec.lean` theorem or referenced helper definition under the genesis chain domain or failing `G2`, **(ii)** a binary whose digest diverges from the reproducible source build, and **(iii)** a **reproducible, same-`protocol_id` binary** that introduces a consensus divergence on an uncovered boundary case.
   - **Part C (Bit-Identical Reproducible Builds & Mirror Saturation Load Test):** `≥ 3` independent operators reproduce identical binary `SHA3-256` digests under the pinned recipe, **and** mirror ingress passes a saturation load test demonstrating that legitimate candidates continue receiving verification service under bundle-flood load without trusted-submitter lists.
   - **Part D (Two-Way Hard-Fork Transaction & Block-Level Separation):** Both genesis holdouts and post-activation fork nodes demonstrate **two-way transaction replay rejection** (`chain_domain_hash` sighash separation, zero genesis `fork_id` slot) **and** deterministic **two-way block-level separation at activation** under unchanged genesis rules—explicitly tested across **coinbase-only blocks, greater-work fork branches, and reorgs around the activation height**.
   - **Part E (Mempool-Censorship Detection):** Executable **read-only RPC** alert fires on simulated persistent exclusion of valid above-floor local-mempool transactions across `N` consecutive blocks.
2. **CI Workspace Dependency-Isolation & Read-Only Boundary Gate (`#71`):** Automated CI check verifying `crates/core-types` and `crates/node` have zero transitive dependencies on any evaluator, mirror, canary-indexer, `MCP`, or `A2A` crate, plus verifier tests confirming LLM evaluator roles hold strictly read-only node RPC privileges.
3. **Canonical UEB Schema & `elaborated_spec_term_hash` (`pqr-spec-id-v1`) Prototype:** Reproducible, domain-separated hash-extraction tool over `lean/monetary-invariants` and `lean/mersenne31` covering a named root set **plus its full transitive consensus-relevant definition closure** (canonical binder/universe numbering, excluding proof bodies and source metadata) with published golden identity vectors, demonstrating invariance under comments/whitespace/proof-body edits and sensitivity to **both theorem-statement and helper-definition mutations**, while keeping the immutable `canonical_vectors_hash` separate from the growing regression corpus.
4. **NUMS Canary Derivation Spec, KATs & Four-State Monitor Semantics (`#72` Decision 3):** Exact derivation input bytes, `16 B` truncation order for `n = 16`, `scheme_id`/`field_tag` encoding, published KAT vectors for `pk` and `H(scheme_id ‖ pk)`, mandatory scope/blind-spot disclosures, and executable monitor tests covering all four states (`unknown/stale`, `unfunded`, `funded/unspent`, `spend observed`) plus **reorg retraction handling** and non-automatic alert invariants.

### 6.1 Commitment Freeze Schedule (Testnet v0 vs. Mainnet)

| Freeze Window | Mandatory Frozen Commitments | Explicitly Replaceable Off-Chain (Never Genesis-Frozen) |
| --- | --- | --- |
| **Before Testnet v0 Genesis** | • NUMS canary fixed ASCII domain tag and byte-exact derivation encoding (`#72` Decision 3)<br>• Single canonical header `version_u32` constant in `RFC-001` with zero miner-signaling/activation semantics (`#71`)<br>• Maximum future-timestamp block acceptance bound alongside `MTP-11` in `RFC-001` (`#72` prerequisite) | • UEB manifest schema revisions (`ueb-manifest.json`)<br>• Secondary discovery mirror lists and auditor trust roots<br>• Evaluator verifier policies and harness images<br>• Growing maintenance regression and fuzz corpus<br>• External read-only fork-market dashboards (strictly outside evaluators) |
| **Before Mainnet Genesis** | • Canonical `chain_domain_hash` (`genesis_hash`) and canonical sighash encoding (`ARCHITECTURE.md` §4.4, §8)<br>• `pqr-spec-id-v1` genesis identity format, pinned baseline extractor, golden identity vectors, and immutable `canonical_vectors_hash`<br>• Active `scheme_id` assignments (`0x01`, `0x02`)<br>• Demonstrated emergency-fork two-way block-level separation rule with zero genesis `fork_id` slot (`#71`)<br>*(Note: `#72` Decisions 1 and 2 retain their own independent pre-Mainnet acceptance decisions.)* | *(Same off-chain replaceable artifacts above; Mainnet `*Spec.lean` root theorems and their consensus-relevant definition closure freeze permanently at Mainnet launch per `CONSTITUTION.md` §1.3.)* |

---

## 7. Design Decisions Settled in Revision 2 & Remaining Review Focus

### Settled Decisions From the PR `#78` Security Design Review

| Topic | Settled Position in RFC-005 Revision 2 |
| --- | --- |
| **1. Minimum maintenance audit before 100% Aeneas coverage** | Independent non-author diff audit (including transitive dependencies and build inputs), release-mode differential tests against the frozen reference, and a regression corpus covering changed behavior and boundary cases; any change reachable from validation or fork choice requires scoped equivalence evidence (`ARCHITECTURE.md` §8) or is excluded from `client-maintenance`. |
| **2. Fork-market telemetry schema** | **Omitted completely from the reference evaluator.** Evaluators never ingest price feeds or external venues, and no market outcome appears in any promotion predicate; operators may consult a separate read-only dashboard keyed to exact `(chain_domain_hash, activation_height)`. |
| **3. Canonical Lean serialization (`elaborated_spec_term_hash`)** | Versioned, domain-separated `pqr-spec-id-v1` format over a named root set plus its full transitive consensus-relevant definition closure (explicit tags, lengths, stable declaration references, canonical binder/universe numbering; excluding proof bodies and source metadata), pinned extractor + golden vectors, with immutable identity vectors kept strictly separate from the growing regression corpus. |
| **4. Auto-staging vs. explicit confirmation** | **Stage-only by default.** A model quorum plus delay confers zero deployment authority; activation requires explicit operator confirmation (or an external operator-owned deployment policy), and emergency forks always require explicit opt-in. |
| **5. Permissionless mirror anti-spam** | Cheap digest-bound `announcement_pow` before a bounded queue, exact deduplication, verified-input caching, independent fetch/build/storage/review budgets, no AST-equivalence dependency, and a saturation load test without trusted-submitter lists. |
| **6. Commitment freeze timeline** | Explicit split in `§6.1`: pre-Testnet v0 (NUMS tag/encoding, canonical `version_u32`, `#72` max future-timestamp bound) vs. pre-Mainnet (chain-domain/sighash, `pqr-spec-id-v1` baseline artifacts, `scheme_id`s, block-level fork separation demo), while UEB schemas, mirror lists, auditor roots, and regression corpora stay replaceable off-chain. |

### Open Focus Areas for Independent Multi-Pass Reviewers (`AGENTS.md` §1.7)
1. **`pqr-spec-id-v1` Extractor Determinism Across Lean Upgrades:** Edge cases where newer `leanprover/lean4` versions elaborate universe levels, private/auto-generated auxiliary definitions, or typeclass instances differently, and ensuring the pinned reference extractor avoids false `protocol_id` drift without missing definition mutations.
2. **Block-Level Separation & Reorg/ASERT Boundary Cases (`§2.1`, `§6` Part D):** Verifying that candidate block-level separation mechanisms (e.g., frozen `version_u32` invalidation vs. fork PoW domain separation) behave cleanly across activation-boundary reorgs without creating an unintended L1 upgrade-signaling channel pre-activation.
3. **Mirror Queue & Verified-Input Cache Isolation (`§3.2`):** Ensuring per-stage budget isolation and `announcement_pow` calibration cannot starve legitimate large maintenance bundles (e.g., toolchain bumps) under realistic adversarial saturation.
