# RFC-005: Non-Coercive AI-Driven Maintenance, Adversarial Immune System & Emergency Evolution

- **Status:** Draft Proposal (Revision 3: adds `§5` maintenance agenda, funding & capital at risk) — Open for Independent Multi-Pass Adversarial Review (Synthesizes [`#68`](https://github.com/post-quantum-reserve/core/issues/68) Round-3, [`#71`](https://github.com/post-quantum-reserve/core/issues/71), [`#72`](https://github.com/post-quantum-reserve/core/issues/72) Decision 3, and [PR `#78` security design review](https://github.com/post-quantum-reserve/core/pull/78#issuecomment-7589468502))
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
>
> *"Real capital at stake" is defined in `§5.3`: funders' bounty escrows, submitters' optional warranty bonds, and red-teamers' claims on both. All are off-chain, and none can buy correctness or activation (`§5.1`). Before Mainnet, a human maintainer still approves `G1` spec locks (`§5.7`).*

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

## 5. Off-Chain Maintenance Agenda, Funding & Capital at Risk

`§3`–`§4` say how a candidate release is *verified* and *staged*. They do not say **what gets worked on, who pays for it after the Phase 0 USDC reserve is spent, or whose capital is actually at risk**. Without an answer, the Core Doctrine's "competing frontier AIs with real capital at stake" is a slogan, and agenda-setting silently falls back to whoever controls the primary repository's issue tracker. This section closes that gap under the same boundaries as `§2`.

### 5.1 Design Rule: Money Buys Attention, Never Correctness or Activation

Every mechanism below obeys one separation:

| Decision | Who / What Decides | Can Money Influence It? |
| --- | --- | --- |
| **Which work is attempted first** (agenda ranking) | Each operator's **local** ranking policy over the Maintenance Queue (`§5.2`) | **Yes**, but only **within** a mechanically derived severity class (`§5.2`) |
| **Whether a candidate is correct** (promotion) | Operator-pinned harnesses, `G0`–`G3`, reproducible builds, locally reproduced counterexamples (`§3.2`, `§4.1`) | **No.** No escrow balance, bond, or funder identity appears in any promotion predicate |
| **Whether a node runs it** (activation) | The node operator, explicitly (`§4.1` stage-only default) | **No** |

Consequences:
- Nothing in this section is read by consensus, by `crates/node`, or by a reference evaluator's promotion predicate. All escrow, bond, and queue state is **off-chain and replaceable** (added to the `§7.1` "Explicitly Replaceable Off-Chain" column).
- **No on-chain signaling:** funding and bonds are **never** expressed through coinbase outputs, UTXO tags, coin-age attestations, or any other L1 transaction pattern that an evaluator reads (`§2.2`; [`CONSTITUTION.md`](../CONSTITUTION.md) §2.2). Escrows MAY be denominated in any asset, but no tooling under this RFC infers priority from L1 chain data.
- **No L1 or `LEDGER.json` funding:** no mechanism here mints, reserves, or carves out L1 emission, and `LEDGER.json` stays **recognition-only** ([`CONSTITUTION.md`](../CONSTITUTION.md) §1.1). Any program that pays out against `LEDGER.json` entries is out of scope unless separately ratified under [`RFC-004`](./004-contributor-incentives-and-launch.md).
- **Not the retired bonds:** `#68` `Layer B` (on-chain auditor slashing) and on-chain upgrade bonds stay retired ([`ARCHITECTURE.md`](../ARCHITECTURE.md) §6). The warranty bonds in `§5.3` are voluntary, off-chain, forfeited only on a **mechanically reproducible counterexample**, and confer no admission, promotion, or activation rights.

### 5.2 The Maintenance Queue (Agenda Without an Owner)

A **Maintenance Queue Item (MQI)** is a content-addressed record (`mqi_sha3_256`) mirrored exactly like a UEB (`§3.1`–`§3.2`): admission requires only a digest-bound `announcement_pow`, exact dedup, and bounded per-stage budgets, with **no trusted-filer lists**. Anyone, human or AI, may file one.

```json
{
  "schema_version": "0.1.0",
  "kind": "consensus-divergence | crash-or-dos | dependency-advisory | toolchain-or-platform-drift | canary-or-censorship-alert | enhancement",
  "parent_protocol_id": { "genesis_hash": "<hex>", "elaborated_spec_term_hash": "<hex>", "canonical_vectors_hash": "<hex>" },
  "evidence": {
    "typed_witness_ref": "<content-addressed counterexample, failing build recipe, advisory id + reachability trace, or null>",
    "harness_and_toolchain_digests": ["<hex>"]
  },
  "description_untrusted": "<free text — advisory only, never parsed by an LLM with tool authority>",
  "filer_id": "<optional pseudonymous key>"
}
```

**Mechanical severity classes.** An operator's tooling assigns severity by **re-running the typed witness locally under its pinned harness**, never from the filer's claim:

| Class | Assigned Only When the Local Harness Reproduces… |
| --- | --- |
| `S0` | A consensus divergence between implementations or against the frozen reference / identity vectors, or a `spend observed` canary state (`§4.2`) |
| `S1` | A crash, panic, overflow, or resource-exhaustion DoS on a node-reachable input |
| `S2` | A published advisory in a locked dependency with a demonstrated reachable path, or a failure of the `§2.3` isolation check |
| `S3` | Reproducible-build or test failure on a newly pinned toolchain, OS, or hardware target |
| `S4` | Anything without a reproducing witness (enhancements, refactors, unverified reports) |

**Local ranking, not a canonical list.** Each operator ranks MQIs with a **local, user-overridable policy**. The reference policy is lexicographic: `(severity class, escrowed funding net of filer-linked funding, age)`. So:
- Money can **reorder work within a class** but can **never push an `S4` item above a reproduced `S0`–`S3` item**, and can never suppress a reproduced item.
- There is no "accepted," "wontfix," or "closed" state controlled by anyone. An MQI leaves an operator's active view only when a promoted UEB's regression corpus reproduces the witness as fixed under that operator's pinned harness.
- **`S4` items get no AI ranking.** `S4` items (no reproducing witness) are ordered only by net funding and age. A distilled-judgment ranking (models ranked against funder spot checks, after Ethereum's Deep Funding) was considered and **left out**: Deep Funding's own data shows human spot-checkers are the bottleneck (noisy, ~20 sustained jurors), and `S4` work is the least safety-critical place to spend that complexity (`§5.8`).
- **"Smartest AI" agenda scanners** are simply MQI filers: any party may continuously point frontier or open-weight models at the source tree, dependency graph, toolchains, and canary/censorship monitors and file typed witnesses. Scanners compete on reproducing evidence, not on persuasion: an `S4` scanner report with no witness carries no more weight than a human's.

### 5.3 Who Has Capital at Risk

"Real capital at stake" in the Core Doctrine means exactly these three voluntary, off-chain positions:

1. **Funders: beneficiaries pay for the work they want first.**
   Exchanges, custodians, wallet vendors, miners, and large holders lose value when clients rot. They fund MQIs by depositing into a **bounty escrow** keyed to `mqi_sha3_256`, payable to the author of the first UEB that (a) is promoted under the escrow's declared verifier policy digest and (b) carries a regression test reproducing the MQI's witness as fixed. Their risk is that they pay for work they could have free-ridden on; their return is a healthier chain sooner. Large items MAY use **assurance contracts**: pledges are charged only if a funding threshold is reached by a deadline, otherwise refunded, reducing the free-rider problem.
   - **Standing pledge pools (no curation).** Beneficiaries MAY instead pledge a **vesting stream** (after Ethereum's Protocol Guild, `§5.8`) into a pool whose `escrow_terms_digest` publishes a fixed **class bounty schedule**, e.g. amount per promoted fix of a reproduced `S0`, `S1`, `S2`, or `S3` MQI. The pool pays the first qualifying UEB author automatically under the same evidence rule as above. No one chooses recipients or votes on items, `S4` items never draw on the schedule, a pool pays **at most once per promoted UEB, at the highest class it fixes**, however many MQIs it closes (so splitting one defect into many MQIs earns nothing extra), MQIs filed by the UEB's own author after the parent baseline it fixes are excluded, and unglamorous `S0`–`S3` maintenance is paid predictably without anyone having to champion it.
2. **Submitters: AI agents (and humans) can warrant their own work. *(Experimental; not required for any `§7` deliverable.)***
   *There is no evidence yet that submitters will post bonds, and bonds need off-chain custodians. This mechanism is specified so it can be tried, not because the rest of `§5` depends on it; it MAY be dropped if the Testnet demonstration shows no uptake.*
   A UEB author MAY attach an off-chain **warranty bond** `(ueb_sha3_256, amount, warranty_window, escrow_terms_digest)`. If, within the warranty window after the UEB is first promoted, anyone publishes a counterexample against it that **reproduces under the escrow's declared harness** (same evidence standard as `§3.3` zero-universal-veto), the bond is paid **to the counterexample publisher** (never burned, never to a maintainer or escrow operator). Otherwise it is returned.
   - Bonds are **optional** and never a condition of mirror admission, verification, or promotion. Unbonded UEBs are verified on the same terms; the Phase 0 zero-deposit rule ([`INCENTIVES.md`](../INCENTIVES.md) §1.1) is unaffected.
   - A bond MAY earn bounded **verification-queue priority** at mirrors that opt in (e.g., a capped share of each mirror's Stage-2 budget), so an AI vendor confident in its fix can buy faster review, not acceptance.
   - Because forfeiture turns on a reproducible witness rather than a price or a vote, the bond cannot be neutralized by a `delta = 0` derivative hedge the way a stake vote can (`§1`, reason **(d)**).
3. **Red-teamers: breaking things is paid by the people who were wrong.**
   Counterexample publishers collect forfeited warranty bonds, any escrow explicitly earmarked for breaks, and donor-funded NUMS canaries (`§4.2`). This makes every bonded release a standing bug bounty funded by its own author.

**Escrow neutrality.** L1 has no general-purpose scripts, so escrows necessarily live with off-chain custodians or on other chains. No escrow operator is canonical: funders choose their own; each escrow publishes its `escrow_terms_digest` (verifier policy digest, harness digests, payout and refund rules, deadline). Escrow operators decide **who gets paid**, never **what code runs**, so a captured escrow can steal or misdirect its own funds but cannot alter promotion or activation for anyone else. Counterexample claims use **commit–reveal** (publish `H(witness ‖ claimant_key)` first, reveal after inclusion in ≥ 2 independent mirrors) so a claimant cannot be front-run.

### 5.4 Funding After the Phase 0 Reserve

The ~$4,810 Base USDC reserve ([`INCENTIVES.md`](../INCENTIVES.md)) is a **pre-Mainnet** budget, not an endowment. This RFC does **not** create a treasury, foundation, or protocol revenue stream, and it does not promise maintenance will be funded. Post-Mainnet funding comes only from:

1. Beneficiary bounty escrows, assurance contracts, and standing pledge pools with class bounty schedules (`§5.3` item 1).
2. Forfeited warranty bonds recycled to red-teamers (`§5.3` items 2–3), if the experimental bond mechanism sees use.
3. Donor-funded canaries (`§4.2`).
4. Donated compute: operators pointing spare AI subscription quota at the queue, as the project already does pre-Mainnet. Because each operator runs its own evaluator, **verification compute is paid by whoever wants assurance**, and the shared cost is limited to mirror storage and bandwidth.

**Declared failure mode.** If nobody funds the queue, the system degrades to volunteer maintenance, which is Bitcoin's model, while keeping every verification and non-coercion guarantee in `§2`–`§4`. It never degrades to a privileged maintainer: no party gains promotion or activation authority because funding dried up.

**Transition use of the Phase 0 reserve.** Before Mainnet, part of the reserve MAY be posted as maintainer-opened, explicitly funded GitHub Issues (per [`INCENTIVES.md`](../INCENTIVES.md)) that **pilot** MQI escrows, warranty bonds, and counterexample payouts on Testnet (`§7` item 5). This is the only maintainer-controlled funding in the design, and it ends with the reserve.

### 5.5 Neutral Default Evaluator Model Selection

Operators may always override trust roots (`§4.4`), but most will run defaults, and whoever picks defaults holds soft power (`§6` threat **7**). The reference evaluator's **default model set** is therefore selected by a published, reproducible procedure rather than by a maintainer:

1. **Fresh planted-bug corpus each round.** A pinned, open-source mutation generator derives `N` seeded defects (consensus-path mutations, dependency/build-input tampering, `*Spec.lean` helper-definition weakening, decoy "clean" bundles) from the current source tree, seeded by the hash of a **future** PQR block at a pre-announced height. No one, including the corpus publisher, can pre-train or pre-tune on it, and anyone can regenerate it bit-for-bit. (Reading a past block hash as public randomness is not on-chain signaling: no transaction pattern is interpreted.)
2. **Public, deterministic scoring.** Any party may submit an evaluator configuration (model family + prompt/harness digest). Each configuration runs under a **fixed per-defect inference budget** and wall-clock cap. A defect counts as detected only if the configuration emits a typed witness that reproduces under the pinned harness, and **all of ≥ 3 independent re-runners** agree (no model judges another model). The score is accuracy-weighted: false alarms on decoy-clean bundles cost more than misses gain, so spraying findings does not pay (after DARPA AIxCC and Ridges, `§5.8`). Results are published with reproducible run logs.
3. **Diversity-constrained defaults.** The default set is the top-scoring configurations subject to: **≥ 3 distinct model families, at most one per vendor, and ≥ 1 open-weight model runnable locally.** Ties break by lower false-alarm rate, then lower cost.
   - **Stability margin.** An incumbent default is replaced only by a challenger that beats it by a published margin (e.g. ≥ 3% relative score, or equal score at ≥ 6% lower cost) for **two consecutive rounds**, so defaults do not churn on noise.
4. **Replaceable, never authoritative.** The resulting default list is an off-chain config artifact (`§7.1`), versioned and signed by whoever ran the round; any operator can re-run the round and must obtain the same list. A default list that cannot be reproduced from the published seed height and generator is invalid.

### 5.6 Every Shipped Default Is a Governance Decision

Bitcoin has no on-chain governance, yet a single default-policy change in one dominant client (Bitcoin Core 30's `OP_RETURN` limit, 2025) split node operators and moved a sizable minority to another implementation (`§5.8`). Defaults are power. Therefore every default this RFC ships (evaluator model set, MQI ranking policy, mirror lists, harness images, escrow-term templates) MUST:
1. Be **reproducible from a published procedure** (like `§5.5`) or be an explicit, signed operator choice, never an unexplained maintainer edit.
2. Change only with a **published lead time**, and the reference evaluator MUST show operators a diff of every changed default on upgrade, with no silent adoption.
3. Remain **one config line away from override**, and at least **two independent reference evaluator implementations** SHOULD exist before Mainnet so no single codebase sets defaults for everyone.

### 5.7 Current Pre-Mainnet Reality

Until Mainnet genesis, a single human maintainer approves `G1` spec locks, controls the primary repository's issue tracker, and holds the Phase 0 reserve. This RFC does not pretend otherwise: the "no human gatekeeper" property is a **post-Mainnet** target (`§2.5`), and the `§7` drills exist to demonstrate before Mainnet that the queue, escrows, and default-model selection keep working with that maintainer and repository unavailable.

### 5.8 Precedents From Other Chains (Canvassed 2026-12-11)

No major chain runs maintenance governance by AI, but several 2024–2026 experiments bear directly on `§5`. Full sources are in [`docs/comparative-chain-canvass.md`](../docs/comparative-chain-canvass.md).

| Precedent | What Happened | Adopted in `§5` | Rejected |
| --- | --- | --- | --- |
| **Ethereum Deep Funding** (2025–26) | AI models compete to allocate public-goods funding; a human jury spot-checks; later rounds let modelers stake on predictions. Juror participation and noise were the bottleneck. | Lesson only: use mechanical ground truth wherever one exists (`§5.2`, `§5.5`). | Jury- or spot-check-resolved ranking, including for `S4` (juror bottleneck). |
| **Ethereum Protocol Guild** | Beneficiary projects pledged ~$183M lifetime, vesting over 4 years with no discretionary allocation; inflows are volatile year to year. | Standing pledge pools with vesting streams (`§5.3`). | Curated member registry: pools pay per verified fix instead. |
| **DARPA AIxCC** (2025) | Automated systems found 86% of planted vulnerabilities and patched 68% at ~$152/task; inaccurate submissions were penalized. | Planted-defect corpora and accuracy-weighted scoring (`§5.5`). | n/a |
| **Bittensor Ridges (SN62)** | SWE agents scored by hidden tests, no model judge, unanimous validator consensus, capped inference budget, hardcoding screens, pay only for beating the leader by a margin. | Fixed budgets, ≥ 3-re-runner consensus, stability margin (`§5.5`). | Token-emission rewards and a central platform setting competition splits. |
| **Optimism Retro Funding** | Project voting became a popularity contest; voting on algorithms was "too abstract"; moved to metrics paid monthly for predictability. | Retroactive pay on verified outcomes; predictable class schedules (`§5.3`). | Asking funders or holders to vote on evaluator policy. |
| **Smart-contract audit contests** (2024–26) | Submissions per contest rose ~7× as AI tooling spread while pay per submission fell ~81%; Code4rena closed in 2026. | Payment only on reproducible witnesses; PoW-gated admission (`§5.2`–`§5.3`). | Open prize pools split across unverified findings. |
| **NEAR House of Stake / Arbitrum Event Horizon** | AI delegates vote stake on holders' behalf; proposal flow gated by a small council, or agent votes overridable by the operator. On contested DAO proposals, LLM voters matched outcomes only ~54% of the time. | n/a | AI voting of any kind: it inherits stake plutocracy (`§2.2`) and adds an operator chokepoint. |
| **Zcash coinholder fund** (NU6.1) | 12% of block rewards fund retroactive grants by coin vote; a 2-of-3 key-holder multisig vetoed one approved grant. | Retroactive-only payment. | Emission-funded dev funds (`CONSTITUTION.md` §1.1) and key-holder veto points. |
| **Bitcoin Core 30 vs. Knots** (2025–26) | One default-policy change in the dominant client moved a sizable minority of nodes to another implementation. | `§5.6`: defaults reproducible, announced, diffed, overridable; multiple implementations. | n/a |

---

## 6. Adversarial Threat Model

| # | Threat Vector | Concrete Attack Mechanic | Mitigation Under RFC-005 |
| --- | --- | --- | --- |
| **1** | **Prompt injection, untrusted test runners, or compromised verifier boundary** | Malicious bundle text, `build.rs`/candidate test script, or raw build log hijacks an evaluator's context, spoofs a "passed" receipt, or invokes live node RPCs. | CI-enforced zero dependency between `crates/node` and evaluator/LLM crates; both mirrors and evaluators run **operator-pinned harnesses** and verified toolchains in bounded, credential-free, networkless workers returning typed results; manifest receipts/logs stay advisory; LLM gets **read-only node RPC**, zero install/restart/sign/chain-switch authority, and **stage-only default**. |
| **2** | **Model-lab capture or monoculture collusion** | A single frontier lab (or correlated training bias) pushes a subtle implementation bug or suppresses a red-team finding. | Zero L1 trust in any model; user-overridable multi-model + open-weight evaluator rules; deterministic math (`G0`–`G3`, reproducible builds, `pqr-spec-id-v1`) independent of model weights. |
| **3** | **Hostile primary repo, helper-`def` mutation, or same-ID consensus Trojan** | Compromised repo/keys publish a mismatched binary, alter a helper `def` referenced by `*Spec.lean`, or ship a reproducible same-`protocol_id` binary diverging on an uncovered Rust edge case. | Secondary mirrors with user-overridable lists; independent local derivation of `target_protocol_id` over root theorems **plus transitive definition closure** (`pqr-spec-id-v1`); `ARCHITECTURE.md` §8 consensus-path equivalence restriction; non-author diff audit (incl. transitive deps & build inputs) + release differential tests + growing regression corpus; stage-only default. |
| **4** | **Coinbase-only empty-block fork following & external market manipulation** | A fork changes sighash domain only so holdouts follow its heavier coinbase-only blocks; or thin/hedged markets / misidentified feeds skew fork appearance. | Non-coercive hard forks MUST enforce deterministic **block-level separation at activation** (`§2.1`) blocking coinbase-only following under unchanged genesis rules; reference evaluators **omit all fork-market telemetry** (zero market signal in promotion predicates; optional separate read-only dashboard keyed to exact fork + activation point). |
| **5** | **Ambiguous canary status, reorged spends, blind-spot complacency & fee wars** | Stale/unfunded monitor looks like "no spend," reorged spend triggers false panic, or holders assume an untouched canary guarantees signature safety during a `~2.1 tx/s` rush. | Four distinct locally validated states (`unknown/stale`, `unfunded`, `funded/unspent`, `spend observed`) with reorg handling; KAT-pinned derivation; mandatory scope & blind-spot warnings (*canary condition only; untouched ≠ safe; no auto-triggers*); primary defense remains pre-emptive cross-family UTXO splitting (`ARCHITECTURE.md` §4.1). |
| **6** | **`>50%` PoW soft-fork censorship** | Majority hashrate mines empty or censoring blocks that satisfy genesis validity rules while excluding targeted UTXOs. | Out-of-process **read-only RPC** mempool-censorship detector alerts operators within `N` blocks; economic defense rests on `RFC-002` (`A1`) sunk-cost PoW rather than release governance. |
| **7** | **Mirror-queue saturation, shared secondary control plane & curator veto** | Attacker floods mirrors with distinct-digest bundles, all operators share one default secondary mirror/auditor, or a malicious curator publishes fake counterexamples to DoS upgrades. | Two-stage mirror admission (cheap digest-bound `announcement_pow` before bounded queue, exact dedup, verified-input cache, independent fetch/build/storage/review caps, no AST-equivalence reliance, saturation load test); Part A drill tests default-secondary unavailability; counterexamples block local promotion **only when locally reproduced under operator-pinned policy**; default evaluator models chosen by the reproducible, diversity-constrained procedure in `§5.5`. |
| **8** | **Plutocratic agenda capture** | A wealthy party funds escrows so its preferred `S4` work crowds out, or delays, an unglamorous `S0`–`S2` fix. | Severity is assigned by **local reproduction of a typed witness**, and money ranks only **within** a class (`§5.2`); no MQI can be closed or suppressed by anyone; escrow state never enters a promotion predicate (`§5.1`). |
| **9** | **Bond and escrow gaming** | Wash-funding one's own MQI to inflate rank; a submitter colluding with a "red-teamer" to recover its own bond; front-running a counterexample claim; a captured escrow operator refusing payout. | Reference ranking nets out filer-linked funding and only reorders within a class; collusive bond recovery is net-zero and buys nothing beyond capped queue priority; commit–reveal counterexample claims; escrows are funder-chosen and non-canonical, so capture misdirects only that escrow's funds and never affects promotion or activation (`§5.3`). |
| **10** | **Funding drought or default-model capture** | Nobody funds the queue after the Phase 0 reserve; or one vendor's models win every default slot, or a round's corpus is pre-leaked to favor them. | Declared degradation to volunteer maintenance with all verification guarantees intact and no party gaining authority (`§5.4`); defaults require ≥ 3 families, ≤ 1 per vendor, ≥ 1 open-weight model, on a corpus seeded by a **future** block hash and reproducible by anyone (`§5.5`). |

---

## 7. Falsifiable Pre-Mainnet Acceptance Criteria & Commitment Freeze Schedule

Before Mainnet genesis freezes, `RFC-005` requires four executable deliverables (plus the non-blocking `§5` demonstration in item 5) tracked across [`#71`](https://github.com/post-quantum-reserve/core/issues/71) and [`#72`](https://github.com/post-quantum-reserve/core/issues/72):

1. **Five-Part "Dead & Hostile Repo" Testnet Fire Drill (`#71`):**
   - **Part A (Dead-Repo & Independent Secondary Discovery):** With `post-quantum-reserve/core`, primary maintainer keys, **and the default secondary discovery/auditor control plane** unavailable, `≥ 3` pairwise-independent operators locate and fetch the same candidate UEB using embedded prior-archive / local-config mirror lists.
   - **Part B (Hostile-Repo Rejection):** Using an **operator-pinned harness** and **locally pinned baseline** inside a bounded, credential-free, networkless worker, the reference evaluator deterministically rejects **(i)** a UEB altering a `*Spec.lean` theorem or referenced helper definition under the genesis chain domain or failing `G2`, **(ii)** a binary whose digest diverges from the reproducible source build, and **(iii)** a **reproducible, same-`protocol_id` binary** that introduces a consensus divergence on an uncovered boundary case.
   - **Part C (Bit-Identical Reproducible Builds & Mirror Saturation Load Test):** `≥ 3` independent operators reproduce identical binary `SHA3-256` digests under the pinned recipe, **and** mirror ingress passes a saturation load test demonstrating that legitimate candidates continue receiving verification service under bundle-flood load without trusted-submitter lists.
   - **Part D (Two-Way Hard-Fork Transaction & Block-Level Separation):** Both genesis holdouts and post-activation fork nodes demonstrate **two-way transaction replay rejection** (`chain_domain_hash` sighash separation, zero genesis `fork_id` slot) **and** deterministic **two-way block-level separation at activation** under unchanged genesis rules—explicitly tested across **coinbase-only blocks, greater-work fork branches, and reorgs around the activation height**.
   - **Part E (Mempool-Censorship Detection):** Executable **read-only RPC** alert fires on simulated persistent exclusion of valid above-floor local-mempool transactions across `N` consecutive blocks.
2. **CI Workspace Dependency-Isolation & Read-Only Boundary Gate (`#71`):** Automated CI check verifying `crates/core-types` and `crates/node` have zero transitive dependencies on any evaluator, mirror, canary-indexer, `MCP`, or `A2A` crate, plus verifier tests confirming LLM evaluator roles hold strictly read-only node RPC privileges.
3. **Canonical UEB Schema & `elaborated_spec_term_hash` (`pqr-spec-id-v1`) Prototype:** Reproducible, domain-separated hash-extraction tool over `lean/monetary-invariants` and `lean/mersenne31` covering a named root set **plus its full transitive consensus-relevant definition closure** (canonical binder/universe numbering, excluding proof bodies and source metadata) with published golden identity vectors, demonstrating invariance under comments/whitespace/proof-body edits and sensitivity to **both theorem-statement and helper-definition mutations**, while keeping the immutable `canonical_vectors_hash` separate from the growing regression corpus.
4. **NUMS Canary Derivation Spec, KATs & Four-State Monitor Semantics (`#72` Decision 3):** Exact derivation input bytes, `16 B` truncation order for `n = 16`, `scheme_id`/`field_tag` encoding, published KAT vectors for `pk` and `H(scheme_id ‖ pk)`, mandatory scope/blind-spot disclosures, and executable monitor tests covering all four states (`unknown/stale`, `unfunded`, `funded/unspent`, `spend observed`) plus **reorg retraction handling** and non-automatic alert invariants.
5. **Testnet Maintenance-Market Demonstration (`§5`), Non-Blocking:** Mainnet genesis MUST NOT wait on attracting outside money, so this item is a published demonstration, not a gate. On Testnet, with the primary repository's issue tracker and maintainer unavailable, show that: **(i)** `≥ 3` independent operators assign identical severity classes to filed MQIs by local witness reproduction; **(ii)** under the reference ranking policy, a funded `S4` item never outranks an unfunded reproduced `S0`–`S2` item, and a pledge pool pays exactly once for a UEB that closes several split MQIs (funds may come from the Phase 0 reserve); **(iii)** one `§5.5` default-model round is run from a pre-announced Testnet seed height and independently reproduced to the same default list by `≥ 2` parties; and, **if any submitter posts one**, **(iv)** a warranty bond on a planted-defect UEB is paid to an independent counterexample publisher via commit–reveal.

### 7.1 Commitment Freeze Schedule (Testnet v0 vs. Mainnet)

| Freeze Window | Mandatory Frozen Commitments | Explicitly Replaceable Off-Chain (Never Genesis-Frozen) |
| --- | --- | --- |
| **Before Testnet v0 Genesis** | • NUMS canary fixed ASCII domain tag and byte-exact derivation encoding (`#72` Decision 3)<br>• Single canonical header `version_u32` constant in `RFC-001` with zero miner-signaling/activation semantics (`#71`)<br>• Maximum future-timestamp block acceptance bound alongside `MTP-11` in `RFC-001` (`#72` prerequisite) | • UEB manifest schema revisions (`ueb-manifest.json`)<br>• Secondary discovery mirror lists and auditor trust roots<br>• Evaluator verifier policies and harness images<br>• Growing maintenance regression and fuzz corpus<br>• External read-only fork-market dashboards (strictly outside evaluators)<br>• Maintenance Queue schema, local ranking policies, escrow terms, warranty-bond terms, and `§5.5` default-model lists and mutation generator |
| **Before Mainnet Genesis** | • Canonical `chain_domain_hash` (`genesis_hash`) and canonical sighash encoding (`ARCHITECTURE.md` §4.4, §8)<br>• `pqr-spec-id-v1` genesis identity format, pinned baseline extractor, golden identity vectors, and immutable `canonical_vectors_hash`<br>• Active `scheme_id` assignments (`0x01`, `0x02`)<br>• Demonstrated emergency-fork two-way block-level separation rule with zero genesis `fork_id` slot (`#71`)<br>*(Note: `#72` Decisions 1 and 2 retain their own independent pre-Mainnet acceptance decisions.)* | *(Same off-chain replaceable artifacts above; Mainnet `*Spec.lean` root theorems and their consensus-relevant definition closure freeze permanently at Mainnet launch per `CONSTITUTION.md` §1.3.)* |

---

### 7.2 Author's Confidence in Revision 3 (`§5`)

Stated so reviewers can aim at the weak parts first:

| Confidence | Items | Why |
| --- | --- | --- |
| **High** (constraints, near-zero cost) | `§5.1` money-buys-attention rule; payment only for reproducing witnesses and severity by local reproduction (`§5.2`–`§5.3`); `§5.6` reproducible, announced, diffed defaults; README scoped to post-Mainnet | They restate existing RFC-005 boundaries or add cheap disclosure; audit-contest crowding and the Core 30 vs. Knots split are direct evidence. |
| **Medium** (right direction, untested details) | Standing pledge pools and class bounty schedules (`§5.3`); default-model selection procedure (`§5.5`) | Pledge funding is proven (Protocol Guild) but volatile, and the anti-splitting rule is new. Whether mutated defects represent real maintenance bugs is unknown. |
| **Low / experimental** | Warranty bonds (`§5.3` item 2) | No evidence of demand, and they need off-chain custodians. Kept out of every `§7` requirement. |
| **Considered and dropped** | AI ranking for `S4` items; making the Testnet drill a Mainnet gate | Juror bottleneck in Deep Funding; Mainnet must not depend on attracting outside money. |

## 8. Design Decisions Settled in Revision 2 & Remaining Review Focus

### Settled Decisions From the PR `#78` Security Design Review

| Topic | Settled Position in RFC-005 Revision 2 |
| --- | --- |
| **1. Minimum maintenance audit before 100% Aeneas coverage** | Independent non-author diff audit (including transitive dependencies and build inputs), release-mode differential tests against the frozen reference, and a regression corpus covering changed behavior and boundary cases; any change reachable from validation or fork choice requires scoped equivalence evidence (`ARCHITECTURE.md` §8) or is excluded from `client-maintenance`. |
| **2. Fork-market telemetry schema** | **Omitted completely from the reference evaluator.** Evaluators never ingest price feeds or external venues, and no market outcome appears in any promotion predicate; operators may consult a separate read-only dashboard keyed to exact `(chain_domain_hash, activation_height)`. |
| **3. Canonical Lean serialization (`elaborated_spec_term_hash`)** | Versioned, domain-separated `pqr-spec-id-v1` format over a named root set plus its full transitive consensus-relevant definition closure (explicit tags, lengths, stable declaration references, canonical binder/universe numbering; excluding proof bodies and source metadata), pinned extractor + golden vectors, with immutable identity vectors kept strictly separate from the growing regression corpus. |
| **4. Auto-staging vs. explicit confirmation** | **Stage-only by default.** A model quorum plus delay confers zero deployment authority; activation requires explicit operator confirmation (or an external operator-owned deployment policy), and emergency forks always require explicit opt-in. |
| **5. Permissionless mirror anti-spam** | Cheap digest-bound `announcement_pow` before a bounded queue, exact deduplication, verified-input caching, independent fetch/build/storage/review budgets, no AST-equivalence dependency, and a saturation load test without trusted-submitter lists. |
| **6. Commitment freeze timeline** | Explicit split in `§7.1`: pre-Testnet v0 (NUMS tag/encoding, canonical `version_u32`, `#72` max future-timestamp bound) vs. pre-Mainnet (chain-domain/sighash, `pqr-spec-id-v1` baseline artifacts, `scheme_id`s, block-level fork separation demo), while UEB schemas, mirror lists, auditor roots, and regression corpora stay replaceable off-chain. |

### Open Focus Areas for Independent Multi-Pass Reviewers (`AGENTS.md` §1.7)
1. **`pqr-spec-id-v1` Extractor Determinism Across Lean Upgrades:** Edge cases where newer `leanprover/lean4` versions elaborate universe levels, private/auto-generated auxiliary definitions, or typeclass instances differently, and ensuring the pinned reference extractor avoids false `protocol_id` drift without missing definition mutations.
2. **Block-Level Separation & Reorg/ASERT Boundary Cases (`§2.1`, `§7` Part D):** Verifying that candidate block-level separation mechanisms (e.g., frozen `version_u32` invalidation vs. fork PoW domain separation) behave cleanly across activation-boundary reorgs without creating an unintended L1 upgrade-signaling channel pre-activation.
3. **Mirror Queue & Verified-Input Cache Isolation (`§3.2`):** Ensuring per-stage budget isolation and `announcement_pow` calibration cannot starve legitimate large maintenance bundles (e.g., toolchain bumps) under realistic adversarial saturation.
4. **Maintenance Market Incentives (`§5`):** Whether warranty windows, capped bond-priority shares, and the within-class funding rule resist collusion and wash-funding in practice; whether severity classification by local witness reproduction is deterministic enough across operators; and whether any escrow design can avoid a custodian without adding L1 script features (it must not, per `CONSTITUTION.md` §1.3).
5. **Default-Model Selection (`§5.5`):** Whether a future-block-seeded mutation corpus is representative of real maintenance defects, and how to stop vendors from overfitting to the public mutation generator across rounds.
