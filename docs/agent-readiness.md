# Agent Readiness: Benefits, Trade-offs and Priorities

**Status:** Draft for review. Nothing here is decided. Dissent and suggested deletions go to #141 before any implementation.
**Links:** #96 (agent bootstrap and SPV kit), #68 (Agent-Native Reserve Doctrine), #99 (conformance and reproducible builds), #72, #105, #141, #142
**Scope:** Mostly off-consensus tooling, data and documentation. Item 1 is the exception and is marked as such.

## 1. Why this list exists

The goal is to make the chain the reserve asset a careful autonomous agent would pick. The working **hypothesis** is that agents choose a store of value for the same reasons people do. The evidence so far is suggestive, not conclusive:

- In TRM Labs' September 2026 study of x402, 99.6% of agent-payment value settled in USDC, and only 0.6–7.5% of screened commerce looked agentic ([TRM](https://www.trmlabs.com/trm-tech-blog/whos-actually-paying-measuring-ai-agent-payments-onchain)). This measures payments, not reserves.
- In a March 2026 Bitcoin Policy Institute study, frontier models picked Bitcoin 79.1% of the time for long-term value and stablecoins for everyday payments ([coverage](https://www.artificialintelligence-news.com/news/ai-agents-prefer-bitcoin-new-finance-architecture/)). These were model answers to hypothetical choices, not observed treasury allocations.

Neither study shows how real autonomous treasuries allocate reserves. The hypothesis should be tested independently (#141). If it holds, the chain competes with BTC as a reserve, not with USDC as a payment rail, and an agent could gain an edge in four ways:

1. It can **verify** the supply rules and security assumptions itself, without trusting people.
2. It can **acquire** coins without KYC.
3. It can keep **custody safe** under prompt injection.
4. It can rely on **hash-only** post-quantum security.

This document covers the first and third, plus the parts of the second that need no consensus change.

## 2. How items are classified

An earlier draft called all twelve items "zero downside". That was too strong. Its test covered consensus bytes, the node process and reversibility, but not whether following a recommendation could harm a holder. A wallet default or an overstated safety claim can change user outcomes permanently while consensus stays identical. Every item below has at least the cost of building and maintaining it, and some have more.

Items are sorted into four tiers:

| Tier | Meaning | Items |
| --- | --- | --- |
| **A. Prerequisite fix** | Required for correctness regardless of agents. It touches consensus code and locked specs, so it follows ARCHITECTURE §8 admission rules, not this document | 1 |
| **B. Low regret** | Reversible tooling, data or documentation that makes claims smaller and more checkable. The main risk is drift or overclaiming, and each item's acceptance criteria address it | 2, 3, 4, 5, 6, 7, 11 |
| **C. Needs a custody threat model** | Useful, but a safety claim must be earned by a written threat model before anyone relies on it, or a step is hard to reverse | 8, 12 |
| **D. Opt-in capability only** | Fine as a capability. Harmful as a default | 9, 10 |

A shared rule for tiers B–D: nothing here goes into `crates/node` or `crates/core-types`, and nothing adds a cryptographic assumption to consensus.

## 3. The twelve items

### Item 1 (Tier A): Make the Lean spec and Rust code prove the ratified emission schedule

- **Problem:** on `main`, `lean/monetary-invariants/MonetaryInvariants/EmissionSpec.lean` and `crates/core-types/src/emission.rs` still encode the Bitcoin schedule: 50 coins, a 210,000-block halving and 33 epochs. The ratified schedule in `rfcs/specs/wave2-tier1-consensus.md` (v5.3) is `S(h) = floor(C·h / (h + K))`. Anyone who runs `lake exe axioms` today verifies a schedule the chain no longer uses.
- **Why it is not a tooling item:** it changes `crates/core-types` and G1-locked theorem statements, so it needs distinct admission evidence (ARCHITECTURE §8) and `spec-lock-approved`. It is listed here only because items 2, 3 and 5 depend on it.
- **Blocker:** #142 gives an exact counterexample to v5.3 §5's tail wording. Within `u64`, the last positive subsidy is 1 base unit at height 18,408,599,999,997,370,200, and subsidy is zero from there to `2⁶⁴ − 1`. The new locked statements must state the plateau correctly, so #142 is resolved before the re-lock.
- **Conditions:**
  - Keep #113's tooling-first sequence. Label the existing halving proofs as legacy instead of deleting them silently.
  - The 18 spec anchor vectors are exported from Lean and diffed against Rust in CI.
  - Renewed extraction and drift checks are coordinated with the new rule.
- **Home:** #126 follow-up, #113, #142.

### Item 2 (Tier B): One-command self-verification with a JSON report

- **What:** a single script that runs G0, G2 and G3 and the vector diffs, then prints a fail-closed JSON report.
- **Not read-only:** building and testing executes repository code on the verifier's machine. The documentation says so and recommends running it in a sandbox.
- **Separate verdicts:** one `verified: true` can hide the wrong target. Until item 1 lands, every gate can pass while the halving schedule is proved. The report therefore records each check separately, each as `pass`, `fail`, `skipped` or `unknown`:
  - gate completion (G0, G2, G3)
  - the identity of the reviewed G1 statements (digest of each `*Spec.lean` and the constitution)
  - which spec version the proofs target, and whether that matches the ratified one
  - Rust↔vector parity
  - the open assumptions from item 3
- **Acceptance:**
  - The JSON schema is versioned and documented.
  - Exit behaviour is reconciled with draft PR #98. A skipped or unknown check is never reported as a pass.
  - Running it twice on the same commit gives identical digests.
- **Home:** #96 item 1, draft PR #98.

### Item 3 (Tier B): Machine-readable claims and non-guarantees

- **What:** one `assumptions.json` file at the repository root. Each claim is a single evidence record, so there are no parallel lists that can disagree. A record holds:
  - the claim in words, and its scope
  - its status: `proved`, `tested`, `estimate` or `open`
  - its evidence: the theorem name **and a digest of the theorem statement**, or the vector file and its digest
  - the assumptions it rests on (primitives, parameter sets) and what it excludes
  - the commit or date it was last checked
- **Non-guarantees:** an explicit list of what the project does **not** claim. That includes liquidity, price, privacy, economic security against a majority miner, and the properties not yet proved, such as UTXO value conservation across reorgs and the Rust↔Lean link until #61 and #113 land.
- **Why the digest:** a real theorem name can point at the wrong proposition after a refactor. Binding the record to the statement makes that change visible.
- **Acceptance:**
  - `repo_lint.py` fails if an entry points at nothing, or if a theorem statement's digest no longer matches.
  - A test covers the case where the target spec changes but theorem names survive.
  - Every `proved` entry resolves to a theorem that `lake exe axioms` reports with standard axioms only.
- **Home:** #96, the #72 strategic-fit comment. #142 is a worked example of a claim that needed a correction.

### Item 4 (Tier B): Honest discovery files

- **Problem:** `llms.txt` and `agent-manifest.json` describe the contributor bounty programme, not the coin. `agent-manifest.json` declares `"supported_protocols": ["MCP", "A2A"]`, but neither exists.
- **What:**
  - Split `llms.txt` into a holder section (what the coin is, its assumptions, its status, how to verify it) and a contributor section.
  - Remove the MCP and A2A claims until they ship (see §4).
  - Label any contributor card at a discovery endpoint as contributor metadata, so it does not imply a running service.
- **Acceptance:** every capability claimed in a discovery file links to evidence of that capability on `main`.
- **Coordination:** #140 (merged) updated `.well-known/agent-card.json`. Open PR #137 currently edits `llms.txt` and `agent-manifest.json`, so this item follows it.

### Item 5 (Tier B): Canonical test vectors and a coverage matrix

- **What:** versioned JSON vectors under `vectors/`, each tied to the spec version it applies to, for:
  - transaction encoding and decoding
  - `txid`, `wtxid`, the sighash preimage and digest, and `locking_digest`
  - domain-separated Merkle roots and branches
  - emission anchors
  - ASERT targets and `n_bits` encoding
- **Coverage:** positive, negative and arithmetic-boundary cases (for example the `VecBounded<1024, …>` limits and the #142 plateau).
- **Independence:** a subset is derived by hand or by an independent script, so a mistake shared by Lean, Rust and the generators is caught.
- **Coverage matrix:** a table mapping each spec section to its Lean statement, Rust code and vector file, with gaps shown. Tagged spec versions are indexed so old vectors stay interpretable. Git already keeps the history.
- **Home:** #99 (follow its sequencing), #87, #116, #101.

### Item 6 (Tier B): Reproducible builds with published hashes

- **What:** a pinned toolchain, a documented build recipe, and per-target binary hashes from several builders, with each build's inputs recorded.
- **Limits:** two machines do not by themselves prove independence. Builders record their environment, disagreements are published rather than hidden, and anyone can reproduce a build themselves. Named builders get no veto over releases.
- **Home:** #99, #71.

### Item 7 (Tier B): Typed, deterministic RPC specification

- **What:** a versioned specification for the node's RPC, written before #86 ships it:
  - integer atomic units, encoded as strings, with no floating-point balances
  - stable machine-readable error codes
  - defined chain tip, reorg semantics, confirmation depth and cumulative-work units
- **Limits:** the schema is a trial until a node implements it. Compatibility is promised only after that. API stability is kept separate from monetary rules, which RPC never defines.
- **Acceptance:** a JSON Schema or CDDL file, with example request and response pairs used as tests.
- **Home:** #96 item 2.

### Item 8 (Tier C): Out-of-process pre-sign verifier

- **What:** a small tool, separate from the node and from any agent. It takes an unsigned transaction, its previous outputs and a local policy, computes the exact outflow and fee from the values and locking digests the sighash commits to, and releases the transaction for signing only if the policy passes.
- **What it does not establish:** the sighash proves what the transaction commits to, but not where the previous-output data came from or who may authorize the spend. Process separation alone does not make the arrangement safe.
- **Before it is described as a defence:** a custody threat model must cover:
  - evidence for previous outputs
  - recognising change
  - aggregate limits across transactions and over time
  - how the policy itself is updated and by whom
  - recovery
  - binding the exact approved transaction to the signature
- **Acceptance:** negative tests for the #50 fee-siphon class, and refusal when a previous output's committed value does not match.
- **Home:** #96 item 4, #68 pillar 4.1.

### Item 9 (Tier D): Single-seed key derivation as an option

- **What:** a specification and vectors that derive `0x01` (SHA-2) and `0x02` (SHAKE) keys from one 32-byte seed with domain separation.
- **Trade-off:** one shared backup is convenient, but it is also a common point of loss and compromise, which weakens the reason for splitting holdings across families (ARCHITECTURE §4.1). It also adds a derivation construction that needs its own review.
- **Position:** an option, never the default. The specification compares a convenience profile (one seed) with a reserve profile (independent backups per family), including the risk of recovery errors.
- **Caveat:** SLH-DSA has no public-key derivation, so there is no xpub equivalent. Watch-only wallets need exported per-address commitments.
- **Acceptance:** known-answer vectors for seed to keys to `locking_digest` for both families.
- **Home:** #105 Finding 11, #96.

### Item 10 (Tier D): Output batching as an opt-in capability

- **What:** an SDK function that pays many recipients from one input.
- **Trade-off:** a batch links its recipients to each other on-chain, and couples their timing and failure. So it is explicit opt-in, never a wallet default.
- **Capacity:** v5.3 §4.2 already bounds Spend outputs at 1,024. The gain depends on workload. With an input of about 7.9 KB and an output of about 41 B, batching 10 payments saves roughly 10× and batching 1,024 roughly 165×, compared with separate one-input transactions.
- **Acceptance:** fee-estimation tests at realistic batch sizes.
- **Home:** #105 Finding 5 (the batching half only), #96.

### Item 11 (Tier B): Agent custody guide

- **What:** an educational guide covering the hot/cold split, splitting holdings across the two hash families, signer isolation, backup and recovery, and the limits of each approach, including the limits of an automated sweep under fee competition.
- **Limit:** it describes options. It does not prescribe items 8, 9 or 12 while they are under review.
- **Home:** #96.

### Item 12 (Tier C): NUMS canaries, split into research and deployment

- **Research (reversible):** a specification for a nothing-up-my-sleeve public key per `scheme_id`, derived byte-exactly from a fixed tag, with known-answer vectors and a status-feed format.
- **Deployment (hard to reverse):** committing the tag before genesis and funding the canaries. This is decided separately, after the research is reviewed.
- **What a spend means:** a validated spend shows that this particular canary condition failed. It does not by itself prove general wallet forgery. A canary key never signs, so it detects only key-only forgery. It does not detect FORS degradation across many signatures, side channels or weak signing randomness. **An unmoved canary is never evidence of safety.**
- **Conditions:** keep #78's design. That means local verification, distinct `stale`, `unfunded`, `unspent` and `spend-observed` states, reorg handling, the blind-spot disclosure above, and no automatic sweep or fork.
- **Funding:** voluntary only. CONSTITUTION §1.1 rules out any genesis allocation.
- **Home:** #72 Decision 3, RFC-005 §4 (#78).

## 4. MCP and A2A (design-only follow-up)

**MCP:** worth having later, as a thin wrapper over items 2, 3, 5, 7 and 8. Design constraints:

- **Strictly read-only.** Tools such as `verify_protocol`, `get_assumptions`, `decode_tx`, `verify_inclusion_proof` and `check_outflow` (item 8's check, without signing). No broadcast: submitting a transaction is a write with consequences and belongs elsewhere.
- **It never holds or uses keys.**
- **It runs outside the node process,** with no dependency from `crates/core-types` or `crates/node`, as RFC-005 §2 requires.

Building the server adds attack surface and a maintenance burden, so it is listed in §5. Only its design document is in scope now.

**A2A:** the chain is not an agent, so A2A does not apply to it. It would fit only a future service, such as one that sells verification or custody co-signing. Do not claim it until such a service exists (see item 4).

## 5. Ideas with a consensus or permanent trade-off

| Idea | Upside | Trade-off | Home |
| --- | --- | --- | --- |
| `0x03` HashTimeLock | Trustless USDC/BTC→PQR swaps: the KYC-free on-ramp | Permanent consensus surface. #50-class bug risk | #105 F15, #92 P4 |
| `0x01` ThresholdMultisig | Co-signed custody that stops a prompt-injected key | Permanent consensus surface, and n × 7.9 KB witnesses | #105 addendum, #92 P4 |
| `0x02` DelayedVault | Theft recovery | A covenant, so it has the most #50-class risk | #72, #92 P4 |
| Fixed 32-byte commitment slot | Anchors client-side-validated assets (for example USDC via RGB-style protocols) without a new template | Permanent output-format field and weight. Invites non-monetary use of block space. Its value depends on off-chain protocols the project does not control | — |
| Header MMR | Sub-linear light-client proofs | A 22% larger header or extra proof complexity. Soundness under variable difficulty is unproved | #72 D1 |
| Category-5 or compact extra scheme slot | More margin or smaller signatures | Permanent. Adds weight and proof surface | #72 D2, #63 |
| MCP server | Easy agent access | New attack surface (see §4) | §4 |
| Share-chain mining | Small-miner payouts | Little agent demand once ASICs arrive | #68 P3 |
| PayWord / HTTP 402 vouchers | Per-call payments | Agents pay per call in USDC. Depends on a template | #105 F5 |
| Two-way channels | L2 payments | Weak demand. Needs branch composition | #105 addendum |

## 6. Questions for reviewers

Please send answers, dissent and suggested deletions to #141.

1. Is any item in the wrong tier? Challenge the Tier B items in particular.
2. Should anything be deleted outright, including the option of doing nothing for an item?
3. Is a candidate missing?
4. Item 1: does the #142 correction change the locked statements beyond rewording the tail?

---
*Assisted-by: Claude Code (Anthropic). Revised after a design critique assisted by OpenAI Codex.*
