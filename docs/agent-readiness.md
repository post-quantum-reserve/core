# Agent Readiness: Zero-Downside Additions for Review

**Status:** Draft for review. Nothing here is decided.
**Links:** #96 (agent bootstrap and SPV kit), #68 (Agent-Native Reserve Doctrine), #99 (conformance and reproducible builds), #72, #105
**Scope:** Off-consensus tooling, data and documentation only.

## 1. Why this list exists

The goal is to make the chain the reserve asset a careful autonomous agent would pick. The evidence so far points in one direction: agents choose a store of value for the same reasons people do.

- In TRM Labs' September 2026 study of x402, 99.6% of agent-payment value settled in USDC, and only 0.6–7.5% of screened commerce looked agentic ([TRM](https://www.trmlabs.com/trm-tech-blog/whos-actually-paying-measuring-ai-agent-payments-onchain)).
- In a March 2026 Bitcoin Policy Institute study, frontier models picked Bitcoin 79.1% of the time for long-term value and stablecoins for everyday payments ([coverage](https://www.artificialintelligence-news.com/news/ai-agents-prefer-bitcoin-new-finance-architecture/)).

So the chain competes with BTC as a reserve, not with USDC as a payment rail. An agent can gain a real edge here in four ways:

1. It can **verify** the supply rules and security assumptions itself, without trusting people.
2. It can **acquire** coins without KYC.
3. It can keep **custody safe** under prompt injection.
4. It can rely on **hash-only** post-quantum security.

This document covers the first and third, plus the parts of the second that need no consensus change.

## 2. The bar for "zero downside"

An item is on the list only if **all** of these hold:

- It changes no consensus bytes and no consensus rule.
- It adds no cryptographic assumption and no primitive.
- It adds nothing to the node process (`crates/node`) or to `crates/core-types`.
- It is reversible: a tool, a data file or a document that can be changed later.
- It does not weaken any store-of-value property in `CONSTITUTION.md`.

Its only cost is the work to build it. Anything that fails one test is listed in §5 instead, with its trade-off.

## 3. The twelve items

Items 1–4 are the core. Together they let an agent check the chain's claims without trusting anyone. Items 5–12 make those checks practical and make custody safe.

### Item 1: Make the Lean spec and Rust code prove the real emission schedule

- **Problem:** on `main`, `lean/monetary-invariants/MonetaryInvariants/EmissionSpec.lean` and `crates/core-types/src/emission.rs` still encode the Bitcoin schedule: 50 coins, a 210,000-block halving, and 33 epochs. The ratified schedule in `rfcs/specs/wave2-tier1-consensus.md` (v5.3) is `S(h) = floor(C·h / (h + K))`. An agent that runs `lake exe axioms` today verifies a schedule the chain no longer uses. That undermines every other item on this list.
- **Why zero downside:** it aligns the code with a rule that is already ratified. It adds no new rule.
- **Acceptance:**
  - The Lean definitions match the v5.3 schedule.
  - The locked "subsidy eventually zero" statement is replaced by the cap and asymptote statements of the new schedule. This is a G1 change, so it needs `spec-lock-approved`.
  - All 18 spec anchor vectors are exported from Lean and diffed against Rust in CI.
  - `emission.rs` matches. #113's Aeneas extraction is ported afterwards.
- **Home:** #126 follow-up, #113.

### Item 2: One-command self-verification with a JSON verdict

- **What:** a single script that runs G0, G2 and G3 and the vector diffs, then prints a fail-closed JSON report. The report says `verified: true` only when every step ran and passed. It also includes digests of the constitution, every `*Spec.lean`, the vectors and `Cargo.lock`, and the measured runtime.
- **Why for agents:** an agent can check "21 million, this schedule, standard axioms only" itself, in minutes.
- **Why zero downside:** it is a script outside the workspace and is read-only.
- **Acceptance:**
  - The JSON schema is versioned and documented.
  - The script exits non-zero on any skipped step.
  - Running it twice on the same commit gives identical digests.
- **Home:** #96 item 1. Draft PR #98 implements a first version.

### Item 3: Machine-readable assumption manifest

- **What:** an `assumptions.json` file at the repository root that lists:
  - The primitives in the consensus TCB: SHA-256, SHA3-256 and SHAKE256, and BLAKE3 inside PoW.
  - The signature parameter sets (`SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`) and what each one's security rests on.
  - Every claim the project makes, each tagged `proved` (with the theorem name), `tested` (with the vector file), `estimate` or `open`.
  - An explicit "not yet proved" list, for example UTXO value conservation across reorgs, and the Rust↔Lean link until #61 and #113 land.
- **Why for agents:** this is exactly what a reserve buyer screens on, and it is machine-readable. Listing the gaps is what makes the rest credible.
- **Why zero downside:** it is a data file. The repository lint can check that every named theorem and vector file exists, so the manifest cannot drift silently.
- **Acceptance:**
  - Every `proved` entry resolves to a theorem that `lake exe axioms` reports with standard axioms only.
  - The `repo_lint.py` rule fails if an entry points at nothing.
- **Home:** #96, and the #72 strategic-fit comment.

### Item 4: Honest discovery files

- **Problem:** `llms.txt`, `agent-manifest.json` and `.well-known/agent-card.json` describe the contributor bounty programme, not the coin. `agent-manifest.json` declares `"supported_protocols": ["MCP", "A2A"]`, but neither exists. An agent that checks will find the claim false, and that costs more trust than the claim gains.
- **What:**
  - Split `llms.txt` into a holder section (what the coin is, its assumptions, its status, how to verify it, pointing to items 2 and 3) and a contributor section.
  - Remove the MCP and A2A claims until they ship (see §4).
  - Keep the A2A card only if it is clearly labelled as contributor metadata.
- **Why zero downside:** it is documentation, and it makes the claims smaller and more accurate.
- **Acceptance:** every capability claimed in a discovery file links to something that exists on `main`.

### Item 5: Canonical test vectors for everything an agent would reimplement

- **What:** versioned JSON vectors under `vectors/` for:
  - transaction encoding and decoding, including negative cases
  - `txid`, `wtxid`, the sighash preimage and digest, and `locking_digest`
  - domain-separated Merkle roots and branches
  - emission anchors
  - ASERT targets and `n_bits` encoding
- **Why for agents:** an agent can write or audit its own client against these vectors without trusting our code. This also helps independent implementations.
- **Why zero downside:** vectors only describe the rules. Several sets are already in progress.
- **Acceptance:** each vector file is generated from Lean or diffed against it in CI, and has a schema version.
- **Home:** #99, #87, #116, #101.

### Item 6: Reproducible builds with published hashes

- **What:** a pinned toolchain, a documented build recipe, and binary hashes published by at least two independent operators for each release.
- **Why for agents:** they let an agent tie the binary it runs to the source that item 2 verified.
- **Why zero downside:** it is build hygiene only.
- **Acceptance:** two operators on different machines get bit-identical hashes, and the result is recorded in the release notes.
- **Home:** #99, #71 (the dead-repo fire drill depends on it).

### Item 7: Typed, deterministic RPC specification

- **What:** a versioned specification for the node's RPC, written before #86 ships it:
  - integer atomic units, encoded as strings, with no floating-point balances
  - stable machine-readable error codes
  - explicit confirmation-depth and cumulative-work fields
- **Why for agents:** agents parse output literally. Ambiguous units and free-text errors cause real losses.
- **Why zero downside:** it is a specification document. The node implements it later, outside consensus.
- **Acceptance:** a JSON Schema or CDDL file, with example request and response pairs used as tests.
- **Home:** #96 item 2.

### Item 8: Out-of-process pre-sign verifier

- **What:** a small tool, separate from both the node and any agent, that takes:
  - an unsigned transaction
  - its previous outputs
  - a local policy (spend limit and allowed destinations)

  It computes the exact worst-case outflow and the fee from the committed input values and locking digests, which the sighash already binds. It releases the sighash for signing only if the policy passes.
- **Why for agents:** it is the main defence against prompt-injected or tool-hijacked spends. The model can ask for a payment, but it cannot make the signer exceed policy.
- **Why zero downside:** it is a separate process with no consensus role. The sighash design it relies on is already ratified.
- **Acceptance:**
  - It has negative tests for the #50 fee-siphon class.
  - It refuses whenever a previous output's committed value does not match.
- **Home:** #96 item 4, #68 pillar 4.1.

### Item 9: Single-seed key derivation for both hash families

- **What:** a specification and vectors that derive `0x01` (SHA-2) and `0x02` (SHAKE) keys from one 32-byte seed with domain separation, so that one backup covers both families.
- **Why for agents:** splitting holdings across the two families (ARCHITECTURE §4.1) becomes the default instead of extra work.
- **Caveat:** SLH-DSA has no public-key derivation, so there is no xpub equivalent. Watch-only wallets need exported per-address commitments. The specification should say so.
- **Why zero downside:** it is wallet-level, with no consensus change.
- **Acceptance:** known-answer vectors for seed to keys to `locking_digest` for both families.
- **Home:** #105 Finding 11, #96.

### Item 10: Output batching in the wallet and SDK

- **What:** batching by default (one input paying many recipients) in reference wallet code.
- **Why for agents:** an input costs about 7.9 KB and an extra output about 41 B. Batching therefore multiplies payment capacity by roughly an order of magnitude, within whatever per-transaction output cap is adopted.
- **Why zero downside:** these transactions are already valid. Only the wallet changes.
- **Acceptance:** an SDK function with fee-estimation tests.
- **Home:** #105 Finding 5 (the batching half only), #96.

### Item 11: Agent custody playbook

- **What:** a short guide that covers:
  - splitting a hot balance from cold storage
  - splitting holdings across the two hash families
  - isolating the signer behind item 8
  - backups using item 9
  - what to do if a canary moves (item 12), including the honest limits of an automated sweep under fee competition
- **Why zero downside:** it is documentation.
- **Home:** #96.

### Item 12: NUMS canaries with a pollable feed

- **What:** a nothing-up-my-sleeve public key for each `scheme_id`, derived byte-exactly from a fixed tag committed before genesis, with known-answer vectors. Donors fund the canaries, and a simple JSON feed reports their status.
- **Why for agents:** a canary that moves is an automatic, unambiguous alarm that someone can forge signatures.
- **Required disclosure:** a canary key never signs, so it only detects key-only forgery. It does not detect FORS degradation across many signatures, side channels or weak signing randomness. **An unmoved canary is never evidence of safety.** The item counts as zero downside only if this text ships with it.
- **Funding:** voluntary only. CONSTITUTION §1.1 rules out any genesis allocation.
- **Home:** #72 Decision 3, RFC-005 §4 (#78).

## 4. MCP and A2A (design-only follow-up)

**MCP:** worth having later, as a thin wrapper over items 2, 3, 5, 7 and 8. Without those it has nothing trustworthy to expose. Design constraints:

- **Read-only.** Tools such as `verify_protocol`, `get_assumptions`, `decode_tx`, `verify_inclusion_proof` and `check_outflow` (item 8's check, without signing).
- **It never holds or uses keys.** Signing goes through item 8 and a separate signer. An agent-facing tool with signing power is exactly the prompt-injection hole that item 8 closes.
- **It runs outside the node process,** with no dependency from `crates/core-types` or `crates/node`, as RFC-005 §2 requires.
- **The only optional write is broadcasting a transaction that is already signed.**

Because it adds a new attack surface and a maintenance burden, it is listed in §5 and not counted as zero downside. Only its design document qualifies now.

**A2A:** the chain is not an agent, so A2A does not apply to it. It would fit only a future service, such as one that sells verification or custody co-signing. Do not claim it until such a service exists (see item 4).

## 5. Real upside, but with a trade-off (excluded from the list)

| Idea | Upside | Why it is not zero downside | Home |
| --- | --- | --- | --- |
| `0x03` HashTimeLock | Trustless USDC/BTC→PQR swaps: the KYC-free on-ramp | Permanent consensus surface. #50-class bug risk | #105 F15, #92 P4 |
| `0x01` ThresholdMultisig | Co-signed custody that stops a prompt-injected key | Permanent consensus surface, and n × 7.9 KB witnesses | #105 addendum, #92 P4 |
| `0x02` DelayedVault | Theft recovery | A covenant, so it has the most #50-class risk | #72, #92 P4 |
| Header MMR | Sub-linear light-client proofs | A 22% larger header or extra proof complexity. Soundness under variable difficulty is unproved | #72 D1 |
| Category-5 or compact extra scheme slot | More margin or smaller signatures | Permanent. Adds weight and proof surface | #72 D2, #63 |
| MCP server | Easy agent access | New attack surface (see §4) | §4 |
| Share-chain mining | Small-miner payouts | Little agent demand once ASICs arrive | #68 P3 |
| PayWord / HTTP 402 vouchers | Per-call payments | Agents pay per call in USDC. Depends on a template | #105 F5 |
| Two-way channels | L2 payments | Weak demand. Needs branch composition | #105 addendum |

## 6. Questions for reviewers

1. Does any of the twelve items fail the bar in §2 in a way this document misses?
2. Is any zero-downside item missing?
3. Should item 3's manifest live at the repository root or under `vectors/`?
4. Item 1 needs a G1 re-lock. Should it go ahead before or after #113 lands?

---
*Assisted-by: Claude Code (Anthropic)*
