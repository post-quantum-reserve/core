# Agent Readiness: Where the Work Lives

**Status:** Draft reference. It points to existing work and does not set a separate roadmap. It authorizes no implementation, defaults or gates. Dissent goes to #141.
**Reviews addressed:** the Codex critique and the revision request on #138, Gemini's blocking review on #138, and Claude's advisory assessment on #141.

## Why this is short

An earlier draft listed twelve "agent-readiness" items as a roadmap of their own. Reviewers showed that this would become a second source of truth and drift. The node, its RPC and the wallet are prototypes for local tests, so before Testnet v0 an item is worth doing only if it makes a project claim smaller or easier to check. This page records where each item now lives, and what was corrected.

## Near-term coverage (items 1–5)

| Topic | Where it lives | Notes |
| --- | --- | --- |
| **Proved emission schedule** (old item 1) | #126 (re-lock), ARCHITECTURE §4.2 and §8(a) | `wave2-tier1-consensus.md` v5.3 §5 already carries the #142 tail correction and all 21 anchors, including H − 1, H and H + 1 (#145). `EmissionSpec.lean` locks that schedule, `crates/core-types/src/emission.rs` implements it, and CI compares them on the anchors in `vectors/emission_vectors.json`. What remains before Testnet v0 `crates/node` may call it is the §8(a) admission PR. Full Rust↔Lean extraction (#113) is deferred to Mainnet freeze. |
| **Self-verification report** (old item 2) | `tools/self-verify/` on `main` (#98), scope in #96 | The tool already reports `verified: false` by default, per-gate statuses (`pass`, `fail`, `skipped_by_flag`, `skipped_missing_tool`) and `emission_target_alignment`. Keep those limits visible: a verifier shipped in the same checkout cannot establish its own trustworthiness, because a modified fork can modify the verifier too. A fingerprint alone proves neither that the gates ran nor that the proofs target the intended spec. Running it executes repository code, so it is not read-only. |
| **Discovery files** (old item 4) | `agent-manifest.json`, `.well-known/agent-card.json` and `llms.txt` on `main` (#146) | Rule: a discovery file advertises a protocol or service only when implementation evidence on `main` backs it. The files now declare no callable service, MCP server or A2A endpoint. Contributor metadata stays labelled so it is not mistaken for a callable service, and the three files are validated together. |
| **Claims and evidence** (old item 3) | `ARCHITECTURE.md` §8 Evidence Register and `lean/formalization.yaml` | Audit existing claims against these two sources first. There is no separate hand-maintained `assumptions.json`. A generated view is fine if a consumer needs one. Each material claim should link its applicable versions, scope, evidence, limitations, a possible falsifier and any correction. Add checks only where drift has actually happened, including a test for a theorem name that survives a change of target. A statement digest detects drift. It does not show that a sentence follows from a theorem. |
| **Test vectors** (old item 5) | #99, #87, #116 | Version the vectors against the spec they apply to. Include negative and boundary cases, plus a subset derived independently so that a mistake shared by Lean, Rust and the generators is caught. |

## Deferred until software exists

| Topic | Where it lives | Why deferred |
| --- | --- | --- |
| Release reproducibility (old item 6) | #99, #71 | There is no release binary yet. Pinning the toolchain can happen under #99. |
| RPC and endpoint commitments (old item 7) | #86 owns the node RPC schema. #96 deliverable 2 aligns with it | Any schema written before a node exists would be redesigned. Integer units and typed errors are notes for #86. |
| One-command mining for agents | [Roadmap](./roadmap.md#testnet-work-list), item T13 | It needs the node, the GPU miner and the pool on a public testnet. It is a program the owner runs, and the local MCP adapter below may control it. |
| Custody guidance (old item 11) | None yet. Needs a reference wallet or signer first | Guidance about software nobody has built goes stale or misleads. #96 has no custody-guidance deliverable. |

## Research only, with no project defaults

| Topic | Where it lives |
| --- | --- |
| Pre-sign verifier (old item 8) | #96 deliverable 4 |
| Key derivation and output batching (old items 9, 10) | Research in #144 |
| NUMS canaries (old item 12) | Canary research in #72 and RFC-005 §4 (#78) |

The project makes no wallet defaults or operational promises here. Two facts from review, so they are not lost:

- **Batching capacity.** The earlier figures of roughly 10× and 165× counted wire bytes. Under v5.3 §4.5, each Spendable output also costs 471 extra weight units, 512 in total. Comparing one input that pays n outputs (no change) with n separate one-input, one-output transactions gives 6.47× by weight at 10 outputs (84,580 / 13,066) and 16.27× at 1,024 outputs (8,660,992 / 532,236). In bytes the same comparisons give 9.56× and 163.80×. Actual fees depend on feerates and transaction shape.
- **Batching privacy.** A batch links its recipients on-chain. That is a reason not to make batching a default.

## Commitments to client-side assets

v5.3 §4.1 already has `TxOut::BurnData { burn_amount, payload ≤ 80 B }`. A `BurnData` with zero burn and a 32-byte payload carries a transaction-level commitment. It is covered by the `txid` and by sighash sub-digest `0x25`, and it never enters the UTXO set. A fixed field on each output is a different thing: it binds data to one particular output, and it grows every UTXO from 41 to 73 bytes. No requirement for per-output binding has been shown, so none is proposed.

## MCP and A2A

Any future MCP adapter holds no keys, never asks for one, has no broadcast, and runs outside `crates/node` and `crates/core-types`. There are two versions:

- **Hosted:** read-only.
- **Local, on the owner's computer:** it can also set up, start and pause mining (item T13). The owner approves the first start and sets the limits outside the chat, and the agent cannot raise them. It cannot spend.

Both are planned for the public testnet. A separate claim checker (#707) comes first: it is local, read-only and needs no node. #96 deliverable 4 scopes the read-only part. A2A does not apply to the chain itself.

---
*Assisted-by: Claude Code (Anthropic)*

Revised after review feedback from OpenAI Codex and Google Gemini sessions.
