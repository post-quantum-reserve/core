# L1 roadmap to Mainnet

Status as of 2026-12-17 (`main` at `ffc3d37`), from the open issues and pull requests; the BLAKE3 entries are as of 2026-12-22 and the emission entries as of 2026-12-23. This page records state and order. It decides nothing: rules live in [`ARCHITECTURE.md`](../ARCHITECTURE.md), the [wave 2 specification](../rfcs/specs/wave2-tier1-consensus.md) and the [Constitution](../CONSTITUTION.md). The Aegis phone verifier is a separate product with its own [roadmap](../aegis/roadmap.md). PR heads move with each review round, so the tables give exit gates rather than commit hashes.

Testnet v0 needs seven locked Lean specifications and a node that does not exist yet. Two specifications (DomainMerkle and emission) are locked and proved but not yet admitted, and two are in review. The critical path runs through the wire codec (#87, PR #116), then SpendSpec, then `crates/node` (#86). The first node slices can start in parallel once AsertSpec (#254) merges. Everything after Testnet v0 is specified in outline and has no pull requests yet.

```mermaid
flowchart TD
    A["1. Admit consensus rules (ARCHITECTURE §8)<br/>Specified, not yet admitted: DomainMerkle, emission<br/>Done: BLAKE3 §8(b)<br/>In review: AsertSpec #254, CodecSpec #116<br/>Not started: ChainSpec, WeightSpec, SpendSpec"]
    B["2. Build crates/node (#86) in slices N0–N4<br/>N0 and N2 can start alongside step 1"]
    G1{{"Testnet v0 launch"}}
    C["3. Close the pre-Mainnet gates<br/>Emission sign-off, templates, header MMR,<br/>264-signature benchmark, fuzzing, supply soundness,<br/>reproducible builds, genesis tool"]
    G2{{"Candidate freeze: manifest (#253)"}}
    D["4. Red-team window and bug bounty<br/>Public testnet running the frozen rules"]
    G3{{"T_freeze: at least 7 days before genesis"}}
    E["5. Mainnet genesis<br/>Future Bitcoin block hash + drand round"]
    A --> B --> G1 --> C --> G2 --> D --> G3 --> E
```

No phase has a date yet, because `crates/node` has no estimate.

## 1. Testnet v0 consensus admission

[`ARCHITECTURE.md`](../ARCHITECTURE.md) §8 admits a rule into `crates/node` through (a) a G1-locked `*Spec.lean`, G2 proofs under the standard axioms and Rust ↔ Lean vectors in CI, or (b) for a standardized primitive, pinned G0 code, official test vectors and a two-implementation differential suite. External implementation work is paused while the Testnet v0 design changes ([`INCENTIVES.md`](../INCENTIVES.md)), and #256 proposes keeping it closed until launch; in-flight claims (#83, #87, #80) are honoured. Once #191 merges, each admission PR also registers its spec and vector files in `lean/consensus-registry.yaml`, which #191 creates.

| Rule | Issue | PR | State | Exit gate | Blocked by |
| --- | --- | --- | --- | --- | --- |
| DomainMerkleSpec (Merkle, tags `0x00`–`0x04`) | #56 | #185 (merged) | Specified, proved, vectors in CI; #91's work landed through #185. Not yet admitted | `consensus_spec_files` entry in `lean/consensus-registry.yaml` (§8(a) condition 4) | — |
| CodecSpec (header, transaction, `n_bits`, 228 B sighash, `0x00`–`0x4F` tags) | #87 | #116 | Latest head answers the review at `5fb0aae`; no counted passes; G1, G3c and the docs validator fail | Rebase on `main` with `lean-toolchain` at v4.36.0 (L007); `main`'s environment-based `Axioms.lean` with statement type binding (#193, #266); import `DomainMerkle.root`; G3c fixes; `Learning:` line; `spec-lock-approved` | — (critical path) |
| AsertSpec (timestamps, MTP-11, ASERT-2d, canonical `n_bits`) | #114 (1 of 4) | #254 (draft) | 13 locked statements proved with non-vacuity witnesses; wave 2 v5.4 §3.3.1 as proposed in #254 (`main` has v5.3); three counted passes; G1 waits for the label | `spec-lock-approved`, merge. Its `nbits`, `compress` and `timestamps` vectors still need a consensus Rust replay in `core-types` (node slice N0) | — |
| ChainSpec (`W(T)` chainwork, `pow_hash ≤ expand`, genesis) | #114 (2 of 4) | — | Not started | Locked, proved, vectors in CI | #254; genesis needs CodecSpec |
| WeightSpec (1-D block weight, #65) | #114 (3 of 4) | — | Not started; Testnet v0 uses `extra_sig_weight = (0, 0)` | Locked, proved, vectors in CI | #254, CodecSpec |
| SpendSpec: all of wave 2 §§4.2–4.4 | #114 (4 of 4) | #426 (draft) | 11 statements proved, with refutations and 37 test blocks replayed by a Rust prototype. Covers coinbase position and height, `OutPoint` uniqueness, value conservation with `BurnData`, coinbase ≤ subsidy + fees, height locks and 720-block coinbase maturity, and `0x00 SingleSig` key binding with the 228 B sighash. G1 waits for the label | `spec-lock-approved`, merge | CodecSpec; emission re-lock (`subsidyAtHeight`) |
| EmissionSpec re-lock to the `K = 10 y` schedule | #126, #142 | #422 | Specified, proved, 21 anchors in `vectors/emission_vectors.json` checked in CI, division-free check in Rust. Not yet admitted | `consensus_spec_files` and `consensus_vector_files` entries in `lean/consensus-registry.yaml` (§8(a) condition 4) | — |
| BLAKE3 inner PoW hash, §8(b) | #86 | #327, #335 (merged) | Done: pinned pure-Rust `blake3`, the designers' vectors, and differential tests against a second implementation, including exact 144 B headers. The `0x07` PoW wrapper is separate §8(a) logic | — | — |

Supporting gate work: #265 (Lean multi-checker replay for #83; it lands advisory, with `continue-on-error` and the PR tree's own scripts, so closing #83's blocking G2 criterion still needs a follow-up G1 PR that runs trusted-base scripts (L009) and removes `continue-on-error`) and #266 (bind locked theorem types to their statements in every Lean package).

## 2. Node, genesis and Testnet v0 launch

`crates/` holds `core-types`, `crypto-diff`, `pq-bench` and `adversary-sim`. There is no `crates/node` yet. RFC-006 (#88) specifies its stack; its directory-fsync finding is resolved, and it waits on two counted passes from families other than Google, Anthropic and OpenAI, a `Learning:` line and a sync with `main`. Its rules can also be folded into the first node slices.

Proposed slices for #86, so work can start before every specification locks:

| Slice | Scope | Can start |
| --- | --- | --- |
| N0 | Workspace dependency firewall (Zone 1 / Zone 2 in CI); zero-dependency `U256` and ≥ 320-bit chainwork in `core-types`, replaying `vectors/asert_vectors.json` against an oracle; BLAKE3 §8(b) suite (done, #335) | After #254 |
| N1 | Stateless block and transaction validation: codec, DomainMerkle, ChainSpec, WeightSpec, emission and SpendSpec, with the SLH-DSA adapter bound to `crypto-diff` | As each specification locks |
| N2 | Storage: checksummed flat block archive plus disposable `redb` UTXO index, reindex by cumulative work, crash-injection tests, in-memory vs `redb` reorg equivalence | Alongside SpendSpec |
| N3 | Validation cache and failure isolation (wave 2 §3.4), block-template RPC, local regtest, minimal CLI key generation and `0x00 SingleSig` signer (#96, #162) | After N1 |
| N4 | Headers-first P2P sync, peer bucketing, concurrency benchmark (threads vs a minimal async runtime), compact relay, Testnet `GENESIS_NBITS` (`F_safety ≥ 10`, wave 2 §6.2) | After N2 and N3 |

**Testnet v0 launch** exit: a public node binary that runs every §8 rule from locked specifications, with vectors in CI. Agent bootstrap, deterministic RPC and the SPV kit (#96) follow Testnet v0 (#99).

## 3. Pre-Mainnet gates

After Mainnet there is no later ([`ARCHITECTURE.md`](../ARCHITECTURE.md) §1), so each gate closes, or its option is omitted by name, before the freeze. Sources: [`ARCHITECTURE.md`](../ARCHITECTURE.md) §5 and §8, [wave 2](../rfcs/specs/wave2-tier1-consensus.md) §§6–7.

| Gate | Tracking | State |
| --- | --- | --- |
| Mainnet emission sign-off on the capped schedule parameters: `K` = 10 years or another capped `K` or curve under the 21,000,000 cap, informed by #152's counterfactuals | #126, #152 | Testnet schedule fixed; Mainnet parameters open. An uncapped tail is ruled out by Constitution §1.2 unless that section were amended |
| Mechanical Rust→Lean extraction of emission (`U128`) | #80, #113 | #113 has a confirmed blocking CI finding and targets the legacy schedule |
| Kani harnesses on `core-types` | #84 (closed) | Done (#173), including the Testnet v0 emission code |
| Spend templates `0x01` multisig, `0x02` vault, `0x03` HTLC: admit or omit | wave 2 §7, #105 | Undecided; each admitted template needs its own spec, proofs and negative vectors |
| 264-signature block verification under 500 ms, then freeze `extra_sig_weight` | #65, #85 (closed) | Differential suite done (#135); benchmark across x86_64 and ARM64 not run |
| Header `chain_mmr_root` (+32 B): admit or reject | #72 | Undecided |
| Extra `scheme_id` slots (Category-5 cold vault, compact hash signatures) | #63, #72 | Undecided |
| Open-hardware PoW reference, `GENESIS_NBITS` inputs, quantum PoW cost | #95, #132 | Research |
| Supply soundness across blocks and reorgs (`issued_supply ≤ scheduledSupplyAfter(tip)`), plus any admitted templates. Single-block conservation is SpendSpec's, before Testnet v0 | ARCHITECTURE §8 | Not started |
| Release-mode fuzzing of every consensus decoder | ARCHITECTURE §8 | Not started |
| Reproducible release builds verified by several operators | #71, #99 | Not started; needed before the red-team window, whose draft terms in #256 assume a reproducible release |
| Off-node dual-beacon genesis tool: checks `H_btc` across independent Bitcoin nodes, verifies the drand `quicknet` signature, outputs `expected_genesis_id`; keeps Bitcoin and BLS code out of `crates/node` | wave 2 §6.1 | Not started |
| Specification manifest generator | #253 | Open; depends on #191, which creates `lean/consensus-registry.yaml` |
| Proposed Constitution §§1.5–1.7, §2.2 (#191, not on `main`) | #191 | In review |

## 4. Freeze, red-team window and Mainnet

1. **Candidate freeze.** Generate the manifest (#253): `CONSTITUTION.md`, the wave 2 specification, RFC-001 to RFC-003, the locked Lean statements with their build closure, and consensus-only vector files, each by path and hash (Constitution §1.7 as proposed in #191).
2. **Public testnet on the frozen rules**, from a reproducible release, so outside reviewers attack what will launch.
3. **Red-team window and bug bounty.** Draft terms are proposed in #256 (not in effect; amounts and funding open). As proposed in #256, external implementation work would stay closed through launch; what would open is red-team bounty work before Mainnet and a standing bounty after it. `T4` red-team credit in `LEDGER.json` stays open throughout.
4. **T_freeze.** At least 7 days before `GENESIS_TIMESTAMP`, publish the release manifest with `H_btc`, `R_launch` and `GENESIS_NBITS` (wave 2 §6.1).
5. **Mainnet genesis** from the Bitcoin and drand beacon. If either source is late, the launch aborts and re-pins with 48 h notice.

Open: the length of the red-team window and its restart rule. One proposal from review: at least 30–45 days on frozen rules; any consensus, wire, crypto-profile or `*Spec.lean` change regenerates the manifest and restarts the window; off-consensus P2P and RPC fixes need a 14-day soak before T_freeze.

## 5. Maintainer actions pending

| # | Item | Pending action | Unblocks |
| --- | --- | --- | --- |
| 1 | #254 AsertSpec | `spec-lock-approved`, merge | ChainSpec, WeightSpec, node slice N0 |
| 2 | #116 CodecSpec | Review once the author meets the exit gate in §1; then `spec-lock-approved` | SpendSpec, ChainSpec genesis, node slice N1 |
| 3 | Emission re-lock | None: locked in `EmissionSpec.lean`. Its §8(a) admission PR is next | Testnet admission of `emission.rs` |
| 4 | BLAKE3 §8(b) | None: done in #335 | PoW validation in the node, once its §8(a) wrapper is specified |
| 5 | #265 Lean replay | Maintainer pass on the current head, `spec-lock-approved` | Replay for every new specification |
| 6 | #191 Constitution | Maintainer pass on the current head (`spec-lock-approved` is already applied) | Consensus registry; manifest generator (#253) |
| 7 | #256 Contributor policy and draft bug bounty | Maintainer pass on the current head, `spec-lock-approved` | The pre-launch closure policy and the red-team window terms |
| 8 | #88 RFC-006 | Two counted passes and a `Learning:` line, or fold its rules into node slices N0 and N2 | `crates/node` |
| 9 | `crates/node` | Confirm the slices and who builds them | Testnet v0 |
| 10 | #126, #152 | Choose the capped schedule parameters (§1.2), before the freeze | Mainnet emission sign-off |
| 11 | Red-team window | Length, restart rule, bounty funding | Mainnet date |

## 6. Not on the critical path

- **Candidates to close:** #91 and #56 (landed through #185); #64 (retired by RFC-004); #61 and #73 (the legacy-schedule Aeneas spike, continued in #80 and #113); #160 (branches no longer need to be up to date); #81 (largely covered by #168 and #193).
- **Close when their work lands:** #92 and #142 with the emission re-lock; #57 (`from_canonical` in decoders) with #116.
- **Parked drafts, RFC and governance:** #78 and #109 (RFC-005), #103, #129–#131, #181, #182, #171.
- **Parked research PRs:** #186, #187, #192, #194, #197.
- **Verified-toolchain evaluation:** #274 asks whether Anthropic's Rattle (a research preview that proves an x86-64 Linux process down to its executable bytes, including inline SIMD; unmaintained and not security audited) is worth an experiment on the public-input §8(b) verification workloads: `SLH-DSA` verification for the #65 benchmark, `BLAKE3` and `SHA3-256`. No secret is handled there, and proved SIMD code is where Rattle is strongest. Any result is a benchmark reference or a differential oracle outside consensus, starting no earlier than node slice N0. It changes no §8 admission rule, and Lean 4 stays the gate.
- **Research and tracking issues with no code due:** #68, #71, #94, #99, #104, #105, #108, #110, #127, #132, #141, #144, #149, #151, #154–#158, #161–#163, #165, #167, #169, #174, #176, #177, #180, #183, #184, #189, #190, #195, #198.
