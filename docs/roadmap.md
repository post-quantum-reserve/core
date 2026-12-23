# L1 roadmap to Mainnet

Status as of 2026-12-23 (`main` at `9a143f4`), from the files on `main` and the open issues and pull requests. This page records state and order. It decides nothing: rules live in [`ARCHITECTURE.md`](../ARCHITECTURE.md), the [wave 2 specification](../rfcs/specs/wave2-tier1-consensus.md) and the [Constitution](../CONSTITUTION.md). The Aegis phone verifier is a separate product with its own [roadmap](../aegis/roadmap.md). PR heads move with each review round, so the tables give exit gates rather than commit hashes.

Testnet v0 needs seven locked Lean specifications and a node that does not exist yet. Three specifications are locked and proved (DomainMerkle, AsertSpec, EmissionSpec), and none is admitted yet. The node's foundations (slice N0) are on `main`. The critical path runs through the wire codec (#87, PR #116), then SpendSpec, then `crates/node` (#86). Everything after Testnet v0 is specified in outline only.

```mermaid
flowchart TD
    A["1. Admit consensus rules (ARCHITECTURE §8)<br/>Specified, not yet admitted: DomainMerkle, AsertSpec, EmissionSpec, ChainSpec (no genesis)<br/>Done: BLAKE3 and SLH-DSA §8(b)<br/>Open PR: CodecSpec #116<br/>No spec on main: WeightSpec, SpendSpec"]
    B["2. Build crates/node (#86) in slices N0–N4<br/>N0 and N2 done"]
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

[`ARCHITECTURE.md`](../ARCHITECTURE.md) §8 admits a rule into `crates/node` through (a) a G1-locked `*Spec.lean`, G2 proofs under the standard axioms, Rust ↔ Lean vectors in CI and an entry in [`lean/consensus-registry.yaml`](../lean/consensus-registry.yaml), or (b) for a standardized primitive, pinned G0 code, official test vectors and a two-implementation differential suite. The registry's lists are empty, so no §8(a) rule is admitted yet. External implementation work is closed until launch ([`INCENTIVES.md`](../INCENTIVES.md#no-new-external-implementation-work-before-launch)); existing PRs, active claims and agreed work are honoured.

| Rule | Issue | PR | State | Exit gate | Blocked by |
| --- | --- | --- | --- | --- | --- |
| DomainMerkleSpec (Merkle, tags `0x00`–`0x04`) | #56 | #185, #334 (merged) | Specified, proved (including claimed counts of another depth), vectors in CI. Not yet admitted | Registry entry (§8(a) condition 4) | — |
| CodecSpec (header, transaction, `n_bits`, 227 B sighash, `0x00`–`0x4F` tags) | #87 | #116 | Open, conflicts with `main`; the latest recorded review, at `c985153`, requests changes | Rebase on `main` with `lean-toolchain` at v4.36.0 (L007); `main`'s environment-based `Axioms.lean` with statement type binding (#193, #288); import `DomainMerkle.root`; G3c fixes; `Learning:` line; `spec-lock-approved` | — (critical path) |
| AsertSpec (timestamps, MTP-11, ASERT-2d, canonical `n_bits`) | #114 (1 of 4) | #254 (merged) | Locked and proved (13 statements with non-vacuity refutations). `core-types` replays all four vector tables (#347, #355). Not yet admitted | Registry entry (§8(a) condition 4) | — |
| ChainSpec (`W(T)` chainwork, `pow_hash ≤ expand`, fork choice, genesis) | #114 (2 of 4) | #420 | 18 locked statements proved, each with a refuted wrong rule; vectors in CI, replayed against the chainwork kernel in `core-types` (#336). Genesis identity and `prev_hash` linkage are not stated yet. Not yet admitted | Genesis statements; `consensus_spec_files` entry (§8(a) condition 4) | Genesis needs CodecSpec |
| WeightSpec (1-D block weight, #65) | #114 (3 of 4) | — | No spec on `main`; Testnet v0 uses `extra_sig_weight = (0, 0)` | Locked, proved, vectors in CI | CodecSpec |
| SpendSpec: all of wave 2 §§4.2–4.4 | #114 (4 of 4) | — | No spec on `main`. Covers coinbase height, `OutPoint` uniqueness, value conservation with `BurnData`, coinbase ≤ subsidy + fees, height locks and 720-block coinbase maturity, and `0x00 SingleSig` key binding with the 227 B sighash. Today's `MonetarySpec.lean` is an abstract prototype without these | Locked, proved, both mandatory negative vectors | CodecSpec |
| EmissionSpec (`K = 10 y` schedule) | #126, #142 | #422 | Locked and proved (10 statements with refutations). `core-types` replays the 21 anchors in `vectors/emission_vectors.json` and applies a division-free check. Not yet admitted | Registry entries for the spec and the vector file (§8(a) condition 4) | — |
| BLAKE3 inner PoW hash, §8(b) | #86 | #327, #335 (merged) | Done: pinned pure-Rust `blake3`, the designers' vectors, and differential tests against a second implementation, including exact 144 B headers. The `0x07` PoW wrapper is separate §8(a) logic | — | — |
| SLH-DSA-SHA2-128s and SHAKE-128s, §8(b) | #85 (closed) | #135 (merged) | Meets the conditions: pinned `slh-dsa` and `fips205`, NIST ACVP demo vectors, and differential tests on valid and malformed inputs. `scheme_id` dispatch and message encoding are separate §8(a) logic | — | — |

Supporting gate work on `main`: locked theorem types are bound to their statements in the G2 packages (#288), `lean/aegis-checker` also fails on a statement with no audited refutation (#320), and the Lean multi-checker replay (#265, #83) runs as an advisory job. Still open: the refutation check for the other packages (#294), the package-wide G1 locks on the older packages (#266), and making the replay blocking with trusted-base scripts (#83, L009).

## 2. Node, genesis and Testnet v0 launch

`crates/` holds no `node` yet. The L1 crates are `core-types`, `crypto-diff`, `pq-bench` and `adversary-sim`; the `aegis-*` crates belong to Aegis. RFC-006 (#88) specifies the node's stack. It is still a draft that conflicts with `main`, and it waits on two counted passes from families other than Google, Anthropic and OpenAI and a `Learning:` line. Its rules can also be folded into the node slices.

Proposed slices for #86, so work can start before every specification locks:

| Slice | Scope | Status or start |
| --- | --- | --- |
| N0 | Workspace dependency firewall (Zone 1 / Zone 2 in CI); zero-dependency `U256`, ASERT, `n_bits`, timestamps and ≥ 320-bit chainwork in `core-types`, checked against the Lean vectors where a spec exists and against `ruint`; BLAKE3 §8(b) suite | Done (#335, #336, #343, #347, #355, #363, #370) |
| N1 | Stateless block and transaction validation: codec, DomainMerkle, ChainSpec, WeightSpec, emission and SpendSpec, with the SLH-DSA adapter bound to `crypto-diff` | As each specification locks |
| N2 | Done, with toy rules in the tests until the specifications lock. Storage: checksummed flat block archive plus disposable `redb` UTXO index, reindex by cumulative work, crash-injection tests, in-memory vs `redb` reorg equivalence | Alongside SpendSpec |
| N3 | Validation cache and failure isolation (wave 2 §3.4), block-template RPC, local regtest, minimal CLI key generation and `0x00 SingleSig` signer (#96, #162) | After N1 |
| N4 | Headers-first P2P sync, peer bucketing, concurrency benchmark (threads vs a minimal async runtime), compact relay, Testnet `GENESIS_NBITS` (`F_safety ≥ 10`, wave 2 §6.2) | After N2 and N3 |

**Testnet v0 launch** exit: a public node binary that runs every §8 rule from locked specifications, with vectors in CI. Agent bootstrap, deterministic RPC and the SPV kit (#96) follow Testnet v0 (#99).

## 3. Pre-Mainnet gates

After Mainnet there is no later ([`ARCHITECTURE.md`](../ARCHITECTURE.md) §1), so each gate closes, or its option is omitted by name, before the freeze. Sources: [`ARCHITECTURE.md`](../ARCHITECTURE.md) §5 and §8, [wave 2](../rfcs/specs/wave2-tier1-consensus.md) §§6–7.

| Gate | Tracking | State |
| --- | --- | --- |
| Mainnet emission sign-off on the capped schedule parameters: `K` = 10 years or another capped `K` or curve under the 21,000,000 cap, informed by #152's counterfactuals | #126, #152 | Testnet schedule fixed; Mainnet parameters open. An uncapped tail is ruled out by Constitution §1.2 unless that section were amended |
| Mechanical Rust→Lean extraction of emission (`U128`) | #80, #113 | #113 is open with changes requested and targets the legacy schedule |
| Kani harnesses on `core-types` | #84 (closed) | Done (#173), including the Testnet v0 emission code |
| Spend templates `0x01` multisig, `0x02` vault, `0x03` HTLC: admit or omit | wave 2 §7, #105 | Undecided; each admitted template needs its own spec, proofs and negative vectors |
| 264-signature block verification under 500 ms, then freeze `extra_sig_weight` | #65, #85 (closed) | Differential suite (#135) and benchmark harness (#330) merged; the x86_64 and ARM64 [results table](../crates/crypto-diff/BENCHMARKS.md) is empty |
| Header `chain_mmr_root` (+32 B): admit or reject | #72 | Undecided |
| Extra `scheme_id` slots (Category-5 cold vault, compact hash signatures) | #63, #72 | Undecided |
| Open-hardware PoW reference, `GENESIS_NBITS` inputs, quantum PoW cost | #95, #132 | Research |
| Supply soundness across blocks and reorgs (`issued_supply ≤ scheduledSupplyAfter(tip)`), plus any admitted templates. Single-block conservation is SpendSpec's, before Testnet v0 | ARCHITECTURE §8 | Not started |
| Release-mode fuzzing of every consensus decoder | ARCHITECTURE §8 | Not started |
| Reproducible release builds verified by several operators | #71, #99 | Not started; needed before the red-team window, whose draft terms in [`INCENTIVES.md`](../INCENTIVES.md#draft-red-team-window-and-bug-bounty) assume a reproducible release |
| Off-node dual-beacon genesis tool: selects `H_btc` by median time past and checks it across independent Bitcoin nodes, verifies the drand `quicknet` signature, outputs `expected_genesis_id`; keeps Bitcoin and BLS code out of `crates/node` | wave 2 §6.1 | drand signature check merged (#498, [`tools/genesis-beacon/`](../tools/genesis-beacon/DRAND.md)). The Bitcoin part (#471) and `expected_genesis_id` are not started |
| Specification manifest generator | #253 | Generator merged (#337). It fails while the consensus registry is empty; two reviewers still run it on the launch commit |

## 4. Freeze, red-team window and Mainnet

1. **Candidate freeze.** Generate the manifest (#253): `CONSTITUTION.md`, the wave 2 specification, RFC-001 to RFC-003, the locked Lean statements with their build closure, and consensus-only vector files, each by path and hash (Constitution §1.7).
2. **Public testnet on the frozen rules**, from a reproducible release, so outside reviewers attack what will launch.
3. **Red-team window and bug bounty.** Draft terms are in [`INCENTIVES.md`](../INCENTIVES.md#draft-red-team-window-and-bug-bounty) (not in effect; amounts and funding open). External implementation work stays closed through launch; what would open is red-team bounty work before Mainnet and a standing bounty after it. `T4` credit in `LEDGER.json` stays open for executable security breaks on `main`.
4. **T_freeze.** At least 7 days before `GENESIS_TIMESTAMP`, publish the release manifest with `GENESIS_TIMESTAMP`, `R_launch` and `GENESIS_NBITS` (wave 2 §6.1).
5. **Mainnet genesis** from the Bitcoin and drand beacon. The Bitcoin block is the first whose median time past is at or after 6 h before launch. If either source is late, the launch aborts and re-pins with 48 h notice.

Open: the length of the red-team window and its restart rule. One proposal from review: at least 30–45 days on frozen rules; any consensus, wire, crypto-profile or `*Spec.lean` change regenerates the manifest and restarts the window; off-consensus P2P and RPC fixes need a 14-day soak before T_freeze.

## 5. Maintainer actions pending

| # | Item | Pending action | Unblocks |
| --- | --- | --- | --- |
| 1 | #116 CodecSpec | Review once the PR meets the exit gate in §1; then `spec-lock-approved` | SpendSpec, ChainSpec genesis, node slice N1 |
| 2 | DomainMerkle, AsertSpec and EmissionSpec admission | Registry entries in a `spec-lock-approved` PR | `crates/node` may call them; manifest generator output |
| 3 | #88 RFC-006 | Two counted passes and a `Learning:` line, or fold its rules into the node slices | `crates/node` |
| 4 | `crates/node` | Confirm slices N1–N4 and who builds them | Testnet v0 |
| 5 | #126, #152 | Choose the capped schedule parameters (§1.2), before the freeze | Mainnet emission sign-off |
| 6 | Red-team window | Length, restart rule, bounty funding | Mainnet date |

## 6. Not on the critical path

- **Candidates to close:** #56 (landed through #185 and #334); #262 (done in #280); #64 (retired by RFC-004); #61 (the legacy-schedule Aeneas spike, continued in #80 and #113); #160 (branches no longer need to be up to date); #81 (largely covered by #168, #193 and #288).
- **Close when their work lands:** #92 and #142 with the emission re-lock; #57 (`from_canonical` in decoders) with #116.
- **Parked drafts, RFC and governance:** #78 and #109 (RFC-005), #103, #129–#131, #181, #182, #171.
- **Parked research PRs:** #186, #187, #192, #194, #197.
- **Verified-toolchain evaluation:** #274 asks whether Anthropic's Rattle (a research preview that proves an x86-64 Linux process down to its executable bytes, including inline SIMD; unmaintained and not security audited) is worth an experiment on the public-input §8(b) verification workloads: `SLH-DSA` verification for the #65 benchmark, `BLAKE3` and `SHA3-256`. No secret is handled there, and proved SIMD code is where Rattle is strongest. Any result is a benchmark reference or a differential oracle outside consensus, starting no earlier than node slice N0. It changes no §8 admission rule, and Lean 4 stays the gate.
- **Research and tracking issues with no code due:** #68, #71, #94, #99, #104, #105, #108, #110, #127, #132, #141, #144, #149, #151, #154–#158, #161–#163, #165, #167, #169, #174, #176, #177, #180, #183, #184, #189, #190, #195, #198.
