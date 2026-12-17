# L1 roadmap to Mainnet

Status as of 2026-12-17, from the open issues and pull requests at `main` `ffc3d37`. This page records state and order. It decides nothing: rules live in [`ARCHITECTURE.md`](../ARCHITECTURE.md), the [wave 2 specification](../rfcs/specs/wave2-tier1-consensus.md) and the [Constitution](../CONSTITUTION.md). The Aegis phone verifier is a separate product with its own [roadmap](../aegis/roadmap.md).

Testnet v0 needs seven locked Lean specifications and a node that does not exist yet. One specification is done and two are in review. The critical path runs through the wire codec (#87, PR #116), then SpendSpec and the genesis part of ChainSpec, then `crates/node` (#86). Everything after Testnet v0 is specified in outline and has no pull requests yet.

```mermaid
flowchart TD
    A["1. Lock the seven consensus specs<br/>Done: DomainMerkle<br/>In review: AsertSpec #254, CodecSpec #116<br/>Not started: ChainSpec, WeightSpec, SpendSpec, emission re-lock"]
    B["2. Build crates/node (#86)<br/>Not started; RFC-006 (#88) has one MAJOR open"]
    G1{{"Testnet v0 launch"}}
    C["3. Close the pre-Mainnet gates<br/>Emission sign-off, templates, header MMR,<br/>264-signature benchmark, fuzzing, chain-level proofs"]
    G2{{"Candidate freeze: manifest (#253)"}}
    D["4. Red-team window and bug bounty<br/>Public testnet running the frozen rules"]
    G3{{"T_freeze: at least 7 days before genesis"}}
    E["5. Mainnet genesis<br/>Future Bitcoin block hash + drand round"]
    A --> B --> G1 --> C --> G2 --> D --> G3 --> E
```

No phase has a date yet, because `crates/node` has no estimate.

## 1. Testnet v0 consensus specifications

[`ARCHITECTURE.md`](../ARCHITECTURE.md) §5.5 and §8 require every rule wired into `crates/node` to have a G1-locked `*Spec.lean`, G2 proofs under the standard axioms, and Rust ↔ Lean vectors in CI. External implementation work is paused until launch ([`INCENTIVES.md`](../INCENTIVES.md#testnet-v0-implementation-pause)); in-flight claims (#87, #80) are honoured.

| Specification | Issue | PR | State | Next step | Blocked by |
| --- | --- | --- | --- | --- | --- |
| DomainMerkleSpec (Merkle, tags `0x00`–`0x04`) | #56 | #185 (merged) | Done; #91's work landed through #185 | Close #91 and #56 | — |
| CodecSpec (header, transaction, `n_bits`, 227 B sighash, `0x00`–`0x4F` tags) | #87 | #116 | Head `c985153` answers the review at `5fb0aae`. No counted passes; G1, G3c and the docs validator fail; no `Learning:` line | Fresh review, CI fixes, `Learning:` line, `spec-lock-approved` | — (critical path) |
| AsertSpec (timestamps, MTP-11, ASERT-2d, canonical `n_bits`) | #114 (1 of 4) | #254 (draft) | Head `b401fed`: 12 locked statements proved, 560 vectors, three counted passes; G1 waits for the label | Ready for review, `spec-lock-approved`, merge | — |
| ChainSpec (`W(T)` chainwork, `pow_hash ≤ expand`, genesis) | #114 (2 of 4) | — | Not started | Start after #254 | Genesis needs CodecSpec |
| WeightSpec (1-D block weight, #65) | #114 (3 of 4) | — | Not started; Testnet v0 uses `extra_sig_weight = (0, 0)` | Start after ChainSpec | — |
| SpendSpec (`0x00 SingleSig` key binding and verification) | #114 (4 of 4) | — | Not started | Start once CodecSpec is locked | CodecSpec |
| EmissionSpec re-lock to the `K = 10 y` schedule | #126, #142 | — | Not started; `EmissionSpec.lean` and `emission.rs` still hold the legacy 210,000-block halving | One `spec-lock-approved` PR: 21 anchors, replace the "subsidy eventually zero" statement, division-free check | — |

Supporting gate work: #265 (Lean multi-checker replay for #83) and #266 (bind locked theorem types to their statements in every Lean package).

## 2. Node, genesis and Testnet v0 launch

`crates/` holds `core-types`, `crypto-diff`, `pq-bench` and `adversary-sim`. There is no `crates/node` yet; it is the largest unstarted piece of the L1.

| Work | Issue / PR | State | Depends on |
| --- | --- | --- | --- |
| RFC-006: verified tooling and pure-Rust borrowed stack (redb, zero-dependency U256, P2P and sync, dependency firewall) | #88 (draft) | One MAJOR open: fsync the segment directory before the redb tip commits, with a crash fixture | — |
| `crates/node`: decode, validate, store, fork choice, P2P, sync | #86 | Not started. Wires each rule only after its spec locks. Its U256 must replay `vectors/asert_vectors.json` | #88, all seven specifications |
| Validation cache and failure isolation (wave 2 §3.4) | #86 | Not started | `crates/node` |
| Agent bootstrap, deterministic RPC, SPV kit | #96 | Not started; off-consensus, sequenced after Testnet v0 (#99) | `crates/node` |
| Testnet genesis and `GENESIS_NBITS` | wave 2 §6.2, #95 | Formula fixed (`F_safety ≥ 10`); needs a stated launch-fleet hashrate estimate | `crates/node` |
| **Testnet v0 launch** | — | Exit: a public node binary that runs every §8 rule from locked specifications, with vectors in CI | All of the above |

## 3. Pre-Mainnet gates

After Mainnet there is no later ([`ARCHITECTURE.md`](../ARCHITECTURE.md) §1), so each gate closes, or its option is omitted by name, before the freeze. Sources: [`ARCHITECTURE.md`](../ARCHITECTURE.md) §5 and §8, [wave 2](../rfcs/specs/wave2-tier1-consensus.md) §7.

| Gate | Tracking | State |
| --- | --- | --- |
| Emission sign-off: hard cap or tail | #126, #152 | Testnet schedule fixed; Mainnet choice open |
| Mechanical Rust→Lean extraction of emission (`U128`) | #80, #113 | #113 has a confirmed blocking CI finding and targets the legacy schedule |
| Kani harnesses on `core-types` | #84 | Done (#173); extend to the new emission code |
| Spend templates `0x01` multisig, `0x02` vault, `0x03` HTLC: admit or omit | wave 2 §7, #105 | Undecided; each admitted template needs its own spec, proofs and negative vectors |
| 264-signature block verification under 500 ms, then freeze `extra_sig_weight` | #65, #85 | Differential suite done (#135); benchmark across x86_64 and ARM64 not run |
| Header `chain_mmr_root` (+32 B): admit or reject | #72 | Undecided |
| Extra `scheme_id` slots (Category-5 cold vault, compact hash signatures) | #63, #72 | Undecided |
| Open-hardware PoW reference, `GENESIS_NBITS` inputs, quantum PoW cost | #95, #132 | Research |
| Chain-level proofs: value conservation, supply soundness across reorgs | ARCHITECTURE §8 | Not started |
| Release-mode fuzzing of every consensus decoder | ARCHITECTURE §8 | Not started |
| Specification manifest generator | #253 | Open; `lean/consensus-registry.yaml` lists are empty |
| Constitution §§1.5–1.7, §2.2 | #191 | In review |

## 4. Freeze, red-team window and Mainnet

1. **Candidate freeze.** Generate the manifest (#253): `CONSTITUTION.md`, the wave 2 specification, RFC-001 to RFC-003, the locked Lean statements with their build closure, and consensus-only vector files, each by path and hash (Constitution §1.7 as proposed in #191).
2. **Public testnet on the frozen rules**, so outside reviewers attack what will launch.
3. **Red-team window and bug bounty.** Draft terms are proposed in #256 (not in effect; amounts and funding open). External contribution reopens here as bounty and red-team work.
4. **T_freeze.** At least 7 days before `GENESIS_TIMESTAMP`, publish the release manifest with `H_btc`, `R_launch` and `GENESIS_NBITS` (wave 2 §6.1).
5. **Mainnet genesis** from the Bitcoin and drand beacon. If either source is late, the launch aborts and re-pins with 48 h notice.

Open: the length of the red-team window, and whether a rule fix found during it restarts the window.

## 5. Maintainer actions pending

| # | Item | Pending action | Unblocks |
| --- | --- | --- | --- |
| 1 | #254 AsertSpec | `spec-lock-approved`, merge | ChainSpec, WeightSpec |
| 2 | #116 CodecSpec | Review of `c985153`; author adds the `Learning:` line and fixes G3c and the docs validator; then `spec-lock-approved` | SpendSpec, ChainSpec genesis, `crates/node` |
| 3 | #265 Lean replay | Maintainer pass on `740a377`, `spec-lock-approved` | Replay for every new specification |
| 4 | #191 Constitution | Maintainer pass on `2ce12ad`, `spec-lock-approved` | Manifest generator (#253) |
| 5 | #256 Contributor policy and draft bug bounty | Maintainer pass on `4a52912`, `spec-lock-approved` | Red-team window terms |
| 6 | Emission re-lock | Open the `spec-lock-approved` PR | Testnet admission of `emission.rs` |
| 7 | #88 RFC-006 | Finish it, or fold its stack choices into the first `crates/node` PR | `crates/node` |
| 8 | `crates/node` | Decide who builds it and in what slices | Testnet v0 |
| 9 | #126, #152 | Hard cap or tail, before the freeze | Mainnet emission sign-off |
| 10 | Red-team window | Length, restart rule, bounty funding | Mainnet date |

## 6. Not on the critical path

- **Candidates to close:** #91 and #56 (landed through #185); #64 (retired by RFC-004); #73 (continued in #113); #160 (branches no longer need to be up to date); #81 (largely covered by #168 and #193).
- **Parked drafts, RFC and governance:** #78 and #109 (RFC-005), #103, #129–#131, #181, #182, #171.
- **Parked research PRs:** #186, #187, #192, #194, #197.
- **Research and tracking issues with no code due:** #68, #71, #94, #99, #104, #105, #108, #110, #127, #132, #141, #144, #149, #151, #154–#158, #161–#163, #165, #167, #169, #174, #176, #177, #180, #183, #184, #189, #190, #195, #198.
