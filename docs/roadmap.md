# L1 roadmap to Mainnet

Status as of 2026-12-25 (`main` at `cdcfa44`), from the files on `main` and the open issues and pull requests. This page records state and order. It decides nothing: rules live in the [Constitution](../CONSTITUTION.md), the locked Lean statements and the [wave 2 specification](../rfcs/specs/wave2-tier1-consensus.md), in the [order](../rfcs/specs/wave2-tier1-consensus.md#61-deterministic-genesis-from-a-public-beacon) that wave 2 §6.1 gives. [`ARCHITECTURE.md`](../ARCHITECTURE.md) explains the design. The Aegis phone verifier is a separate product with its own [roadmap](../aegis/roadmap.md). PR heads move with each review round, so the tables give exit gates rather than commit hashes.

Testnet v0 needs locked Lean specifications and a node that validates blocks. All seven rule specifications are locked and proved: DomainMerkle, CodecSpec, AsertSpec, ChainSpec, WeightSpec, SpendSpec and EmissionSpec. An eighth, ValidBlockSpec (#630), joins them into one rule for a whole valid block and a valid chain. None is admitted yet. Two gaps come first: stronger AsertSpec statements, and spending vectors with real signatures. Then one pull request admits them all.

The node has most of its parts. It stores blocks and coins, checks every rule, spending included, builds block templates, orders waiting transactions by fee, and connects to peers to sync headers and blocks and to pass on new ones. A test wallet and a node interface run on top of it. The rules, the mempool and the wallet work together on a local test network of one node. No program joins the peer connections to the rules yet, so there is no public node. The critical path is the admission of the specifications, that node program, and the relay of transactions. Everything after Testnet v0 is specified in outline only.

```mermaid
flowchart TD
    A["1. Admit consensus rules (ARCHITECTURE §8)<br/>Locked and proved: DomainMerkle, CodecSpec, AsertSpec, ChainSpec,<br/>WeightSpec, SpendSpec, EmissionSpec, ValidBlockSpec<br/>Done: BLAKE3 and SLH-DSA §8(b)<br/>Left: two gaps in AsertSpec and SpendSpec, then admission"]
    B["2. Build crates/node (#86) in slices N0–N4<br/>Done: storage, block checks, block templates, mempool,<br/>node interface, test wallet, peer connections, block sync and relay<br/>Left: a node program that joins them, transaction relay, validation cache"]
    G1{{"Testnet v0 launch"}}
    C["3. Close the pre-Mainnet gates<br/>Emission sign-off, coin types, shared-signature decision,<br/>GPU miner, FPGA design and pool,<br/>Rust rule code proved to match the specs,<br/>264-signature benchmark, fuzzing, supply soundness,<br/>reproducible builds, genesis tool"]
    G2{{"Candidate freeze: manifest (#253)"}}
    D["4. Red-team window and bug bounty<br/>Public testnet running the frozen rules"]
    G3{{"T_freeze: at least 7 days before genesis"}}
    E["5. Mainnet genesis<br/>Future Bitcoin block hash + drand round"]
    A --> B --> G1 --> C --> G2 --> D --> G3 --> E
```

No phase has a date yet, because nobody has estimated the rest of `crates/node`.

## 1. Testnet v0 consensus admission

[`ARCHITECTURE.md`](../ARCHITECTURE.md) §8 admits a rule into `crates/node` through (a) a G1-locked `*Spec.lean`, G2 proofs under the standard axioms, Rust ↔ Lean vectors in CI and an entry in [`lean/consensus-registry.yaml`](../lean/consensus-registry.yaml), or (b) for a standardized primitive, pinned G0 code, official test vectors and a two-implementation differential suite. The registry's lists are empty, so no §8(a) rule is admitted yet. External implementation work is closed until launch ([`INCENTIVES.md`](../INCENTIVES.md#no-new-external-implementation-work-before-launch)); existing PRs, active claims and agreed work are honoured.

| Rule | Issue | PR | State | Exit gate | Blocked by |
| --- | --- | --- | --- | --- | --- |
| DomainMerkleSpec (Merkle, tags `0x00`–`0x04`) | #56 | #185, #334 (merged) | Specified, proved (including claimed counts of another depth), vectors in CI. Not yet admitted | Registry entry (§8(a) condition 4) | — |
| CodecSpec (header, transaction, `n_bits`, 228 B sighash, `0x00`–`0x4F` tags) | #87 | #427 (merged) | Locked and proved (16 statements with refutations). The codec in `core-types` replays the vectors. Not yet admitted | Registry entry (§8(a) condition 4) | — |
| AsertSpec (timestamps, MTP-11, ASERT-2d, canonical `n_bits`) | #114 (1 of 4) | #254 (merged) | Locked and proved (13 statements with non-vacuity refutations). `core-types` replays all four vector tables (#347, #355). Not yet admitted | Stronger statements for 13 planted faults that the current ones miss; registry entry (§8(a) condition 4) | — |
| ChainSpec (`W(T)` chainwork, `pow_hash ≤ expand`, fork choice) | #114 (2 of 4) | #420 (merged) | Locked and proved (18 statements with refutations); vectors in CI, replayed against the chainwork kernel in `core-types` (#336). Genesis identity and the `prev_hash` link are not stated here, but in ValidBlockSpec. Not yet admitted | Registry entry (§8(a) condition 4) | — |
| WeightSpec (1-D block weight, #65) | #114 (3 of 4) | #423 (merged) | Locked and proved (16 statements with refutations); vectors in CI, replayed by `core-types`. Testnet v0 uses `extra_sig_weight = (0, 0)`. Not yet admitted | Registry entry (§8(a) condition 4) | — |
| SpendSpec: all of wave 2 §§4.2–4.4 | #114 (4 of 4) | #426 (merged) | Locked and proved (18 statements), with refutations, a proof that they allow only one set of rules, and 91 test blocks replayed by a Rust prototype. Covers coinbase position and height, `OutPoint` uniqueness, value conservation with `BurnData`, coinbase ≤ subsidy + fees, height locks and 720-block coinbase maturity, and `0x00 SingleSig` key binding with the 228 B sighash. Not yet admitted | The §4.4 negative vectors with real SLH-DSA signatures; registry entry (§8(a) condition 4) | — |
| EmissionSpec (`K = 10 y` schedule) | #126, #142 | #422 | Locked and proved (10 statements with refutations). `core-types` replays the 21 anchors in `vectors/emission_vectors.json` and applies a division-free check. Not yet admitted | Registry entries for the spec and the vector file (§8(a) condition 4) | — |
| ValidBlockSpec: one rule for a whole valid block and for a valid chain, which joins the seven above | #528 | #630 (merged) | Locked and proved (8 statements with refutations). It adds the genesis fields, the `prev_hash` link, supply over a whole chain, and reorganizations. `core-types` replays 53 test rows, and a [table](./valid-block-coverage.md) maps every wave 2 block rule to its definition. Not yet admitted | Registry entry (§8(a) condition 4). One admission PR covers all eight specs and needs `spec-lock-approved` | AsertSpec and SpendSpec (critical path) |
| BLAKE3 inner PoW hash, §8(b) | #86 | #327, #335 (merged) | Done: pinned pure-Rust `blake3`, the designers' vectors, and differential tests against a second implementation, including exact 144 B headers. The `0x07`/`0x08` PoW wrapper is separate §8(a) logic, in `CodecSpec` (`PowBindsStmt`) | — | — |
| SLH-DSA-SHA2-128s and SHAKE-128s, §8(b) | #85 (closed) | #135 (merged) | Meets the conditions: pinned `slh-dsa` and `fips205`, NIST ACVP demo vectors, and differential tests on valid and malformed inputs. `scheme_id` dispatch and message encoding are separate §8(a) logic | — | — |

Supporting gate work on `main`: locked theorem types are bound to their statements in the G2 packages (#288), `lean/aegis-checker` also fails on a statement with no audited refutation (#320), and the Lean multi-checker replay (#265, #83) runs as an advisory job. Still open: the refutation check for the other packages (#294), the package-wide G1 locks on the older packages (#266), and making the replay blocking with trusted-base scripts (#83, L009).

## 2. Node, genesis and Testnet v0 launch

`crates/node` holds block and coin storage, the block checks, block templates, the mempool, and the peer connections with header and block sync. No live node may use the checks before their rules are admitted; the local test network does. The other L1 crates are `core-types`, `crypto-diff`, `pq-bench`, `adversary-sim`, `work-harness`, `wallet`, `wallet-online`, `node-rpc`, `devnet` and `slh-verify`; the `aegis-*` crates belong to Aegis. The RFC-006 draft about the node's stack (#88) was closed on 2026-12-25; the slices below take its place.

The slices of #86:

| Slice | Scope | Status |
| --- | --- | --- |
| N0 | Workspace dependency firewall (Zone 1 / Zone 2 in CI); zero-dependency `U256`, ASERT, `n_bits`, timestamps and ≥ 320-bit chainwork in `core-types`, checked against the Lean vectors where a spec exists and against `ruint`; BLAKE3 §8(b) suite | Done (#335, #336, #343, #347, #355, #363, #370) |
| N1 | Stateless block and transaction validation: codec, DomainMerkle, ChainSpec, WeightSpec, emission and SpendSpec, with the SLH-DSA adapter bound to `crypto-diff` | Built, not admitted (#596, #601, #606): [`block.rs`](../crates/core-types/src/block.rs) has the rules for headers, the two roots, genesis and weight, and [`rules.rs`](../crates/node/src/rules.rs) calls them from the block store. [`template.rs`](../crates/node/src/template.rs) asks the same rules about a block that still has to be mined. [`spending.rs`](../crates/node/src/spending.rs) joins the spending rules of [`spend.rs`](../crates/core-types/src/spend.rs) to the stored coins (#619). No rule is admitted yet |
| N2 | Storage: checksummed flat block archive plus disposable `redb` UTXO index, reindex by cumulative work, crash-injection tests, in-memory vs `redb` reorg equivalence | Done (#421, #432) |
| N3 | Validation cache and failure isolation (wave 2 §3.4), block-template RPC, local regtest, minimal CLI key generation and `0x00 SingleSig` signer (#96, #162) | Mostly built. Keys, addresses and the signer are in `crates/wallet`, and the commands that need a node in `crates/wallet-online` ([formats](./wallet-format.md); #597, #603, #611). Block templates, the RPC and a local test network are in `crates/node-rpc` and `crates/devnet` ([description](./node-rpc.md); #607, #610, #619). Left: the validation cache |
| N4 | Headers-first P2P sync, peer bucketing, concurrency benchmark (threads vs a minimal async runtime), compact relay, Testnet `GENESIS_NBITS` (`F_safety ≥ 10`, wave 2 §6.2) | Started, after the [peer protocol](./p2p-wire.md): messages and connections with their limits (#580, #583), choice of peers (#584, #588), header sync (#590), checks for hidden blocks (#602) and for floods of connections (#612), download and serving of full blocks (#628), compact blocks (#646), and the [mempool](./mempool.md) (#625, #640). Left: transaction relay, a node program that joins the peers to the real rules, and `GENESIS_NBITS` |

**Testnet v0 launch** exit: a public node binary that runs every §8 rule from locked specifications, with vectors in CI. Agent bootstrap, deterministic RPC and the SPV kit (#96) follow Testnet v0 (#99).

### Testnet work list

These items come from the [study of other chains on 2026-12-23](./comparative-chain-canvass.md#part-iii--study-of-2026-12-23). They are planned node and wallet work, not consensus rules. T6, T9 to T11, T1 for the mempool, block templates and blocks, and T3 without relay are built. Except for T12's launch condition, the maintainer has not decided them one by one, so each slice can change the details.

| # | Work | Slice | Done when |
| --- | --- | --- | --- |
| T1 | One set of rules for the mempool, block templates and blocks. Every template passes the full block check, except proof of work, before a miner sees it. [Built](./mempool.md#6-checks) | N1, N3, after #528 | A random test with conflicts, unmet locks, chained spends and reorganizations yields only valid templates, and a planted mismatch is caught |
| T2 | A signature cache that can never skip a rule: successes only, keyed by scheme, public key, message and signature, with every other rule rerun when the block connects. Zebra removed a similar cache as too risky, so leave it out unless this test passes | N1, N3 | The same blocks give the same answers with the cache on or off and with 1, 2 or many threads |
| T3 | [Mempool policy document](./mempool.md) (OPEN-7 in the [peer protocol](./p2p-wire.md)): evict the lowest fee rate; a replacement pays a higher total fee plus the relay fee for its own weight. Built for the [node interface](./node-rpc.md#sendtransaction-transaction). Relay between nodes is left | N4 | A full pool of cheap spam still admits a better payment, and a heavy, cheap child cannot block one |
| T4 | Malformed-byte tests on the release programs as shipped, on x86-64 and ARM64. Extends #478 and #546 | N1 | Old and new builds agree on every case after a decoder change |
| T5 | Supply check in every block (unspent coins, burned coins and unclaimed rewards equal scheduled supply), and a command that computes a digest of the coin set | N2, N3 | A planted accounting fault trips the check in the next block, and two nodes and a fresh replay give the same digest |
| T6 | Key derivation, address format with checksum and network prefix, and recovery. Leaves room for the salt in [shared-custody addresses](../rfcs/proposals/003-coin-types.md). [Built](./wallet-format.md) | N3 | Two independent programs produce the same addresses, and a restore on a clean machine finds every coin |
| T7 | Hostile-peer tests, including blocks submitted by miners: a damaged copy never blocks the good one. Stale, slow and lying peers run on the testnet all the time | N4 | Each table that keeps only one entry per block, transaction or peer has a named test, and honest nodes stay in step through a week of hostile traffic |
| T8 | Incident plan that extends [`SECURITY.md`](../SECURITY.md): who announces, where, how releases are signed, how the right chain is found | None | A testnet drill has planted a chain split and fixed it |
| T9 | RPC limits on request size, batch count, response size and concurrent calls. [Built](./node-rpc.md#2-limits) | N3 | Each limit is tested at its value and one past it |
| T10 | `getchainspec`: prints the genesis ID, limits, emission constants and accepted types that the validator really uses. [Built](./node-rpc.md#getchainspec), except the limits of the spending rules | N3 | Changing any constant fails a comparison test |
| T11 | Work above a payment, as raw work and an equivalent number of blocks, without advice. [Built](./node-rpc.md#getworkabove-block_id) | N3 | The RPC returns both values, checked against hand-worked chains |
| T12 | Mining that is ready and never stops: the GPU miner, FPGA design and pool of the launch gate (#95), and no node warning ever stops mining | N3, #95 | The conditions of the launch gate in section 3 are met, and a testnet node mines on a tip that is several days old |

## 3. Pre-Mainnet gates

After Mainnet there is no later ([`ARCHITECTURE.md`](../ARCHITECTURE.md) §1), so each gate closes, or its option is omitted by name, before the freeze. Sources: [`ARCHITECTURE.md`](../ARCHITECTURE.md) §5 and §8, [wave 2](../rfcs/specs/wave2-tier1-consensus.md) §§6–7.

| Gate | Tracking | State |
| --- | --- | --- |
| Mainnet emission sign-off under the 21,000,000 cap | #126, #152 | `K` = 10 nominal years [decided](https://github.com/post-quantum-reserve/core/issues/126#issuecomment-7997489545) for Mainnet as well as Testnet v0. Sign-off is still open: #126 requires a review of the economics by someone who did not write it. An uncapped tail is ruled out by Constitution §1.2 unless that section were amended |
| Rust rule code proved to match the locked specs, for every input ([`ARCHITECTURE.md`](../ARCHITECTURE.md#proof-of-the-rust-rule-code-before-mainnet) §8) | #528, #80 | Required since 2026-12-24. No file is finished; see [the list below](#proofs-of-the-rust-rule-code) |
| Coin types beyond single keys: `0x01` shared custody with optional waits, and `0x03` swap | wave 2 §7, #105 | Two flat types [decided](https://github.com/post-quantum-reserve/core/issues/105#issuecomment-7997488971). The [draft RFC](../rfcs/proposals/003-coin-types.md) specifies both, and a payout list `0x04` for a testnet trial only. Each type still needs its own spec, proofs and negative vectors |
| One signature for several coins of the same key | #63 | Open ([proposal](https://github.com/post-quantum-reserve/core/issues/63#issuecomment-7970860721)). The maintainer chose on 2026-12-24 to decide it after Testnet v0 has run, from at least four weeks of data with the pool running, and before the single re-lock in section 4. Omitted if the evidence is unclear |
| 264-signature block verification under 500 ms, then freeze `extra_sig_weight` | #65, #85 (closed) | Differential suite (#135) and benchmark harness (#330) merged; the x86_64 and ARM64 [results table](../crates/crypto-diff/BENCHMARKS.md) is empty |
| Header `chain_mmr_root` (+32 B) | #72 | [Omitted](https://github.com/post-quantum-reserve/core/issues/72#issuecomment-8017617136). The header stays at 144 B |
| Extra `scheme_id` slots | #63, #72 | Category-5 (256-bit) signatures [omitted](https://github.com/post-quantum-reserve/core/issues/72#issuecomment-7994314719). Compact hash signatures (#63) undecided |
| Open GPU miner with measured speeds, and an open pool without custody, shown on the public testnet and set up by an outside person from the documentation | #95 | [Firm launch condition](https://github.com/post-quantum-reserve/core/issues/95#issuecomment-7997490086). Kernel merged (#535), no speed claim yet; the pool is not started |
| Open FPGA design for `pow_hash`, with speed and power measured on a named card | #95 | [Firm launch condition](https://github.com/post-quantum-reserve/core/issues/95#issuecomment-8054105754) since 2026-12-25. Not started |
| Open chip design (RTL), `GENESIS_NBITS` inputs, quantum PoW cost | #95, #132 | Research. The chip design is unsettled: RFC-002 still promises it before Block 0 and the [threat model](./threat-model.md) lists it as part of the main mitigation, but it is not a launch condition. Keep or drop that promise before the freeze |
| Supply soundness across blocks and reorgs (`issued_supply ≤ scheduledSupplyAfter(tip)`), plus any admitted templates. Single-block conservation is SpendSpec's, before Testnet v0 | ARCHITECTURE §8 | Not started |
| Release-mode fuzzing of every consensus decoder | ARCHITECTURE §8 | Not started |
| Reproducible release builds verified by several operators | #71, #99 | Not started; needed before the red-team window, whose draft terms in [`INCENTIVES.md`](../INCENTIVES.md#draft-red-team-window-and-bug-bounty) assume a reproducible release |
| Off-node dual-beacon genesis tool: selects `H_btc` by median time past and checks it across independent Bitcoin nodes, verifies the drand `quicknet` signature, outputs `expected_genesis_id`; keeps Bitcoin and BLS code out of `crates/node` | wave 2 §6.1 | drand signature check (#498) and Bitcoin block selection (#524) merged in [`tools/genesis-beacon/`](../tools/genesis-beacon/DRAND.md). `expected_genesis_id` is not started |
| Specification manifest generator | #253, #527 | Generator merged (#337). It fails while the consensus registry is empty; two reviewers still run it on the launch commit |

### Proofs of the Rust rule code

The maintainer made this a launch requirement on 2026-12-24. It replaces the 2026-12-23 plan on #528, which stopped translating Rust to Lean after `emission.rs` and accepted random comparison where a proof was hard. It adds work before launch. The trial in step 2 puts the rest at 8 to 11 pull requests ([estimate](../verification/rules-aeneas/README.md#what-the-rest-will-cost)).

Translation alone proves nothing. The axiom counts below are standard-library functions that the translator has no model for; each must go, usually by a small change to the Rust. They come from trial runs with the tool versions in #541, the latest on 2026-12-24, with each rule function named as the start. Naming a whole file also brings in its derived `Hash`, which adds 2.

| Step | Code | State | What is left |
| --- | --- | --- | --- |
| 1 | `emission.rs` | Proved equal to `EmissionSpec` for every `u64` height in [`verification/emission-aeneas`](../verification/emission-aeneas/README.md) (#541, merged) | #600: lock its statement (G1) and make its job required |
| 2 | Trial on the parts with the largest unknowns: `domain_merkle_root`, `BlockHeader::read` and the `div_rem` loop of `u256.rs` | Proved for every input in [`verification/rules-aeneas`](../verification/rules-aeneas/README.md), with `expand` and `compress` of `asert.rs`. No axioms from the translation | A CI job, shared with #541. Then lock the statements (G1) |
| 3 | `timestamps.rs`, `chainwork.rs` | 4 and 2 axioms. Kani checks more of this code (#545, #642): `block_work` is exact for every target, given an exact division | The Rust changes, then the proofs. The exact value of `block_work` can use the division proved in step 2 |
| 4 | The rest of `u256.rs` and `asert.rs` | `u256.rs` translates without axioms, `asert_next_target` with 6 | The full product of two 256-bit numbers, and ASERT between whole half-lives. Kani covers both in part (#642): products with a factor below 2^17, and ASERT at ten chosen times for any anchor |
| 5 | The rest of `codec.rs` and `merkle.rs` | The `Block` decoder, `txid` and `wtxid` translate with 5 axioms, the two root functions with 3, `block_id` and `verify_domain_merkle_proof` with none. The translator stops on `codec.rs` when given the whole file | The Rust changes, then the proofs, including the encoders that the ids hash |
| 6 | Weight, spending and the four `ChainRules` methods (#528) | `block.rs` has the header, genesis and block-reading rules. They translate and add no axioms to those of steps 3 to 5. `weight.rs` stops the translator, because it uses `try_fold`. The node methods are written, but the translator follows them into the hash and signature crates | Spending, and node methods that take those functions as arguments, written without the constructs that the trial lists as unsupported. Then the proofs |

Slice N1 should therefore keep the rule functions apart from storage and networking. They take plain data and the coin and ancestor lookups, and return the verdict together with every coin removed or added.

## 4. Freeze, red-team window and Mainnet

1. **Re-lock.** One pass updates and locks the specifications again with every option admitted in section 3, so that they change once.
2. **Candidate freeze.** Generate the manifest (#253): `CONSTITUTION.md`, the wave 2 specification, the locked Lean statements with their build closure, and consensus-only vector files, each by path and hash (Constitution §1.7). No RFC is listed. If two entries conflict, the order in wave 2 §6.1 decides.
3. **Public testnet on the frozen rules**, from a reproducible release, so outside reviewers attack what will launch.
4. **Red-team window and bug bounty.** Draft terms are in [`INCENTIVES.md`](../INCENTIVES.md#draft-red-team-window-and-bug-bounty) (not in effect; amounts and funding open). External implementation work stays closed through launch; what would open is red-team bounty work before Mainnet and a standing bounty after it. `T4` credit in `LEDGER.json` stays open for executable security breaks on `main`.
5. **T_freeze.** At least 7 days before `GENESIS_TIMESTAMP`, publish the release manifest with `GENESIS_TIMESTAMP`, `R_launch` and `GENESIS_NBITS` (wave 2 §6.1).
6. **Mainnet genesis** from the Bitcoin and drand beacon. The Bitcoin block is the first whose median time past is at or after 6 h before launch. If either source is late, the launch aborts and re-pins with 48 h notice.

Open: the length of the red-team window and its restart rule. One proposal from review: at least 30–45 days on frozen rules; any consensus, wire, crypto-profile or `*Spec.lean` change regenerates the manifest and restarts the window; off-consensus P2P and RPC fixes need a 14-day soak before T_freeze.

## 5. Maintainer actions pending

| # | Item | Pending action | Unblocks |
| --- | --- | --- | --- |
| 1 | #598, #600 | `spec-lock-approved` is on both. Merge each once its reviews and checks pass | Proof checks that block a merge |
| 2 | Admission of the eight specs | `spec-lock-approved` on one admission PR. Not ready yet | A live node may use the rules; first manifest |
| 3 | #126, #152 | Outside review of the economics, before the freeze | Mainnet emission sign-off |
| 4 | Red-team window | Length, restart rule, bounty funding | Mainnet date |

## 6. Not on the critical path

- **Candidates to close:** #56 (landed through #185 and #334); #262 (done in #280); #64 (retired by RFC-004); #61 (the legacy-schedule Aeneas spike, continued in #80).
- **The work they waited for has merged, so check each and close it:** #92 and #142 (emission re-lock, #422).
- **Waits for its first use:** #57 (`from_canonical` in Mersenne31 decoders). No decoder reads such an element yet.
- **Parked drafts:** #78 and #109 (RFC-005), #131.
- **Old drafts closed on 2026-12-25:** their branches are kept. The ideas worth keeping are in #183 and #189 (from #194) and #157 (from #103).
- **Verified-toolchain evaluation:** #274 asks whether Anthropic's Rattle (a research preview that proves an x86-64 Linux process down to its executable bytes, including inline SIMD; unmaintained and not security audited) is worth an experiment on the public-input §8(b) verification workloads: `SLH-DSA` verification for the #65 benchmark, `BLAKE3` and `SHA3-256`. No secret is handled there, and proved SIMD code is where Rattle is strongest. Any result is a benchmark reference or a differential oracle outside consensus, starting no earlier than node slice N0. It changes no §8 admission rule, and Lean 4 stays the gate. The 2026-12-25 trial in [`verification/slh-verify-aeneas`](../verification/slh-verify-aeneas/README.md) took another route: a small Rust verifier, translated to Lean and proved to follow FIPS 205 for any hash functions. No node code uses it, and proving the primitive stays optional.
- **Research and tracking issues with no code due:** #68, #71, #94, #99, #104, #105, #108, #110, #127, #132, #141, #144, #149, #151, #154–#158, #161–#163, #165, #167, #169, #174, #176, #177, #180, #183, #184, #189, #190, #195, #198.
