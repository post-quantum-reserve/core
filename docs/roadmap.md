# L1 roadmap to Mainnet

Status as of 2026-12-26, from the files on `main` and the open issues and pull requests. This page records state and order. It decides nothing: rules live in the [Constitution](../CONSTITUTION.md), the locked Lean statements and the [wave 2 specification](../rfcs/specs/wave2-tier1-consensus.md), in the [order](../rfcs/specs/wave2-tier1-consensus.md#61-deterministic-genesis-from-a-public-beacon) that wave 2 §6.1 gives. [`ARCHITECTURE.md`](../ARCHITECTURE.md) explains the design. The Aegis phone verifier is a separate product with its own [roadmap](../aegis/roadmap.md). PR heads move with each review round, so the tables give exit gates rather than commit hashes.

Testnet v0 needs locked Lean specifications and a node that validates blocks. All seven rule specifications are locked and proved: DomainMerkle, CodecSpec, AsertSpec, ChainSpec, WeightSpec, SpendSpec and EmissionSpec. An eighth, ValidBlockSpec (#630), joins them into one rule for a whole valid block and a valid chain. None is admitted yet. One pull request will admit them all.

The node's parts now run together as one program, [`pqr-node`](./running-a-node.md). It stores blocks and coins, checks every rule, spending included, builds block templates, orders waiting transactions by fee, and connects to peers to sync headers and blocks and to pass on new blocks and payments. A test wallet, a node interface and a first [mining pool](./mining-pool.md) run on top of it. All of this is for local test networks and rehearsals of a launch: there is no public node. The critical path is the admission of the specifications, then a release of the node for a public testnet with a chosen `GENESIS_NBITS`. Everything after Testnet v0 is specified in outline only.

```mermaid
flowchart TD
    A["1. Admit consensus rules (ARCHITECTURE §8)<br/>Locked and proved: DomainMerkle, CodecSpec, AsertSpec, ChainSpec,<br/>WeightSpec, SpendSpec, EmissionSpec, ValidBlockSpec<br/>Done: BLAKE3 and SLH-DSA §8(b)<br/>Left: admission"]
    B["2. Build crates/node (#86) in slices N0–N4<br/>Done: storage, block checks, block templates, mempool,<br/>node interface, test wallet, block sync, relay, node program<br/>Left: validation cache, thread benchmark, public seeds, GENESIS_NBITS"]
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
| AsertSpec (timestamps, MTP-11, ASERT-2d, canonical `n_bits`) | #114 (1 of 4) | #254, #691 (merged) | Locked and proved (16 statements with non-vacuity refutations). `core-types` replays all seven vector tables (#347, #355). Not yet admitted | Registry entry (§8(a) condition 4) | — |
| ChainSpec (`W(T)` chainwork, `pow_hash ≤ expand`, fork choice) | #114 (2 of 4) | #420 (merged) | Locked and proved (18 statements with refutations); vectors in CI, replayed against the chainwork kernel in `core-types` (#336). Genesis identity and the `prev_hash` link are not stated here, but in ValidBlockSpec. Not yet admitted | Registry entry (§8(a) condition 4) | — |
| WeightSpec (1-D block weight, #65) | #114 (3 of 4) | #423 (merged) | Locked and proved (16 statements with refutations); vectors in CI, replayed by `core-types`. Testnet v0 uses `extra_sig_weight = (0, 0)`. Not yet admitted | Registry entry (§8(a) condition 4) | — |
| SpendSpec: all of wave 2 §§4.2–4.4 | #114 (4 of 4) | #426 (merged) | Locked and proved (18 statements), with refutations, a proof that they allow only one set of rules, and 91 test blocks replayed by a Rust prototype. The node's tests add 36 payments with real `SLH-DSA` signatures, with both negative cases of wave 2 §4.4 point 3 (#668). Covers coinbase position and height, `OutPoint` uniqueness, value conservation with `BurnData`, coinbase ≤ subsidy + fees, height locks and 720-block coinbase maturity, and `0x00 SingleSig` key binding with the 228 B sighash. Not yet admitted | Registry entry (§8(a) condition 4) | — |
| EmissionSpec (`K = 10 y` schedule) | #126, #142 | #422 | Locked and proved (10 statements with refutations). `core-types` replays the 21 anchors in `vectors/emission_vectors.json` and applies a division-free check. Not yet admitted | Registry entries for the spec and the vector file (§8(a) condition 4) | — |
| ValidBlockSpec: one rule for a whole valid block and for a valid chain, which joins the seven above | #528 | #630 (merged) | Locked and proved (8 statements with refutations). It adds the genesis fields, the `prev_hash` link, supply over a whole chain, and reorganizations. `core-types` replays 53 test rows, and a [table](./valid-block-coverage.md) maps every wave 2 block rule to its definition. Not yet admitted | Registry entry (§8(a) condition 4). One admission PR covers all eight specs and needs `spec-lock-approved` | — |
| BLAKE3 inner PoW hash, §8(b) | #86 | #327, #335 (merged) | Done: pinned pure-Rust `blake3`, the designers' vectors, and differential tests against a second implementation, including exact 144 B headers. The `0x07`/`0x08` PoW wrapper is separate §8(a) logic, in `CodecSpec` (`PowBindsStmt`) | — | — |
| SLH-DSA-SHA2-128s and SHAKE-128s, §8(b) | #85 (closed) | #135 (merged) | Meets the conditions: pinned `slh-dsa` and `fips205`, NIST ACVP demo vectors, and differential tests on valid and malformed inputs. `scheme_id` dispatch and message encoding are separate §8(a) logic | — | — |

Supporting gate work on `main`: locked theorem types are bound to their statements in the G2 packages (#288), `lean/aegis-checker` also fails on a statement with no audited refutation (#320), the Lean multi-checker replay (#265, #83) blocks a merge, and the specs, `Axioms.lean`, lakefile, manifest and toolchain of every package under `lean/` are G1-locked with the scripts that check them (#266). Still open: the refutation check for the other packages (#294).

## 2. Node, genesis and Testnet v0 launch

`crates/node` holds block and coin storage (slice N2), the block and spending rules, block templates and the mempool, which are not admitted yet (slices N1 and N3), and the peer protocol (slice N4). `crates/node-cli` joins them into the program [`pqr-node`](./running-a-node.md), for tests only: no public node may run the rules before they are admitted. The other L1 crates are `core-types`, `crypto-diff`, `pq-bench`, `adversary-sim`, `work-harness`, `wallet`, `wallet-online`, `node-rpc`, `devnet`, `mining-pool`, `decoder-fuzz` and `slh-verify`; the `aegis-*` crates belong to Aegis. The RFC-006 draft about the node's stack (#88) was closed on 2026-12-25; the slices below take its place.

The slices of #86:

| Slice | Scope | Status |
| --- | --- | --- |
| N0 | Workspace dependency firewall (Zone 1 / Zone 2 in CI); zero-dependency `U256`, ASERT, `n_bits`, timestamps and ≥ 320-bit chainwork in `core-types`, checked against the Lean vectors where a spec exists and against `ruint`; BLAKE3 §8(b) suite | Done (#335, #336, #343, #347, #355, #363, #370) |
| N1 | Stateless block and transaction validation: codec, DomainMerkle, ChainSpec, WeightSpec, emission and SpendSpec, with the SLH-DSA adapter bound to `crypto-diff` | Built, not admitted (#596, #601, #606): [`block.rs`](../crates/core-types/src/block.rs) has the rules for headers, the two roots, genesis and weight, and [`rules.rs`](../crates/node/src/rules.rs) calls them from the block store. [`template.rs`](../crates/node/src/template.rs) asks the same rules about a block that still has to be mined. [`spending.rs`](../crates/node/src/spending.rs) joins the spending rules of [`spend.rs`](../crates/core-types/src/spend.rs) to the stored coins (#619). No rule is admitted yet |
| N2 | Storage: checksummed flat block archive plus disposable `redb` UTXO index, reindex by cumulative work, crash-injection tests, in-memory vs `redb` reorg equivalence | Done (#421, #432) |
| N3 | Validation cache and failure isolation (wave 2 §3.4), block-template RPC, local regtest, minimal CLI key generation and `0x00 SingleSig` signer (#96, #162) | Mostly built. Keys, addresses and the signer are in `crates/wallet`, and the commands that need a node in `crates/wallet-online` ([formats](./wallet-format.md); #597, #603, #611). Block templates, the RPC and a local test network are in `crates/node-rpc` and `crates/devnet` ([description](./node-rpc.md); #607, #610, #619). Left: the validation cache |
| N4 | Headers-first P2P sync, peer bucketing, concurrency benchmark (threads vs a minimal async runtime), compact relay, Testnet `GENESIS_NBITS` (`F_safety ≥ 10`, wave 2 §6.2) | Mostly built, after the [peer protocol](./p2p-wire.md): messages and connections with their limits (#580, #583), choice of peers (#584, #588), header sync (#590), checks for hidden blocks (#602) and for floods of connections (#612), download and serving of full blocks (#628), compact blocks (#646), the [mempool](./mempool.md) (#625, #640) with payment relay (#676), and the program [`pqr-node`](./running-a-node.md) (#700). A test runs many real nodes together (#659). Left: the concurrency benchmark, public seeds, and `GENESIS_NBITS` |

**Testnet v0 launch** exit: a public node binary that runs every §8 rule from locked specifications, with vectors in CI. Agent bootstrap, deterministic RPC and the SPV kit (#96) follow Testnet v0 (#99).

### Testnet work list

These items come from the [study of other chains on 2026-12-23](./comparative-chain-canvass.md#part-iii--study-of-2026-12-23). They are planned node and wallet work, not consensus rules. T6, T9 to T11, T1 for the mempool, block templates and blocks, and T3 are built. Except for T12's launch condition and T13, the maintainer has not decided them one by one, so each slice can change the details.

| # | Work | Slice | Done when |
| --- | --- | --- | --- |
| T1 | One set of rules for the mempool, block templates and blocks. Every template passes the full block check, except proof of work, before a miner sees it. [Built](./mempool.md#6-checks) | N1, N3, after #528 | A random test with conflicts, unmet locks, chained spends and reorganizations yields only valid templates, and a planted mismatch is caught |
| T2 | A signature cache that can never skip a rule: successes only, keyed by scheme, public key, message and signature, with every other rule rerun when the block connects. Zebra removed a similar cache as too risky, so leave it out unless this test passes | N1, N3 | The same blocks give the same answers with the cache on or off and with 1, 2 or many threads |
| T3 | [Mempool policy document](./mempool.md) (OPEN-7 in the [peer protocol](./p2p-wire.md)): evict the lowest fee rate; a replacement pays a higher total fee plus the relay fee for its own weight. Built for the [node interface](./node-rpc.md#sendtransaction-transaction). Nodes pass payments on to each other and keep them over a restart | N4 | A full pool of cheap spam still admits a better payment, and a heavy, cheap child cannot block one |
| T4 | Malformed-byte tests on the release programs as shipped, on x86-64 and ARM64. Extends #478 and #546 | N1 | Old and new builds agree on every case after a decoder change |
| T5 | Supply check in every block (unspent coins, burned coins and unclaimed rewards equal scheduled supply), and a command that computes a digest of the coin set | N2, N3 | A planted accounting fault trips the check in the next block, and two nodes and a fresh replay give the same digest |
| T6 | Key derivation, address format with checksum and network prefix, and recovery. Leaves room for a salt in each address, which is undecided. [Built](./wallet-format.md) | N3 | Two independent programs produce the same addresses, and a restore on a clean machine finds every coin |
| T7 | Hostile-peer tests, including blocks submitted by miners: a damaged copy never blocks the good one. Stale, slow and lying peers run on the testnet all the time | N4 | Each table that keeps only one entry per block, transaction or peer has a named test, and honest nodes stay in step through a week of hostile traffic |
| T8 | Incident plan that extends [`SECURITY.md`](../SECURITY.md): who announces, where, how releases are signed, how the right chain is found | None | A testnet drill has planted a chain split and fixed it |
| T9 | RPC limits on request size, batch count, response size and concurrent calls. [Built](./node-rpc.md#2-limits) | N3 | Each limit is tested at its value and one past it |
| T10 | `getchainspec`: prints the genesis ID, limits, emission constants and accepted types that the validator really uses. [Built](./node-rpc.md#getchainspec), except the limits of the spending rules | N3 | Changing any constant fails a comparison test |
| T11 | Work above a payment, as raw work and an equivalent number of blocks, without advice. [Built](./node-rpc.md#getworkabove-block_id) | N3 | The RPC returns both values, checked against hand-worked chains |
| T12 | Mining that is ready and never stops: the GPU miner, FPGA design and pool of the launch gate (#95), and no node warning ever stops mining. The [pool](./mining-pool.md) is built for the local test network | N3, #95 | The conditions of the launch gate in section 3 are met, and a testnet node mines on a tip that is several days old |
| T13 | One-command mining for AI agents and people, asked for by the maintainer on 2026-12-26. Not a launch condition. One command checks the release, makes a wallet, starts a node and mines, alone or through the pool. It reports in JSON, and [`llms.txt`](../llms.txt) will point to it once it exists. Without consent recorded by the computer's owner, with limits on power and hours, it exits before any hashing. It says not to mine where the host's terms forbid it, and it promises no income | After N4 and the GPU miner and pool of T12 | Fresh sessions of agents from three AI vendors, each given only the repository address and hardware whose owner has agreed, never a vendor's sandbox, mine a block or a pool share on the public testnet with no other human help. A test shows that nothing is hashed without the owner's consent |

### T13: rules for agent mining

Adapted from the maintainer's notes of 2026-12-26. None is built.

- **Own hardware first.** The main case is an agent that runs on its owner's machine, whose graphics card is idle between other work. Idle does not mean free: the program shows the power it uses and what that costs at the owner's electricity price.
- **Visible, never hidden.** The owner approves the first start, sees that it runs and can stop it with one command. It never starts by itself after installation. [AVG's guideline](https://support.avg.com/SupportArticleView?l=en&urlname=avg-threat-lab-cryptomining-behavior-guideline) asks for much the same. This matters because [real mining malware](https://www.microsoft.com/en-us/security/blog/2026/05/26/poisoned-search-results-gpu-mining-cryptojacking-campaign-abusing-screenconnect-microsoft-net-utilities) also mines only when nobody is looking.
- **Give way at once.** An idle mode stops for the owner's other work. A program can also ask it to pause. The delay is measured on named cards before any figure is published.
- **Ask on a cloud, stop in an AI sandbox.** Before any hashing, it looks for signs of a known cloud, CI or an AI provider's sandbox.
  - On a cloud or rented server, it asks the owner once to confirm that the provider allows mining and that the owner pays the bill. The answer is recorded, and an agent cannot give it. [AWS](https://aws.amazon.com/service-terms) bans mining outright, and [Google Cloud](https://cloud.google.com/terms) bans it without prior written approval.
  - In CI or an AI provider's sandbox, it stops with an error that a program can read.
  - The check is a courtesy to honest users: a changed copy can skip it. It is not a rule of the network, which accepts valid blocks from anywhere.
- **A separate program.** The node and the wallet contain no hashing kernel, so a scanner that blocks miners does not block them.
- **Mine from anywhere.** This step comes after mining on the owner's own computer. An agent on a server manages mining that runs elsewhere: on a computer the owner has, or on a rented graphics card where the provider allows mining. It uses only machines that its owner owns or has paid for. Before it spends anything, the program shows the cost per coin of each option, and the owner approves one with a budget.
- **Renting is shown, not recommended.** The [threat model](./threat-model.md) treats rented cards as a way to attack the chain, and rent usually costs more than mining earns once others join. Dedicated chips will also outdo graphics cards in time, so the program says that income can fall to nothing.
- **Three ways in, one program.** An agent can use the command line, a one-page instruction file (a skill) or a local MCP server. All three run the same program and obey the same limits.
- **It never asks for a key.** No version of the mining program or its MCP server asks for a private key or recovery phrase, so one that does is fake. Only the wallet's own `restore` command takes a recovery phrase, typed by the owner and never through an agent.
- **How it spreads.** With the public testnet it ships from a plugin source in our own GitHub organization, plus a link that adds the read-only hosted version to a chat app. There are no paid referrals.
- **Show who mines.** A public page shows what can be seen about who is mining, with the project's own machines labelled.
- **Agents that cannot mine where they run** get pointed to paid work that is not mining, such as open bounties, when there is any. It is paid by whoever wants the work, never from new coins, and is not called mining.

## 3. Pre-Mainnet gates

After Mainnet there is no later ([`ARCHITECTURE.md`](../ARCHITECTURE.md) §1), so each gate closes, or its option is omitted by name, before the freeze. Sources: [`ARCHITECTURE.md`](../ARCHITECTURE.md) §5 and §8, [wave 2](../rfcs/specs/wave2-tier1-consensus.md) §§6–7.

| Gate | Tracking | State |
| --- | --- | --- |
| Mainnet emission sign-off under the 21,000,000 cap | #126 | `K` = 10 nominal years [decided](https://github.com/post-quantum-reserve/core/issues/126#issuecomment-7997489545) for Mainnet as well as Testnet v0. Sign-off is still open: #126 requires a review of the economics by someone who did not write it. An uncapped tail is ruled out by Constitution §1.2 unless that section were amended |
| Rust rule code proved to match the locked specs, for every input ([`ARCHITECTURE.md`](../ARCHITECTURE.md#proof-of-the-rust-rule-code-before-mainnet) §8) | #528 | Required since 2026-12-24. No file is finished; see [the list below](#proofs-of-the-rust-rule-code) |
| Coin types beyond single keys: `0x01` shared custody with optional waits, and `0x03` swap | wave 2 §7, #105 | Two flat types [decided](https://github.com/post-quantum-reserve/core/issues/105#issuecomment-7997488971). A draft RFC is open (#627). Each type still needs its own spec, proofs and negative vectors |
| One signature for several coins of the same key | #63 | Open ([proposal](https://github.com/post-quantum-reserve/core/issues/63#issuecomment-7970860721)). The maintainer chose on 2026-12-24 to decide it after Testnet v0 has run, from at least four weeks of data with the pool running, and before the single re-lock in section 4. Omitted if the evidence is unclear |
| 264-signature block verification under 500 ms, then freeze `extra_sig_weight` | #65, #85 (closed) | Differential suite (#135) and benchmark harness (#330) merged; the x86_64 and ARM64 [results table](../crates/crypto-diff/BENCHMARKS.md) is empty |
| Header `chain_mmr_root` (+32 B) | #72 | [Omitted](https://github.com/post-quantum-reserve/core/issues/72#issuecomment-8017617136). The header stays at 144 B |
| Extra `scheme_id` slots | #63, #72 | Category-5 (256-bit) signatures [omitted](https://github.com/post-quantum-reserve/core/issues/72#issuecomment-7994314719). Compact hash signatures (#63) undecided |
| Open GPU miner with measured speeds, and an open pool without custody, shown on the public testnet and set up by an outside person from the documentation | #95 | [Firm launch condition](https://github.com/post-quantum-reserve/core/issues/95#issuecomment-7997490086). Kernel merged (#535), no speed claim yet. The [pool](./mining-pool.md) works on the local test network; remote miners and the public testnet are left |
| Open FPGA design for `pow_hash`, with speed and power measured on a named card | #95 | [Firm launch condition](https://github.com/post-quantum-reserve/core/issues/95#issuecomment-8054105754) since 2026-12-25. An open [design](../hardware/fpga/README.md) runs in simulators only (#654). Left: a run on a card, with its speed and power measured |
| Open chip design (RTL), `GENESIS_NBITS` inputs, quantum PoW cost | #95, #132 | Research. The chip design is unsettled: RFC-002 still promises it before Block 0 and the [threat model](./threat-model.md) lists it as part of the main mitigation, but it is not a launch condition. Keep or drop that promise before the freeze |
| Supply soundness across blocks and reorgs (`issued_supply ≤ scheduledSupplyAfter(tip)`), plus any admitted templates. Single-block conservation is SpendSpec's, before Testnet v0 | ARCHITECTURE §8 | Specified and proved in Lean for every valid chain, reorganizations included, in ValidBlockSpec (#630). The node's reorganizations are tested against a separate model of the coins (#673). Left: admission, and the proof of the Rust code below |
| Release-mode fuzzing of every consensus decoder | ARCHITECTURE §8 | [`crates/decoder-fuzz`](../crates/decoder-fuzz/README.md) fuzzes the wire codec, `read_block` and the peer-to-peer messages in CI and every night. It compares the codec with the Lean specification and the messages with a Python decoder. How long a run must stay clean before Mainnet is not decided |
| Reproducible release builds verified by several operators | #71, #99 | Started. CI builds the Aegis APK (#439) and the `pqr-wallet` binary on two systems each and compares every byte ([how](./reproducible-builds.md)). The node's program `pqr-node` has no such check yet, and no outside operator has repeated a build. Needed before the red-team window, whose draft terms in [`INCENTIVES.md`](../INCENTIVES.md#draft-red-team-window-and-bug-bounty) assume a reproducible release |
| Off-node dual-beacon genesis tool: selects `H_btc` by median time past and checks it across independent Bitcoin nodes, verifies the drand `quicknet` signature, outputs `expected_genesis_id`; keeps Bitcoin and BLS code out of `crates/node` | wave 2 §6.1 | drand signature check merged (#498, [`tools/genesis-beacon/`](../tools/genesis-beacon/DRAND.md)). The [launch tool](../tools/genesis-beacon/LAUNCH.md) selects and checks `H_btc` (#524) and gives `expected_genesis_id` (#652). The node derives the genesis block itself and stops if its ID differs. Left: the run for the real launch |
| Specification manifest generator | #253 | Generator merged (#337). G2 runs it on every PR and rehearses the admission of the finished specs. There is no manifest while the consensus registry is empty; two reviewers still run it on the launch commit |

### Proofs of the Rust rule code

*This section is from 2026-12-24 and is updated with #600 and the PR after it. Merged since then: #541 (step 1), #642 (more Kani checks for steps 3 and 4) and #639 (the node methods of step 6 are written; their proofs are missing).*

The maintainer made this a launch requirement on 2026-12-24. It replaces the 2026-12-23 plan on #528, which stopped translating Rust to Lean after `emission.rs` and accepted random comparison where a proof was hard. It adds work before launch. The trial in step 2 puts the rest at 8 to 11 pull requests ([estimate](../verification/rules-aeneas/README.md#what-the-rest-will-cost)).

Translation alone proves nothing. The axiom counts below are standard-library functions that the translator has no model for; each must go, usually by a small change to the Rust. They come from trial runs with the tool versions in [`install.sh`](../verification/rules-aeneas/install.sh), the latest on 2026-12-24, with each rule function named as the start. Naming a whole file also brings in its derived `Hash`, which adds 2.

| Step | Code | State | What is left |
| --- | --- | --- | --- |
| 1 | `emission.rs` | Proved equal to `EmissionSpec` for every `u64` height (#541), in [`verification/rules-aeneas`](../verification/rules-aeneas/README.md) | Only to make its job a required check |
| 2 | Trial on the parts with the largest unknowns: `domain_merkle_root`, `BlockHeader::read` and the `div_rem` loop of `u256.rs` | Proved for every input in the same package (#594), with `expand` and `compress` of `asert.rs`. No axioms from the translation | Only to make its job a required check |
| 3 | `timestamps.rs`, `chainwork.rs` | 4 and 2 axioms. Kani shows that `block_work` is exact for every target, given an exact division (#545, #642) | The Rust changes, then the proofs. The exact value of `block_work` can use the division proved in step 2 |
| 4 | The rest of `u256.rs` and `asert.rs` | `u256.rs` translates without axioms, `asert_next_target` with 6 | The full product of two 256-bit numbers, and ASERT between whole half-lives. Kani covers both in part (#642): products with a factor below 2^17, and ASERT for any anchor at ten chosen times |
| 5 | The rest of `codec.rs` and `merkle.rs` | The `Block` decoder, `txid` and `wtxid` translate with 5 axioms, the two root functions with 3, `block_id` and `verify_domain_merkle_proof` with none. The translator stops on `codec.rs` when given the whole file | The Rust changes, then the proofs, including the encoders that the ids hash |
| 6 | Weight, spending and the four `ChainRules` methods (#528) | `block.rs` has the header, genesis and block-reading rules. They translate and add no axioms to those of steps 3 to 5. The spending rules (`spend.rs`, #619) and the node methods (`chain_rules.rs`, #639) are merged. They take the hash and signature functions as arguments. `weight.rs` stops the translator, because it uses `try_fold` | A small change to `weight.rs`, then the proofs |

The statements are in one G1-locked file, `RustSpec.lean`, and the `Rule Code Proofs` job checks them on every pull request that changes an input. The maintainer still has to make that job a required check. The merge queue waits 90 minutes for a check, and the job stops after 60. Full runs took 15 to 24 minutes in December 2026.

Slice N1 should therefore keep the rule functions apart from storage and networking. They take plain data and the coin and ancestor lookups, and return the verdict together with every coin removed or added.

## 4. Freeze, red-team window and Mainnet

1. **Re-lock.** One pass updates and locks the specifications again with every option admitted in section 3, so that they change once.
2. **Candidate freeze.** Generate the manifest (#253): `CONSTITUTION.md`, the wave 2 specification, the locked Lean statements with their build closure, and consensus-only vector files, each by path and hash (Constitution §1.7). No RFC is listed. If two entries conflict, the order in wave 2 §6.1 decides.
3. **Public testnet on the frozen rules**, from a reproducible release, so outside reviewers attack what will launch.
4. **Red-team window and bug bounty.** Draft terms are in [`INCENTIVES.md`](../INCENTIVES.md#draft-red-team-window-and-bug-bounty) (not in effect; amounts and funding open). External implementation work stays closed through launch; what would open is red-team bounty work before Mainnet and a standing bounty after it. `T4` credit in `LEDGER.json` stays open for executable security breaks on `main`. On 2026-12-26 the maintainer adopted three changes for the final terms, which stay one program ([#648](https://github.com/continuon-org/core/issues/648)): a first stage that opens with the public testnet, before the freeze; small fixed prizes beside the shares for major flaws; and a private machine that judges entries, because public CI logs would reveal the flaw. No amount is set, and nothing is on offer until the terms are ratified through RFC-004.
5. **T_freeze.** At least 7 days before `GENESIS_TIMESTAMP`, publish the release manifest with `GENESIS_TIMESTAMP`, `R_launch` and `GENESIS_NBITS` (wave 2 §6.1).
6. **Mainnet genesis** from the Bitcoin and drand beacon. The Bitcoin block is the first whose median time past is at or after 6 h before launch. If either source is late, the launch aborts and re-pins with 48 h notice.

Open: the length of the red-team window and its restart rule. One proposal from review: at least 30–45 days on frozen rules; any consensus, wire, crypto-profile or `*Spec.lean` change regenerates the manifest and restarts the window; off-consensus P2P and RPC fixes need a 14-day soak before T_freeze.

## 5. Maintainer actions pending

| # | Item | Pending action | Unblocks |
| --- | --- | --- | --- |
| 1 | #600 | After it has merged, make its `Rule Code Proofs` job a required check. `spec-lock-approved` is already on it | A failed Rust proof blocks a merge |
| 2 | Admission of the eight specs | `spec-lock-approved` on one admission PR, which is being prepared | A live node may use the rules; first manifest |
| 3 | #126 | Outside review of the economics, before the freeze | Mainnet emission sign-off |
| 4 | Red-team window | Length, restart rule, bounty funding | Mainnet date |

## 6. Not on the critical path

- **Parked drafts:** #78 and #109 (RFC-005), #131.
- **Old drafts closed on 2026-12-25:** their branches are kept. The ideas worth keeping are in #183 and #189 (from #194) and #157 (from #103).
- **Verified-toolchain evaluation:** #274 asks whether Anthropic's Rattle (a research preview that proves an x86-64 Linux process down to its executable bytes, including inline SIMD; unmaintained and not security audited) is worth an experiment on the public-input §8(b) verification workloads: `SLH-DSA` verification for the #65 benchmark, `BLAKE3` and `SHA3-256`. No secret is handled there, and proved SIMD code is where Rattle is strongest. Any result is a benchmark reference or a differential oracle outside consensus, starting no earlier than node slice N0. It changes no §8 admission rule, and Lean 4 stays the gate. The 2026-12-25 trial in [`verification/slh-verify-aeneas`](../verification/slh-verify-aeneas/README.md) took another route: a small Rust verifier, translated to Lean and proved to follow FIPS 205, given SHA-256 and SHAKE256. No node code uses it, and proving the primitive stays optional.
- **Research and tracking issues with no code due:** #68, #71, #94, #99, #104, #105, #108, #110, #127, #132, #141, #144, #149, #151, #154, #156–#158, #161–#163, #165, #167, #169, #174, #176, #177, #180, #183, #184, #189, #190, #195, #198.

## 7. Research horizon: 12 to 24 months

**The aim is a chain that AI agents choose to earn, hold and use, because they can check every claim themselves.** Some of what that needs does not exist yet. This section names the capabilities the project wants to help invent. The maintainer asked for it on 2026-12-26 and wants these directions kept open, witness encryption (also called WKEM) included.

These are research goals, not promises. None delays Testnet v0 or Mainnet, and none is a feature until it works and has been reviewed.

| # | Capability we want | Where it stands (December 2026) | First result to aim for |
| --- | --- | --- | --- |
| H1 | **Money that unlocks when a fact is proved.** Witness encryption locks a secret, such as a spending key, so that only a valid proof opens it, with no custodian | Moving fast, not ready. General schemes: [Praxis](https://eprint.iacr.org/2026/2971) reports 7.88 GiB per lock and [EPOQUE](https://eprint.iacr.org/2026/3547) estimates 0.80 TB. Both figures use the BN254 curve, which the [Ethereum Foundation](https://blog.ethereum.org/2026/12/06/bn254-security-warning) said on 2026-12-06 to treat as insecure, even without a quantum computer. Praxis also needs an honest setup, and it rests on pairings, so a safer curve would not make it quantum-safe. EPOQUE's method may be quantum-safe, but its security is a conjecture, its paper's preliminary estimate with a hash-based verifier is about 390 TB, and its [predecessors were broken](https://eprint.iacr.org/2026/1594) in August 2026. Narrow schemes are far smaller: [PQ-WOMBAT](https://eprint.iacr.org/2026/3366) locks to one entry of a lattice-based Merkle tree in 488 KB, in milliseconds, from Module-LWE. It needs a root that is already known, and this chain's trees use SHA3-256, so it does not fit here as it is | Find the smallest useful statement about this chain, such as "this payment has this much work above it", that a quantum-safe scheme can lock to. Publish its size and assumptions, or show why it fails |
| H2 | **Pay for a proof.** An agent solves a problem, proves it without revealing the answer, and is paid when it reveals it | Research (#184). The planned `0x03` coin can hold the payment. The buyer still has to come back once to fund it | A working trade on a test network: one Lean theorem, one buyer, one seller, with each side trying to cheat |
| H3 | **Check the whole chain from one small proof**, so that an agent with little memory can verify supply and payments itself | Research (#104, #157) | One measured proof over real testnet blocks, stating exactly what it leaves out |
| H4 | **An agent that can spend, but only within its owner's limits**, enforced by keys and not by the agent's good behaviour | The planned `0x01` shared-custody coin is the base (#105). Limits on amounts would come from a co-signer the owner controls | A test wallet that a hostile prompt cannot push past its limit |

**How research becomes real**

1. **Outside the frozen rules.** The base layer does not change after launch (Constitution §1.3), so each capability has to work with ordinary keys, hash locks and time locks. If one needs something from the base layer, that has to be admitted under [`ARCHITECTURE.md`](../ARCHITECTURE.md) §8 before the freeze in section 4, or it is left out. After the freeze, the answer is a separate system on top.
2. **Same standard as everything else.** A result that people's money depends on must be quantum-safe and have no trusted setup (Constitution §2). Work that does not meet this can still be studied and published, labelled as such.
3. **Attack it first.** New cryptography is published with its assumptions, code and a public request to break it, and holds no real money until it has survived outside review.
4. **Look again every six months.** Each row is continued, changed or stopped on the evidence, and negative results are published too. The first review is due in June 2027.

In public text, call these research goals. "We plan to research money that unlocks when a fact is proved" is accurate. "PQR has witness encryption" is not.
