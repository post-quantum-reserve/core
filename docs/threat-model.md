# Threat Model — Continuon Layer 1 and this repository

- **Status:** Pre-launch: no coin exists yet, no public network runs, and no funds are at risk.
- **Purpose:** Who might attack, what must never break, and what we do not defend against. Written for people, AI reviewers and automated scanners such as Codex Security. It is a place to start, not the edge of what to look at: attacks that it misses count as much.
- **Aegis has its own model:** [section 8 of its specification](../aegis/phone-verifier.md#8-threat-model-and-claims) says which attackers it considers, and the [eleven promises](../aegis/promises.md) say what must always hold. Read both before you review [`aegis/`](../aegis/) or `crates/aegis-*`. [`aegis/threat-model.md`](../aegis/threat-model.md) belongs to an older design that is on hold.
- **Precedence:** This page is not binding. [`CONSTITUTION.md`](../CONSTITUTION.md) wins over it, and so do [`ARCHITECTURE.md`](../ARCHITECTURE.md) and the specifications it links to.
- **How it stays current:** [section 8](#8-keeping-this-page-current).

---

## 1. System Overview & Critical Assets

### Every program, and where it is covered

`scripts/repo_lint.py` fails if a directory of the repository is missing from this table, or if a row names one that is gone. It cannot tell whether the text is good.

| Directory | What it is | Threats |
| --- | --- | --- |
| `crates/core-types` | Candidate consensus rules: emission, encodings, Merkle trees, difficulty, chain work, block weight | Covered: §2 to §5 (A1, A2, A4, A5) |
| `crates/node` | Block storage, block and spending rules, waiting transactions, peer-to-peer network | Covered: §2 to §5 (A1 to A5, P1, P2) |
| `crates/node-cli`, `crates/devnet` | `pqr-node`, which runs a node and connects to others, and a local test network | Covered: §4 (P1, P2, P3, P8) |
| `crates/node-rpc` | Interface for miners, wallets and shops on the same computer | Covered: §4 (P3, P4) |
| `crates/wallet`, `crates/wallet-online` | Keys and the offline signer, and the wallet commands that ask a node | Covered: §4 (P3, P4, P5, P7) |
| `crates/mining-pool` | Pool, its public log, its audit and a test miner | Covered: §4 (P3, P6) |
| `crates/aegis-check`, `crates/aegis-chain`, `crates/aegis-qr`, `crates/aegis-report`, `crates/aegis-trezor`, `crates/aegis-jni`, `crates/aegis-cli`, `aegis/android` | The Aegis phone app, the Rust code in it and its command line | Covered: the Aegis model linked at the top |
| `tools/genesis-beacon` | Computes and checks the values of the first block | Covered: §4 (P8) |
| `.github`, `scripts` | CI gates, review counting, release builds and the credit ledger | Covered: §2 to §5 (A6, P7) |
| `lean`, `verification`, `vectors` | Locked rules, their proofs, proofs about the Rust code, and the test vectors that tie both together | Covered: §3 and §5 (A6) |
| `crates/crypto-diff`, `crates/decoder-fuzz`, `crates/work-harness`, `crates/aegis-trezor-emulator` | Tests of other code. A test that cannot fail hides a flaw | Covered: §4 (A6) |
| `crates/adversary-sim`, `crates/pq-bench`, `crates/slh-verify` | Simulations, benchmarks and a trial verifier | Out of scope: offline, and used at most by tests. That changes once something people run depends on them |
| `hardware/gpu`, `hardware/fpga` | Open mining designs | Out of scope: they decide nothing about validity, and a wrong result fails the node's check. Who gets fast hardware first is in §4 |
| `tools/archive-check`, `tools/block-space`, `tools/codec-check`, `tools/hash-margins`, `tools/launch-numbers`, `tools/node-costs`, `tools/research`, `tools/self-verify`, `tools/timestamp-sim`, `tools/wallet-latency` | Calculators and second readers of our formats, run by hand | Out of scope: no program that people run depends on their output |
| `aegis/payments`, `aegis/trezor` | Aegis test bed, an early proof trial and notes on the Trezor protocol | Out of scope: none of it is in the app |
| `docs`, `rfcs`, `lessons`, `benchmarks` | Text and measurements | Out of scope: no program runs from them. A misleading text is an ordinary finding |

### Critical Assets

1. **Monetary & value-conservation integrity:** Deterministic emission schedule with a hard 21M supply cap, strict `sum(outputs) <= sum(inputs) + subsidy` conservation (coinbase bounded by subsidy + fees), and zero unbacked inflation or arithmetic wraparound.
2. **Cryptographic & Merkle binding soundness:** Post-quantum, hash-only Layer 1 (zero elliptic curves, discrete-log assumptions, lattices, or trusted setups), canonical wire encodings, and strict domain separation across Merkle leaves, internal nodes, padding sentinels, sighashes, and `scheme_id` dispatch.
3. **Consensus determinism & availability:** Identical consensus behavior across debug and `--release` builds, platform-independent decoding and arithmetic, and bounded CPU/memory verification work against DoS.
4. **Verification-gate & governance integrity:** Integrity of CI gates (`G0` license audit, `G1` Spec-Lock, `G2` Lean 4 standard-axiom proofs and byte-for-byte vector parity, `G3` Rust debug + release tests), [`LEDGER.json`](../LEDGER.json) accounting, and GitHub Actions workflow/token isolation.
5. **Keys and payments:** a wallet's seed, and a signer that signs only what its owner saw.
6. **A node's view of the network:** it finds the chain with the most work, although others may want to hide it.

---

## 2. Entry Points & Untrusted Inputs

### Consensus & Decoding Boundaries (`crates/core-types/`, `crates/node/`)

Treat every caller, network peer, block, and transaction payload as untrusted and adversarially crafted:

- **Block headers & difficulty inputs:** 144-byte baseline header fields (`nonce`, `prev_hash`, `tx_merkle_root`, `witness_commitment_root`, `timestamp_u64`, `n_bits_u32`, `version_u32`), `MTP-11` timestamp windows, and 256-bit ASERT difficulty state.
- **Transactions, UTXOs & witnesses:** Input/output lists, atomic `Amount` (`u64`) values, coinbase/subsidy/fee claims, spend templates, `scheme_id` tags, `SLH-DSA` public keys and 7,856-byte signatures, and serialized byte slices.
- **Merkle proofs & field elements:** Arbitrary `leaf_bytes`, `leaf_index`, untrusted prover-supplied `leaf_count` (must come from committed header/transaction data instead), sibling digests, and 32-bit Mersenne31 wire values.
- **Expected input hazards:** Arbitrarily large lengths, zero-length/empty inputs, trailing bytes, non-canonical representations, out-of-range indices, integer overflow inputs, and malformed cryptographic encodings.

### Programs people run

- **Peers:** every byte on a peer-to-peer connection, and the addresses that peers pass on ([`p2p-wire.md`](./p2p-wire.md)).
- **The local interface:** requests to the node's RPC server and to the pool, also from a web page in a browser on the same computer ([`node-rpc.md`](./node-rpc.md)).
- **What a wallet reads:** signing requests, wallet and scan files, typed addresses and recovery text, and every answer of its node ([`wallet-format.md`](./wallet-format.md)).
- **The pool:** shares from miners, and the log and jobs that a miner or auditor reads from a pool ([`mining-pool.md`](./mining-pool.md)).
- **Files of a node** after a crash, a full disk or damage ([`running-a-node.md`](./running-a-node.md#2-stopping-and-restarting)), and the launch values it is started with.

### Public Fork PRs & Supply Chain (`.github/workflows/`, `scripts/`, `Cargo.toml`, `lean/*/lakefile.*`)

External contributors and autonomous agent swarms submit PRs from public forks:

- **Untrusted PR inputs:** Code diffs, PR titles, PR bodies, PR comments, branch/ref metadata, Cargo dependency additions, `build.rs` build scripts, proc-macros, and Lean `lakefile.lean` / `lakefile.toml` scripts.
- **CI execution context:** [`.github/workflows/ci-gates.yml`](../.github/workflows/ci-gates.yml) triggers on `pull_request` targeting `main` with `permissions: contents: read`. Build scripts (`build.rs`, proc-macros, Lake builds) execute untrusted code during CI runs; `on: pull_request` runs workflow definitions and checked-out scripts from the candidate PR tree, so read-only credentials limit GitHub write blast radius without making PR-controlled policy verdicts trustworthy.

---

## 3. Trust Boundaries, Security Assumptions & Phase 0 Scope Limits

### Boundary 1: Wire Input → Consensus Primitives

- Every consensus check, bounds check, and canonical-encoding validation **must** execute in **both debug and `--release` builds**. Never guard consensus invariants with `debug_assert!` or rely on debug-only overflow traps.
- **Mersenne31 boundary rule ([`mersenne31.rs`](../crates/core-types/src/mersenne31.rs)):** Internal field arithmetic helpers accept any `u32` and call `canonicalize` to prevent release-mode state corruption, **only** as internal arithmetic hygiene. Every wire, serialization, or consensus decoding boundary **must** call `from_canonical` (`a < P`) and reject `a >= P` so no field element has multiple valid encodings.
- **Merkle `leaf_count` commitment boundary ([`merkle.rs`](../crates/core-types/src/merkle.rs)):** `verify_domain_merkle_proof` does **not** authenticate `leaf_count` — distinct counts sharing a tree depth (such as `5` and `8`) accept identical proofs. Every consensus caller **must** derive `leaf_count` from committed header or transaction data covered by PoW or signature, never from the prover.

### Boundary 2: Prototype vs. Admitted Consensus Code

[`ARCHITECTURE.md`](../ARCHITECTURE.md#consensus-admission-rule) §8 says how a rule or a cryptographic primitive is admitted to consensus. **No protocol rule is admitted today:** the list in [`consensus-registry.yaml`](../lean/consensus-registry.yaml) is empty. So all rule code in `crates/core-types` and `crates/node` is a prototype, whatever its proofs and tests show, and no public network may use it yet.

Two helpers must never be called from consensus code, also after admission: `merkle::verify_merkle_proof` and `merkle::test_mix_hash` in [`merkle.rs`](../crates/core-types/src/merkle.rs) use a toy hash and exist for test vectors only.

### Boundary 3: Formal Specs vs. Proofs & Vector Parity

- `*Spec.lean` files and everything of ours they import are G1-locked; proofs belong in `*Proofs.lean` or [`lean/CoreLemmas/`](../lean/CoreLemmas/).
- All non-exempt Lake packages under [`lean/`](../lean/) must build with **zero `sorry` / `sorryAx`**, **zero custom `axiom` declarations**, and transitive axioms strictly within `{propext, Classical.choice, Quot.sound}` verified by `lake exe axioms` (`G2`).
- Rust implementations must remain semantically faithful to the Lean models they mirror and match CI-checked [`vectors/verified_vectors.json`](../vectors/verified_vectors.json), [`vectors/emission_vectors.json`](../vectors/emission_vectors.json) and [`vectors/mersenne31_vectors.json`](../vectors/mersenne31_vectors.json) byte-for-byte.

### Boundary 4: Untrusted PRs vs. Governance & CI

- **G1-locked files:** [`CONSTITUTION.md`](../CONSTITUTION.md), [`deny.toml`](../deny.toml), [`LEDGER.json`](../LEDGER.json), [`INCENTIVES.md`](../INCENTIVES.md), `.github/workflows/*`, the consensus registry and specification manifest, every Lean package's `*Spec.lean`, `Axioms.lean` and Lake configuration, and the scripts G2 judges them with (full list: `G1_GLOBS` in [`scripts/check_review_passes.py`](../scripts/check_review_passes.py)) may not be modified without maintainer `spec-lock-approved` authorization.
- **Trusted-ref enforcement boundary:** Required lock, policy, and Spec-Lock gates are **only** fail-closed against malicious PRs when the enforcing workflow and checker execute from a **trusted base ref** (treating the candidate PR commit/tree strictly as data) and never execute candidate-controlled policy scripts.
- **Zero secrets:** No API keys, private keys, seed phrases, RPC tokens, or credentials may be committed to the repository.

### Phase 0 Scope Limits

- No public network and no coin exists. The node, wallet and pool are prototypes for tests between machines that the tester controls.
- Public PR review findings are publicly visible on GitHub.

---

## 4. Adversary Model (Aligned with `ARCHITECTURE.md` §2)

| ID | Adversary Capability | Threat & Target Component | Mitigations & Verification Anchor |
| --- | --- | --- | --- |
| **A1** | **Rented general-purpose compute** (cloud GPUs/FPGAs, off-peak hyperscaler capacity) | Cold-start or sustained 51% reorgs with zero sunk cost (`RFC-002`, `crates/adversary-sim/`, `crates/node/`) | Two-stage proof of work with `BLAKE3` inside `SHA3-256`, so that chips for other coins do not fit; nonce-first 144 B header; cost model in `a1_rental.rs`. |
| **A2** | **Network partition (40–60% hashrate)** | Difficulty stalls, arithmetic overflow/inversion, or split divergence on rejoin (`RFC-001`, `crates/node/`) | 256-bit integer fixed-point ASERT DAA with checked signed drift, `MTP-11` timestamps, `a2_partition.rs` simulation. |
| **A3** | **Constrained-link / high-latency network** | Structural miner centralization via high orphan rates or large witness propagation (`RFC-001`, `RFC-003`) | `T = 120 s` / `B_max = 2 MiB` baseline, bounded block/witness budgets, `a3_starlink.rs` relay simulation. |
| **A4** | **Quantum & AI-assisted cryptanalysis** | Shor break of signatures, single-hash-family break, trusted-setup compromise (`CONSTITUTION.md` §2, `RFC-003`) | Zero elliptic curves/lattices/trusted setups; stateless hash-only signatures with dual-family `scheme_id` agility (`0x01` `SLH-DSA-SHA2-128s`, `0x02` `SLH-DSA-SHAKE-128s`). |
| **A5** | **Consensus implementation & encoding bugs** | Panics/DoS, integer overflow, debug/release divergence, non-canonical encodings, Merkle forgery (`crates/core-types/`, `crates/node/`) | Release-checked arithmetic and canonical decoders (`from_canonical`), domain-separated depth-checked Merkle, Lean specs/proofs (`G2`), debug + release tests (`G3`). |
| **A6** | **Verification-gate, Lean-soundness & CI supply-chain attacker** | `G0`–`G3` bypass, `*Spec.lean` weakening/vacuity, GitHub Actions script injection / `pull_request_target` abuse, malicious `build.rs`/proc-macro/`lakefile`, candidate-controlled policy scripts, PR prompt injection | `G1` locked-path enforcement and `G2` Lake discovery/`lake exe axioms` (fail-closed against malicious PRs only when the enforcing workflow and checker execute from a trusted base ref treating the candidate tree strictly as data), `cargo deny` (`G0`), read-only `pull_request` permissions, `scripts/generate_leaderboard.py --check`. |

### Attackers of the programs people run

A flaw here can cost one person coins or cut one node off, without breaking a consensus rule.

| ID | Attacker | What must hold | Known limits today |
| --- | --- | --- | --- |
| **P1** | **Hostile peers,** with many addresses and perhaps some hashrate. They hide the chain from a node, use up its memory, disk, processor or bandwidth, or send damaged copies of good blocks | No peer can make a block valid or invalid. Every cost has a limit for the peer and for the whole node, not only for each message. A damaged copy never blocks the good one. A node looks for blocks that its peers hide ([`p2p-wire.md`](./p2p-wire.md) §§8, 10, 11) | Peers that hold each block back for less than about 2 minutes are not noticed. If every seed is hostile, only warnings are left |
| **P2** | **Someone on the network path,** who reads, delays, blocks or changes traffic, or pretends to be any peer or seed | Validity never depends on who sent the data | The first testnet uses plain TCP without authentication. Encryption and authenticated seeds for Mainnet are undecided (OPEN-1, OPEN-11) |
| **P3** | **Another program or user on the same computer,** or a web page in its browser | The interface listens on this computer only and refuses requests from web pages. No method reveals a key or spends a coin | There is no password. Any local program can call it, or answer in its place while the node is off |
| **P4** | **A lying node or a false signing request** that tries to change who is paid or how much, or to hide the fee | The signer trusts nothing in the request. It works out change and fee itself, shows every payment and refuses another network. A false input amount makes the signature invalid ([`wallet-format.md`](./wallet-format.md) §4) | The wallet believes its node about balances and about which payments arrived, so a payee who controls the node can get an owner to pay twice (§7 there) |
| **P5** | **A thief of the wallet file or the seed** | The seed never leaves the wallet's own commands and file, and the signer contains no network code | The file is not encrypted, because test coins have no value. Mainnet wallets need encryption |
| **P6** | **A dishonest pool operator, or a dishonest miner in a pool** | The pool never holds a coin. The log and its audit show missing or false payments ([`mining-pool.md`](./mining-pool.md) §§1, 7) | A miner without a node has to trust the operator. No program shows that miners are given different logs. A miner can throw away the blocks it finds (§8 there) |
| **P7** | **Someone who changes a dependency, a compiler or a release** | Pinned dependencies and licences (`G0`). Anyone can rebuild a release and get the same bytes ([`reproducible-builds.md`](./reproducible-builds.md)) | No node or wallet release exists. CI compares builds of `pqr-wallet` and the Aegis APK, but not yet of `pqr-node` |
| **P8** | **Someone who gives a node false launch values,** to start it on another chain | The node derives the first block itself and refuses any ID but the expected one | The node does not check the Bitcoin and drand values. That takes [`launch.py`](../tools/genesis-beacon/LAUNCH.md) and several independent sources |

### Named threat: one farm gets the first chips (exclusive first-batch chip capture)

**What happens.** The first dedicated chips for our `pow_hash` go to a single operator, because it designed them privately or bought the whole first batch. Everyone else still mines on GPUs and FPGAs. If the operator's hashrate exceeds everyone else's combined, it can find most blocks, collect most of the new coins, and censor or reorganise the chain until enough competing hashrate arrives. Unlike the renter of A1, it owns its hardware and can keep its lead for months.

**Why it is plausible.**

- With the current inputs of [`a1_rental.rs`](../crates/adversary-sim/src/a1_rental.rs), a dedicated chip does about 315 times the hashes per watt of an RTX 4090 GPU and about 56 times those of a tuned FPGA miner `[estimate]`. None of these rates is measured on our proof of work yet (#95). An operator with `M` times the hashrate of all other miners finds about `M / (M + 1)` of the blocks if it mines honestly `[computed]`. Once `M > 1` it can ignore rival blocks and take all of them.
- The rule is public, so chip design can start as soon as it is final. Tari's mainnet [went live on 6 May 2025](https://github.com/tari-project/universe/blob/main/CHANGELOG.md), and one maker [announced a dedicated chip](https://www.goldshell.com/goldshell-to-launch-the-first-asic-miner-for-tari-xtm) for its SHA3-based lane that September.

**What limits it.** The main mitigation is open chip, FPGA and GPU designs before launch (#95). They lower the cost for a second supplier, but give nobody foundry capacity or a place in the queue. The `BLAKE3` step keeps out chips built for plain SHA3-256 coins, not chips built for ours. The difficulty rule and a hard first difficulty keep issuance near schedule and do not change anyone's share.

**Residual risk.** Consensus cannot prevent this or reliably detect it, because an operator can spread its blocks over many `miner_tag` values and addresses. How many coins are exposed depends on how long the lead lasts and on the emission schedule (#126).

---

## 5. High-Priority Review Areas (What to Flag)

### `crates/core-types/` and `crates/node/`

- **Panics & DoS on untrusted bytes:** Any `unwrap()`, `expect()`, unchecked indexing (`slice[i]`), panicking `split_at`, unbounded allocations (`Vec::with_capacity` from wire lengths), unbounded recursion/loops, or un-metered signature/Merkle verification work.
- **Arithmetic & debug/release divergence:** Unchecked `+`, `-`, `*`, `/` on supply/fees/weights/heights/targets, shift counts `>= bitwidth`, truncating or sign-changing `as` casts, `debug_assert!`-only invariant enforcement, or nondeterminism (floats, `HashMap`/`HashSet` iteration order, platform-dependent `usize` serialization).
- **Non-canonical encodings & malleability:** Calling `mersenne31::canonicalize` instead of `from_canonical` at decoding boundaries, failing to enforce `compress(expand(n_bits)) == n_bits`, accepting non-minimal varints, or ignoring trailing bytes in decoders.
- **Merkle, sighash & domain-separation flaws:** Missing `0x00` leaf / `0x01` node / `0x02` padding sentinel separation, last-leaf duplication (CVE-2012-2459), accepting `leaf_count` from the prover (Boundary 1), missing proof-length check (`proof.len() == expected_merkle_depth(leaf_count)`), missing `genesis_hash` replay protection or `scheme_id` binding in sighashes, or calling `verify_merkle_proof` / `test_mix_hash` from consensus paths.
- **Consensus admission & constitutional violations:** Importing unverified consensus logic into `crates/node/` without satisfying [`ARCHITECTURE.md`](../ARCHITECTURE.md) §8, introducing elliptic-curve/lattice/trusted-setup primitives on L1, or secret-dependent branching/timing in signing/key-handling code.

### Node network, wallet and pool

- **Limits that count one item but not the total:** repeated or slow messages, many connections, or a shared limit that hostile peers use up so that honest ones wait.
- **State that one bad message spoils:** a good block, transaction or address that is refused later because a damaged copy came first.
- **Crashes and full disks:** a write that stops halfway and leaves a store that accepts a wrong chain, or a signer that forgets what it signed.

### `.github/workflows/` and `scripts/`

- **Workflow injection & privilege escalation:** Interpolating untrusted `${{ github.event.* }}` values (PR titles, branches, bodies, commit messages, labels) directly into shell `run:` blocks, introducing `pull_request_target` with untrusted head code checkouts or execution of candidate scripts, widening `permissions:` beyond `contents: read`, using unpinned third-party actions, or exposing secrets to fork PR builds.
- **CI gate & trusted-ref bypasses:** **Flag any required policy, Spec-Lock, or grading gate whose workflow definition or checker script executes from the untrusted PR candidate tree rather than a trusted base ref (treating the candidate commit/tree strictly as data).** Also flag skipping new `lean/<pkg>/` packages in `G2` auto-discovery (e.g., nested directories past `-maxdepth 2` or expanding `axioms_exempt`), masking `lake exe axioms` failures, weakening `G1` locked-path globs or `spec-lock-approved` enforcement, or omitting `--locked` / `--release` from `G3`.
- **Ledger & script integrity:** Arithmetic, `Decimal`, or schema-validation bugs in [`scripts/generate_leaderboard.py`](../scripts/generate_leaderboard.py) (especially silent false-passes in `--check` mode), path traversal, or unsafe subprocess/shell execution in future CI or grader scripts.

### `lean/` and `vectors/`

- Weakening or altering `*Spec.lean` theorem statements, introducing vacuous/contradictory hypotheses or under-constrained predicates, adding `sorry` / `sorryAx` or custom `axiom` declarations, using `@[implemented_by]` / `@[extern]` / `unsafe` escapes, omitting theorems from `AxiomCheck.lean`, or breaking Lean ↔ Rust differential parity against [`vectors/`](../vectors/).

### Dependencies (`Cargo.toml`, `Cargo.lock`, `deny.toml`)

- Adding dependencies with copyleft or unlisted licenses outside [`deny.toml`](../deny.toml), unpinned or git-branch dependencies in consensus paths, or suspicious `build.rs` / proc-macro code executing arbitrary commands or network/filesystem reads.

---

## 6. Historical Vulnerability Classes (Regression Checklist)

[`ARCHITECTURE.md`](../ARCHITECTURE.md) §7 lists the flaws that were found, who found them and what fixed them. Tests must keep each one fixed: Merkle forgery and duplicated last leaves (#46), checks that vanish in release builds (#46), proof-of-work shortcuts and non-canonical `n_bits` (#43), overflow in the difficulty rule (#41), and unspecified spend templates (#50). [`lessons/entries/`](../lessons/entries/) holds the mistakes that reviews and CI found since.

---

## 7. De-Prioritize / Out-of-Scope Noise

Do **not** clutter PRs with findings in these categories unless they introduce a concrete security or CI vulnerability:

- Formatting, naming, or lint style nits already enforced deterministically by CI (`rustfmt` / `clippy`).
- Non-consensus modeling simplifications inside [`crates/adversary-sim/`](../crates/adversary-sim/) or offline timing/allocation helpers in [`crates/pq-bench/`](../crates/pq-bench/) (unless they introduce `unsafe`, supply-chain risks, or are imported into consensus code).
- `merkle::test_mix_hash` and `merkle::verify_merkle_proof` being non-cryptographic or undomained **when strictly confined to Lean ↔ Rust differential vector tests** (flag immediately as high/critical if ever called by consensus or node validation code).
- Generic prose-only hardening advice on [`rfcs/`](../rfcs/) without a concrete attack vector, failure input, or spec contradiction (see [`REVIEW.md`](../REVIEW.md) §2.5 and [`SECURITY.md`](../SECURITY.md)).

---

## 8. Keeping This Page Current

1. **A new program needs a row** in the table of §1, or CI fails.
2. **When a review finds a kind of attack that this page or the Aegis model does not cover,** the pull request that fixes it adds the attack here or there.
3. **Someone rereads both models in full** before the public testnet, before the rule freeze and before each Aegis release. At least one other reviewer attacks the code first, without having read them, and compares afterwards ([`REVIEW.md`](../REVIEW.md) §4).

Keep it short, and link to a specification instead of repeating it. Do not describe an unfixed flaw here that [`SECURITY.md`](../SECURITY.md#where-to-report) asks to report privately.
