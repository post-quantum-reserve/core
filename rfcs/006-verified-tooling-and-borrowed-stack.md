# RFC-006: Verified Rust/Lean Tooling Upgrades & Borrowed Pure-Rust Node Stack

- **Status:** Draft Proposal — Open for Multi-Pass Adversarial Review (Synthesizes [`#63`](https://github.com/post-quantum-reserve/core/issues/63) Pillar B, [`#79`](https://github.com/post-quantum-reserve/core/issues/79), [`#80`](https://github.com/post-quantum-reserve/core/issues/80), and Workstream Issues [`#83`](https://github.com/post-quantum-reserve/core/issues/83), [`#84`](https://github.com/post-quantum-reserve/core/issues/84), [`#85`](https://github.com/post-quantum-reserve/core/issues/85), [`#86`](https://github.com/post-quantum-reserve/core/issues/86), [`#87`](https://github.com/post-quantum-reserve/core/issues/87))
- **Reward Eligibility:** Tier T2 (Tooling / Harnesses / Codec Specs / Prototypes per linked issues), Tier T3 (Ratified RFC Components), Tier T4 (Executable Red-Team Breaks)

---

## Constitutional Compliance Checklist

- [x] **Zero founder/VC premine:** Pure verification & infrastructure specification; preserves 0% genesis premine ([`CONSTITUTION.md` §1.1](../CONSTITUTION.md)).
- [x] **Hard, commodity-verifiable supply cap:** Strengthens automated verification across both Lean 4 kernels and compiled Rust MIR without altering monetary rules.
- [x] **Zero elliptic-curve / Shor-vulnerable assumptions:** Strictly excludes lattices (`ML-DSA`, `ML-KEM`, `FN-DSA`) and elliptic curves; cross-checks only hash-only primitives (`SHA-2`, `SHA-3`/`SHAKE`, `SLH-DSA`).
- [x] **Zero trusted setup:** Zero STARK/SNARK trusted-setup dependencies.
- [x] **Safe for permanent L1 ossification:** Enforces a strict dependency firewall keeping consensus kernel crates (`crates/core-types`) zero-dependency and `#![forbid(unsafe_code)]`.
- [x] **Permissive license compatibility ([`deny.toml`](../deny.toml)):** Every borrowed tool and crate uses `MIT` / `Apache-2.0` permissive licenses compatible with Gate `G0` (explicitly rejecting `CC0-1.0`-only and copyleft dependencies).

---

## 1. Problem Statement, Core Borrowing Doctrine & Two-Zone Workspace Firewall

Building a permanently ossified, post-quantum Store of Value fails if contributors burn engineering cycles reinventing non-PQ node plumbing, hand-writing fragile low-level arithmetic, or relying on single-implementation crypto crates and weak single-kernel CI gates. At the same time, blindly importing third-party Rust crates into the consensus core breaks Lean 4 formalization, Charon+Aeneas Rust-to-Lean extraction ([`#61`](https://github.com/post-quantum-reserve/core/issues/61), [`#80`](https://github.com/post-quantum-reserve/core/issues/80)), license hygiene ([`deny.toml`](../deny.toml)), and clean-room consensus auditability.

`RFC-006` operationalizes [`#63`](https://github.com/post-quantum-reserve/core/issues/63) Pillar B into five concrete engineering workstreams governed by a **Three-Bucket Obsolescence Model** and a **Two-Zone Workspace Dependency Firewall**:

1. **Borrow verification force-multipliers aggressively (disposable CI/oracles):** Modern Lean 4 multi-kernel verification (`lake check --paranoid`, `grind`, `vcgen`), Ethereum Foundation [`Verified-zkEVM/rust-lean`](https://github.com/Verified-zkEVM/rust-lean) mechanical Rust-to-Lean pipelines ([`#80`](https://github.com/post-quantum-reserve/core/issues/80)), AWS `Kani` bit-precise MIR model checking, `cargo-mutants` incremental mutation testing, `EverParse`/`Vest`/`VUPER`-style compositional bijective wire codecs, Cryspen/CE Labs [`celabshq/libcrux`](https://github.com/celabshq/libcrux) ([`#79`](https://github.com/post-quantum-reserve/core/issues/79)), and [`integritychain/fips205`](https://github.com/integritychain/fips205) vs. RustCrypto `slh-dsa`.
2. **Borrow minimal, replaceable pure-Rust runtime components sparingly:** Flat append-only block archives + disposable `redb` UTXO indexing, `ruint` as a Zone 2 differential oracle, and evaluating `std::thread` vs. minimal `tokio` core (`2.1 tx/s`) strictly outside the zero-dependency consensus kernel.

### 1.1 Three-Bucket Obsolescence Model & Multi-Decade AI-Maintenance Posture

Every concrete 2026 crate or tool (`redb`, `tokio`, `libcrux` `<0.1`, `slh-dsa`, `fips205`, `Aeneas`, `Kani`, Lean `v4.35`) will eventually age or be superseded. Under [`RFC-005` (`PR #78`)](https://github.com/post-quantum-reserve/core/pull/78), future frontier AI maintainers can cheaply swap stale crates or synthesize clean-room replacements via non-coercive `client-maintenance` Upgrade Evidence Bundles (UEBs)—**provided** L1 permanence is never coupled to 2026 package internals:

| Obsolescence Bucket | Artifacts Covered | When 2026 Tooling Ages in 2035+ | Design Rule Under `RFC-006` |
| --- | --- | --- | --- |
| **Bucket A — Timeless Protocol Math** | [`crates/core-types`](../crates/core-types), locked `*Spec.lean` statements, `vectors/*.json`, BIP-141/143/152/341 & FIPS 202/205 math | **Zero obsolescence breaks:** a 2035+ AI can discard `crates/node` completely, rewrite it in any stack, and verify against `(genesis_hash, elaborated_spec_term_hash, canonical_vectors_hash)` + mainnet replay | **Zero** external Rust crates (`Zone 1`), **zero** `Mathlib`, strictly elementary `*Spec.lean` types (§2.2) |
| **Bucket B — Disposable Verification & Test Oracles** | Lean `v4.35+` checkers, `Charon+Aeneas`, AWS `Kani`, `cargo-mutants`, `libcrux`, `fips205`/`ruint` differential oracles | **CI-only churn:** never ships in production node runtime or on-disk state; swap tool/oracle cleanly in routine maintenance PRs | Borrow aggressively; isolate nightly/bleeding-edge tools from blocking consensus iteration (§7.2 #7) |
| **Bucket C — Imperative Node Runtime** | `crates/node` storage (`redb`), networking/concurrency, live signature crate | **High operational churn risk** (advisories, abandonment, migration cost, Bitcoin 2013 Berkeley DB-style lock leaks) | Borrow sparingly behind narrow internal traits (`BlockArchive`, `UtxoIndex`, `SigVerifier`, `PeerTransport`), treat DBs as rebuildable indexes over flat block files, and bound transitive crates (§6) |

### 1.2 The Two-Zone Workspace Firewall

| Workspace Zone | Crates Covered | External Crates Allowed? | Safety & Verification Regime | Strictly Excluded Dependencies |
| --- | --- | --- | --- | --- |
| **Zone 1 — Consensus Kernel & Reference Arithmetic** | [`crates/core-types`](../crates/core-types), [`crates/pq-bench`](../crates/pq-bench) *(bench harness)* | **Zero external dependencies** (`[dependencies]` empty in `Cargo.toml`, matching current root [`Cargo.lock`](../Cargo.lock)) | `#![forbid(unsafe_code)]`; deterministic pure Rust; Lean `*Spec.lean` (`G1`) + standard-axiom proof (`G2`) + differential vectors + Charon/Aeneas extraction ([`#80`](https://github.com/post-quantum-reserve/core/issues/80)) + Kani (`G3b`) + `cargo-mutants` (`G3c`) | Any external crate, FFI, `mutants` attribute crates, allocator-heavy serialization, `serde`, network/DB/LLM crates |
| **Zone 2 — Differential Harnesses & Imperative Node** | `crates/crypto-diff` ([`#79`](https://github.com/post-quantum-reserve/core/issues/79), [`#85`](https://github.com/post-quantum-reserve/core/issues/85)), future `crates/node` ([`#86`](https://github.com/post-quantum-reserve/core/issues/86)), [`crates/adversary-sim`](../crates/adversary-sim) | **Permissive pure Rust only** under [`deny.toml`](../deny.toml) (`MIT`, `Apache-2.0`, `ISC`, `BSD-2-Clause`, `BSD-3-Clause`, `Zlib`, `Unicode-3.0`) | `cargo deny check licenses` (`G0`); [`ARCHITECTURE.md` §8(b)](../ARCHITECTURE.md) NIST ACVP + two-implementation differential checks; narrow byte-slice / struct interface into Zone 1 | `CC0-1.0`-only crates (e.g. `rust-bitcoin`), C/C++ FFI DBs (RocksDB/LevelDB), lattices (`ML-DSA`/`ML-KEM`/`FN-DSA`), and **zero** AI/MCP/A2A/evaluator crates in `crates/node` ([`RFC-005` Draft PR #78](https://github.com/post-quantum-reserve/core/pull/78)) |

**Automated Enforcement:** Once Zone 2 crates are introduced, CI MUST verify Zone 1's empty dependency edge set and Zone 2's AI-isolation boundary mechanically via `cargo metadata` (in addition to `G0`).

---

## 2. Workstream 1 — Lean 4 Toolchain Upgrade (`v4.14.0` → `v4.35.0+`) & Multi-Kernel Paranoid Gate `G2`

- **Tracking Issue:** [`#83`](https://github.com/post-quantum-reserve/core/issues/83) · **Coupled Issue:** [`#80`](https://github.com/post-quantum-reserve/core/issues/80) (`Charon + Aeneas` toolchain alignment) · **Builds On:** [Draft PR #81 (`Vero`-style Spec-Lock)](https://github.com/post-quantum-reserve/core/pull/81)

### 2.1 Motivation & Target Toolchain Pin
All four Lake packages currently pin [`leanprover/lean4:v4.14.0`](../lean/formalization.yaml): [`lean/CoreLemmas/lean-toolchain`](../lean/CoreLemmas/lean-toolchain), [`lean/monetary-invariants/lean-toolchain`](../lean/monetary-invariants/lean-toolchain), [`lean/mersenne31/lean-toolchain`](../lean/mersenne31/lean-toolchain), and `lean/open-challenges/lean-toolchain`. Modern `AeneasVerif/aeneas` tracks contemporary Lean 4 (`v4.28+` / `v4.35+`), causing cross-workspace `.olean` incompatibility whenever proof automation or extracted modules sit on mismatched toolchains (as observed in downstream zkVM extraction repos such as `eth-act/zisk-fv`).

Workstream 1 upgrades **every** package under `lean/`, [`lean/formalization.yaml`](../lean/formalization.yaml), [`.devcontainer/post-create.sh`](../.devcontainer/post-create.sh), [`README.md`](../README.md), and [`.github/workflows/ci-gates.yml`](../.github/workflows/ci-gates.yml) in one synchronized commit to **`leanprover/lean4:v4.35.0`** (or the latest verified `v4.35.x`/`v4.36.x` release matching the exact `AeneasVerif/aeneas` commit pinned under [`#80`](https://github.com/post-quantum-reserve/core/issues/80)).

### 2.2 Pure-Kernel Tactic Policy (`grind` / `vcgen` Yes; Native Axioms No)
Upgrading to Lean `v4.35.0+` unlocks major proof-automation improvements—especially `grind` (including fixed-width `BitVec`/`UIntX` translation into `Nat`/`Int` arithmetic) and `vcgen` for imperative/monadic state verification—without expanding the trusted computing base. However, Lean `v4.29+`/`v4.35+` changed how native-evaluation tactics emit axioms:

| Tactic / Feature | Status in Production Proofs (`*Proofs.lean`, `CoreLemmas/`) | Trust / Axiom Consequence | Policy Rationale |
| --- | --- | --- | --- |
| `omega`, `simp`, `decide` (kernel), `grind`, `vcgen` | **Permitted** | Standard axioms `{propext, Classical.choice, Quot.sound}` only | Every proof term is re-checked directly by the kernel and external checkers. |
| `bv_decide`, `native_decide` | **Strictly Forbidden** (enforced by static scanner + kernel axiom audit) | Introduces per-computation native axioms outside the 3 standard axioms (trusts native compiler codegen); rejected by `lake check` | Keeps consensus proofs free of native-compiler soundness assumptions (`#print axioms` stays pure). |
| `bv_decide (solverMode := .counterexample)` | **Permitted strictly offline / uncommitted** | Counterexample synthesis only (never committed in `.lean` modules) | Valuable Red-Team bug-hunter for `U256`/bitvector lemmas before writing kernel-pure proofs. |

> [!NOTE]
> **Elementary `*Spec.lean` Longevity Rule:** While unlocked `*Proofs.lean` files may leverage Lean `v4.35+` automation (`grind`, `vcgen`), every `G1`-locked `*Spec.lean` theorem statement MUST stay strictly elementary, self-contained, and **zero-`Mathlib`** (`Nat`, `Bool`, `List`, `UInt8`, `UInt64`, zero external Lean dependencies or exotic macros) so the frozen genesis specification can be re-checked or mechanically ported across decades of prover evolution.

### 2.3 Multi-Kernel Gate `G2` (`lake check --paranoid`)
Lean `v4.35.0` folds standalone `Comparator` into core as `lake check` and `lake comparator` alongside five bundled external/hardened proof checkers:

- Lean's default C++ kernel + hardened `leanchecker-paranoid`
- `lean4lean` (Lean-implemented checker) and `nanoda` (Rust-implemented external checker)
- `con-leche` (verified checker in Lean) and `con-ron` (verified checker in Rust)

Integrating `lake check --paranoid` into `g2-lean4-axioms` (complementing [Draft PR #81](https://github.com/post-quantum-reserve/core/pull/81)'s `AxiomCheck.lean` statement-type pins and `verify_spec_lock.py` AST/anti-cheat checks) eliminates single-kernel soundness bugs. We also retain `lake exe axioms` and byte-for-byte `lake exe export-vectors` diffs, and optionally stage `lake comparator --paranoid` against `origin/main` `*Spec.lean` challenge files.

### 2.4 Explicit Migration Risks & CI Verification Gate Before Merging
Before the implementation PR under [`#83`](https://github.com/post-quantum-reserve/core/issues/83) marks `lake check --paranoid` blocking in [`.github/workflows/ci-gates.yml`](../.github/workflows/ci-gates.yml), it MUST verify:
1. **`default_target` Completeness:** Every proof/spec module in each Lake package is reachable from the package's `default_target` (`lake check` checks default targets, so orphaned files must not skip `--paranoid`).
2. **Linux `bubblewrap` (`bwrap`) Runner Compatibility:** On Linux, `lake check` uses `bubblewrap` sandboxing; unprivileged user namespaces inside GitHub Actions `ubuntu-latest` containers must be tested live on the PR (if blocked by runner AppArmor/userns policy, document the exact `--from-export` split or runner setting rather than silently weakening CI).
3. **Lean Porting Checks:** Fix any `v4.14.0` → `v4.35.0+` elaborator shifts (`backward.isDefEq.respectTransparency.types`, `constructor` disambiguation warnings → `constructor!`, Bool-based `Decidable` `rfl` changes).
4. **Gate `G1` Approval:** Touching `lean-toolchain`, `lean/formalization.yaml`, or `.github/workflows/ci-gates.yml` requires `spec-lock-approved` and two independent review passes ([`AGENTS.md` §1.7](../AGENTS.md)).

---

## 3. Workstream 2 — AWS `Kani` Model Checking (`G3b`) & `cargo-mutants` CI Gate (`G3c`)

- **Tracking Issue:** [`#84`](https://github.com/post-quantum-reserve/core/issues/84)

### 3.1 Zero-Dependency Mechanism & Scope Boundary
Lean 4 proves properties of mathematical models, while `G3` unit tests check sampled inputs—leaving a classic verification gap over **compiled Rust integer semantics, slice bounds, and release/debug behavior** prior to full Aeneas extraction ([`#80`](https://github.com/post-quantum-reserve/core/issues/80)). Both AWS `Kani` and `cargo-mutants` close this gap **with zero external dependencies added to [`crates/core-types/Cargo.toml`](../crates/core-types/Cargo.toml)**:

- **Kani (`#[cfg(kani)]`):** Harnesses live directly inside [`crates/core-types`](../crates/core-types) under `#[cfg(kani)]`, completely invisible to normal `cargo build` / `cargo test` / `cargo deny` (`Cargo.lock` remains untouched).
- **Mutation Testing (`.config/mutants.toml`):** Repo-level configuration controls exclusions/timeouts externally; **`#[mutants::skip]` crate attributes are explicitly forbidden** in `crates/core-types` so no `mutants` dependency ever enters Zone 1.

> [!IMPORTANT]
> **Strict `§8(a)` Trust Boundary:** AWS `Kani` is **bounded** bit-precise CBMC/SAT model checking over Rust MIR (`Gate G3b`). Passing Kani harnesses proves critical defense-in-depth panic-freedom and arithmetic equivalence over bounded loops/slices, and **never substitutes** for unbounded Lean 4 proofs required before consensus admission under [`ARCHITECTURE.md` §8(a)](../ARCHITECTURE.md).

### 3.2 Initial Kani Harness Matrix (`crates/core-types`)

| Module | Functions Verified | Symbolic Bounds & Properties Checked |
| --- | --- | --- |
| [`mersenne31.rs`](../crates/core-types/src/mersenne31.rs) | `canonicalize`, `is_canonical`, `from_canonical`, `reduce_step`, `fast_reduce`, `add`, `neg`, `sub`, `mul` | **Unbounded full `u32`/`u64` inputs:** zero panics/overflows; `canonicalize(a) == a % P`; `from_canonical(a).is_some() == (a < P)`; **full-`u64` `fast_reduce(x) as u64 == x % P_U64`** (`< P`); field ops match modular specs. |
| [`emission.rs`](../crates/core-types/src/emission.rs) | `epoch_subsidy`, `block_subsidy`, `cumulative_epoch_supply`, `cumulative_block_supply` | **Unbounded full `u64` inputs** (loop capped at `TERMINAL_HALVING_EPOCH = 33`): zero panics/overflows (`HALVING_INTERVAL * epoch_subsidy` + `rem_blocks` additions); `<= MAX_SUPPLY_CAP`; monotonicity (`h1 <= h2 ==> supply(h1) <= supply(h2)`). |
| [`lib.rs`](../crates/core-types/src/lib.rs) | `verify_value_conservation` | **Bounded slices (`0..=8` inputs/outputs):** never panics on `u64::MAX` sums; `Ok(tot)` iff exact `u128` identity `sum_in + subsidy == sum_out` fits in `u64`. |
| [`merkle.rs`](../crates/core-types/src/merkle.rs) | `expected_merkle_depth`, `verify_domain_merkle_proof` | **Full `u64`** `expected_merkle_depth` (`leading_zeros` edge cases `0`, `1`, powers of 2 ± 1, `u64::MAX`); bounded proof length `0..=4` panic-freedom + rejection of `leaf_count == 0`, `leaf_index >= leaf_count`, and mismatched `proof.len()`. |
| Future (`codec.rs`, `u256.rs`) | Wire codecs & `U256`/ASERT | Added alongside Workstreams 4–5 (`decode(encode(x)) == Some((x, &[]))` on bounded byte buffers; full-width carry/borrow checks). |

### 3.3 CI Integration (`G3b` & `G3c`)
- **`g3b-kani`:** Runs `model-checking/kani-github-action` (pinned immutable tag) on PRs touching `crates/`, enforcing per-harness unwinding/timeout bounds so solver timeouts fail visibly rather than skipping silently.
- **`g3c-mutants-diff`:** Installs `cargo-mutants` via pinned `taiki-e/install-action@v2` and runs `cargo mutants --in-diff /tmp/pr.diff -p core-types` on PRs modifying Zone 1 Rust code (handling empty-Rust diffs cleanly), supplemented by a scheduled/manual full-crate `core-types` mutation audit (`>95%` catch target outside documented equivalent mutants in `.config/mutants.toml`).

---

## 4. Workstream 3 — Two-Implementation `SLH-DSA` Differential Harness & NIST ACVP (`crates/crypto-diff`)

- **Tracking Issue:** [`#85`](https://github.com/post-quantum-reserve/core/issues/85) · **Builds On:** [`#79`](https://github.com/post-quantum-reserve/core/issues/79) (`libcrux-sha3` & `libcrux-sha2` vs `RustCrypto`)

### 4.1 Satisfying `ARCHITECTURE.md` §8(b) Without Waivers
[`ARCHITECTURE.md` §8(b)](../ARCHITECTURE.md) states that standardized cryptographic primitives (`SHA3-256`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, and any PoW second hash) may only be admitted into `crates/node` when: **(1)** pinned and `G0`-compliant, **(2)** passing official NIST CAVP/ACVP KATs in CI, and **(3)** **differentially tested in CI on both valid and malformed inputs against an independent reference implementation**. Without a second `SLH-DSA` implementation, RustCrypto `slh-dsa` *(which explicitly warns it has never been independently audited)* would require a maintainer waiver.

Borrowing **[`integritychain/fips205`](https://github.com/integritychain/fips205)** (`Apache-2.0 OR MIT`, `#![no_std]`, zero `alloc`, zero `unsafe`, constant-time keygen/sign) alongside **RustCrypto `slh-dsa`** (`Apache-2.0 OR MIT`) provides two completely independent pure-Rust FIPS 205 codebases inside Zone 2 `crates/crypto-diff`:

| Primitive / Scheme | Implementation A | Implementation B | Additional Oracle | Issue |
| --- | --- | --- | --- | --- |
| `SHA3-256`, `SHAKE256` | `libcrux-sha3` (`MIT`/`Apache-2.0`, portable) | RustCrypto `sha3` | NIST FIPS 202 + `C2SP/wycheproof` | [`#79`](https://github.com/post-quantum-reserve/core/issues/79) |
| `SHA-256` | `libcrux-sha2` (`MIT`/`Apache-2.0`, portable) | RustCrypto `sha2` | [`pq_bench::sha256::sha256`](../crates/pq-bench/src/sha256.rs) + FIPS 180-4 + `wycheproof` | [`#79`](https://github.com/post-quantum-reserve/core/issues/79) |
| `SLH-DSA-SHA2-128s` (`0x01`) & `SLH-DSA-SHAKE-128s` (`0x02`) *(+ optional Category-5 `256s` per [`#72`](https://github.com/post-quantum-reserve/core/issues/72))* | RustCrypto `slh-dsa` | `integritychain/fips205` | Compact SHA-256-attested NIST ACVP FIPS 205 subset + adversarial mutation matrix | [`#85`](https://github.com/post-quantum-reserve/core/issues/85) |

### 4.2 Vector Hygiene & Honest `wycheproof` Coverage Boundary
1. **Compact Offline NIST ACVP Subset (~1–2 MiB vs. ~70 MiB Raw JSON):** Upstream `usnistgov/ACVP-Server` SLH-DSA JSON suites span tens of megabytes across all 12 parameter sets. To keep `git clone` fast and `cargo test --workspace --locked` 100% offline in CI, `crates/crypto-diff` embeds a trimmed deterministic subset of official NIST ACVP `keyGen`/`sigGen`/`sigVer` vectors (covering valid + negative verify cases, empty & non-empty `ctx`, and `HashSLH-DSA`) specifically for genesis schemes `SLH-DSA-SHA2-128s` and `SLH-DSA-SHAKE-128s`, accompanied by a Python extraction script recording upstream commit/tag + SHA-256 checksums of the source ACVP JSON files.
2. **Explicit `C2SP/wycheproof` Boundary:** As verified during design research, Google/C2SP `wycheproof` provides test vectors for `SHA-2`/`SHA-3` (covered under [`#79`](https://github.com/post-quantum-reserve/core/issues/79)) and `ML-KEM`/`ML-DSA`, **not `SLH-DSA`**. Therefore, `crates/crypto-diff` MUST NOT falsely claim Wycheproof SLH-DSA coverage; instead it enforces a deterministic **Adversarial Malformed-Input Matrix**:
   - Cross-verify round-trips (`slh-dsa` sign → `fips205` verify; `fips205` sign → `slh-dsa` verify).
   - Systematic bit-flips across signature `R` randomness prefix, FORS subtrees, and XMSS/hypertree auth paths (asserting identical rejection).
   - Wrong key sizes (`!= 32 B`), truncated/padded signature lengths (`!= 7,856 B` for `128s`), malformed contexts (`ctx` length `0`, `1`, `255`, and `256+` error rejection), pure `0x00` vs. pre-hash `0x01` domain mismatch rejection, and cross-`scheme_id` (`0x01` vs. `0x02`) domain isolation.
   - Zero `deny.toml` waivers and zero C/ASM build flags enabled by default (`libcrux` kept portable unless benchmarked explicitly).

---

## 5. Workstream 4 — Compositional Bijective Wire-Codec Combinators (`lean/wire-codec` + `core-types::codec`)

- **Tracking Issue:** [`#87`](https://github.com/post-quantum-reserve/core/issues/87) · **Discharges:** [`ARCHITECTURE.md` §4.4 & §8](../ARCHITECTURE.md), [`#57`](https://github.com/post-quantum-reserve/core/issues/57), [`#43`](https://github.com/post-quantum-reserve/core/issues/43)

### 5.1 Design Lineage (`EverParse` / `Vest` / `VUPER`)
Wire-format malleability and decoder disagreement are historically catastrophic consensus bugs. Rather than writing bespoke ad-hoc encode/decode proofs per struct, we borrow the compositional **strong-injection + prefix-free surjection** pattern from Microsoft `EverParse`, `Vest` (Verus), and `VUPER` (`arXiv:2608.09094`). Once every primitive and combinator satisfies two compositional laws, arbitrary nested structs (`BlockHeader`, `Transaction`, `SighashPreimage`) automatically inherit **exact bijection, non-ambiguity, and non-malleability** by structural induction.

### 5.2 Core Lean 4 Interface (`WireCodec/CodecSpec.lean`)
Under a new Lake package `lean/wire-codec/` (with standard `Axioms.lean`, `AxiomCheck.lean` statement-type pinning, `ExportVectors.lean`, and `0 sorry` under `{propext, Classical.choice, Quot.sound}`):

```lean
structure BijectiveCodec (α : Type) where
  encode : α → List UInt8
  decode : List UInt8 → Option (α × List UInt8)
  decode_encode : ∀ (a : α) (rest : List UInt8),
    decode (encode a ++ rest) = some (a, rest)
  encode_decode : ∀ (bs : List UInt8) (a : α) (rest : List UInt8),
    decode bs = some (a, rest) → encode a ++ rest = bs
```

*(Note: Representing bytes as `List UInt8` vs. `ByteArray` in the kernel model is explicitly raised for multi-model review in §8 Q4.)* From `decode_encode` and `encode_decode`, a 5-line top-level theorem establishes `decodeExact bs = some a ↔ bs = encode a` (exact whole-buffer round-trip rejecting trailing bytes and guaranteeing zero distinct byte encodings ever decode to the same `a`).

### 5.3 Primitive & Combinator Catalog

| Category | Primitives / Combinators | Canonical Invariant Enforced at Wire Boundary |
| --- | --- | --- |
| **Fixed Primitives** | `u8`, `u32le`, `u64le`, `bytesFixed N` | Exact byte count, explicit little-endian byte order, zero trailing-byte slack |
| **Canonical Primitives** | `compactSize`, `canonicalMersenne31`, `canonicalNBits`, `schemeId` | `compactSize` rejects non-minimal `0xFD`/`0xFE`/`0xFF` encodings; `canonicalMersenne31` enforces `< 2^31 - 1` ([`#57`](https://github.com/post-quantum-reserve/core/issues/57)); `canonicalNBits` enforces `compress(expand(nBits)) == nBits` (`ARCHITECTURE.md` §7 #3 / `#43`); `schemeId` accepts only genesis IDs (`0x01`, `0x02`) |
| **Combinators** | `seq` *(independent & length-prefixed dependent pairs)*, `mapIso`, `vecBounded maxLen`, `refine` | Each preserves `decode_encode` & `encode_decode`; `vecBounded` enforces hard consensus resource caps (`B_max`) |

### 5.4 Initial Consensus Payloads & Rust Alignment
1. **144-Byte Nonce-First `BlockHeader` ([`ARCHITECTURE.md` §3](../ARCHITECTURE.md)):** `nonce[32] ‖ prev_hash[32] ‖ tx_merkle_root[32] ‖ witness_commitment_root[32] ‖ timestamp_u64 ‖ n_bits_u32 (canonical) ‖ version_u32`, structured as a dependent/versioned combinator so [`#72`](https://github.com/post-quantum-reserve/core/issues/72)'s optional `176 B` `header_mmr_root` candidate plugs in cleanly without rewriting codec theory.
2. **Minimal UTXO `Transaction`, `TxIn`, `TxOut`, `Witness` & `SighashPreimage`:** Single-spend P2PKH commitment `H(scheme_id ‖ pk)`, BIP-141/341-inspired `O(1)` intermediate sighash digests committing to `genesis_hash` and `scheme_id`, laying the exact groundwork for the Mainnet canonical-sighash theorem ([`ARCHITECTURE.md` §8](../ARCHITECTURE.md)).
3. **Zero-Dependency Rust Mirror (`crates/core-types/src/codec.rs`) & `vectors/codec_vectors.json`:** Explicit slice-cursor parser (`#![forbid(unsafe_code)]`, zero allocations required for header/fixed validation, Charon+Aeneas-friendly) differentially checked against **both** valid Lean-exported encodings and explicit negative/malformed byte cases (truncated, trailing garbage, non-minimal `compactSize`, `P`, invalid `n_bits`, invalid `scheme_id`).

---

## 6. Workstream 5 — Pure-Rust `MIT`/`Apache-2.0` Node Infrastructure Stack (`crates/node` Blueprint)

- **Tracking Issue:** [`#86`](https://github.com/post-quantum-reserve/core/issues/86) · **Operationalizes:** [`#63`](https://github.com/post-quantum-reserve/core/issues/63) Pillar B

Before writing imperative Testnet v0 node code (`crates/node`), `RFC-006` fixes a **minimal, replaceable** stack inside Zone 2 so runtime choices from 2026 can be cleanly swapped or rewritten from scratch by future `RFC-005` `client-maintenance` AI maintainers without risking chain permanence or consensus splits:

| Node Layer | Borrowed Crate / Specification | License (`deny.toml`) | Role & Architectural Discipline |
| --- | --- | --- | --- |
| **Canonical Block Archive** | Clean-room append-only flat files (`blk*.dat` pattern) | Zero external crate | **Canonical chain permanence:** length-prefixed, checksummed raw `BijectiveCodec` blocks stored outside any DB engine—trivially readable by any 2035+ client or clean-room rewrite. |
| **Disposable UTXO & Header Index** | [`redb`](https://github.com/cberner/redb) | `MIT OR Apache-2.0` | Strictly a **rebuildable index** (`--reindex` from flat block files recovers cleanly from corruption or storage migration); pure-Rust copy-on-write ACID MVCC (zero C++ FFI/RocksDB). **Mandate:** deterministic crash-injection and multi-block reorg-rollback suites before production reliance (acknowledging upstream beta caveats). |
| **256-Bit Fixed-Point Math (`ASERT` & Work)** | Zero-dep `U256([u64; 4])` in Zone 1 + **`ruint`** oracle in Zone 2 dev/test | `MIT` (`ruint`) | Minimal checked `U256` inside `crates/core-types` keeps Zone 1 dependency-free & Aeneas-extractable ([`#80`](https://github.com/post-quantum-reserve/core/issues/80)); differentially tested against `ruint::Uint<256, 4>` in Zone 2 and proved in Lean under `ARCHITECTURE.md` §8(a). |
| **Concurrency & Service Isolation (`~2.1 tx/s`)** | **Option 5A (Default Candidate):** Zcash `zebra`-style pipeline over plain `std::thread` + bounded channels · **Option 5B:** minimal `tokio` core (`net`, `rt-multi-thread`, `sync`, `time` only; no `full`/`tower` sprawl) | `std` *(zero crate)* or `MIT` (`tokio`) | Separates P2P ingestion, stateless verification (PoW + `SLH-DSA` + codec checks), and single-writer contextual UTXO state updates with bounded queues—avoiding async ecosystem bloat unless connection-churn DoS benchmarks prove `tokio` necessary. |
| **Chain Sync, Peer Defense & Compact Relay** | Bitcoin Core P2P / BIP-152 + BCH `aserti3-2d` (by clean spec) | Spec clean-room *(avoid `CC0-1.0` `rust-bitcoin`)* | Headers-first cumulative-PoW anti-DoS sync; ASN/subnet outbound peer bucketing against eclipse attacks; BIP-152 Compact Block Relay + per-`scheme_id` witness-compression metering ([`#65`](https://github.com/post-quantum-reserve/core/issues/65), [`a3_starlink.rs`](../crates/adversary-sim/src/a3_starlink.rs)). |
| **Strict Negative Exclusions** | — | — | **Zero** `CC0-1.0`-only crates, **zero** C++ FFI DBs, **zero** elliptic curves/lattices, and **zero** transitive MCP/A2A/LLM/evaluator dependencies anywhere in `crates/node` (`RFC-005` §2.3). |

### Thin Replaceable Adapter Boundary & Transitive Crate Budget
- **Adapter Traits:** Every Zone 2 dependency MUST sit behind a narrow internal boundary (`BlockArchive`, `UtxoIndex`, `SigVerifier`, `Hasher`, `PeerTransport`), never exposing third-party error types, lock internals, or DB semantics into block validity (preventing Bitcoin's 2013 Berkeley DB consensus-split failure).
- **Transitive Dependency Hygiene:** CI MUST report (and bound by review policy) total transitive crates compiled into `crates/node`, reinforcing low-churn auditability and multi-operator reproducible builds (`RFC-005` §6).

---

## 7. Phased Rollout, Linked Tracking Issues & Tooling Threat Model

### 7.1 Implementation Wave Order

| Wave | Workstream / Issue | Primary Deliverable | Key Dependencies |
| --- | --- | --- | --- |
| **Wave A** *(CI & Verification Bedrock)* | [`#83`](https://github.com/post-quantum-reserve/core/issues/83) · [`#80`](https://github.com/post-quantum-reserve/core/issues/80) · [`#84`](https://github.com/post-quantum-reserve/core/issues/84) | Lean `v4.35.0+` + `lake check --paranoid`; pinned Charon+Aeneas `emission.rs` pipeline; `#[cfg(kani)]` harnesses + `cargo-mutants` `--in-diff` gate | Coordinates with [`PR #81`](https://github.com/post-quantum-reserve/core/pull/81) (`Spec-Lock`) |
| **Wave B** *(Crypto & Wire-Format Guarantees)* | [`#79`](https://github.com/post-quantum-reserve/core/issues/79) · [`#85`](https://github.com/post-quantum-reserve/core/issues/85) · [`#87`](https://github.com/post-quantum-reserve/core/issues/87) | `crates/crypto-diff` (`libcrux` SHA2/SHA3 + `slh-dsa` vs `fips205` + ACVP KATs); `lean/wire-codec` + `core-types::codec` + `vectors/codec_vectors.json` | Wave A Lean version (`#83`); ratifying `RFC-002`/`RFC-003` final constants before Mainnet vectors |
| **Wave C** *(Pure-Rust Testnet v0 Node)* | [`#86`](https://github.com/post-quantum-reserve/core/issues/86) | Zone 1 `U256`/ASERT Lean proofs + `ruint` differential suite; `crates/node` with `redb` crash/reorg suites, `zebra` pipeline, BIP-152 relay, and CI `cargo metadata` firewall | [`#87`](https://github.com/post-quantum-reserve/core/issues/87) (`codec`), [`#85`](https://github.com/post-quantum-reserve/core/issues/85) (`§8(b)` crypto), [`RFC-001`](./001-consensus-and-propagation.md)–[`003`](./003-pq-cryptography-and-privacy.md) constants |

### 7.2 Tooling & Borrowed-Stack Threat Model

| # | Failure Mode / Attack Vector | Concrete Risk | Control Under `RFC-006` |
| --- | --- | --- | --- |
| **1** | **Lean native-axiom smuggling or skipped `default_target`** | A PR uses `bv_decide`/`native_decide` or puts unproved code in a file outside `default_target`, sneaking unsound axioms or unchecked modules past CI. | Static scanner + `lake exe axioms` + `lake check --paranoid` + explicit CI test asserting every `.lean` module under `lean/<pkg>/` is covered by `default_target` (building on [`PR #81`](https://github.com/post-quantum-reserve/core/pull/81)). |
| **2** | **Kani bounded-unwinding false confidence** | Small loop unwinds (`#[kani::unwind(N)]`) or overly broad `#[kani::assume(...)]` silently hide overflow/panic bugs on larger inputs. | Kani is strictly additive (`G3b`), banned from replacing unbounded Lean `§8(a)` theorems; every `#[kani::assume]` requires an inline justification reviewed under `REVIEW.md`. |
| **3** | **Mutation-testing timeout / equivalent-mutant fatigue** | Running full `cargo-mutants` blocks PR velocity or causes reviewers to ignore surviving mutants. | PR CI runs incremental `--in-diff -p core-types` only; external `.config/mutants.toml` only (zero Zone 1 macro crates); weekly sweep monitors overall catch rate. |
| **4** | **Pre-1.0 / small-bus-factor crypto crates or C/ASM divergence (`libcrux` `<0.1`, `slh-dsa` `0.2.0-rc.x`, `fips205`)** | Small maintainer bus factor, unaudited rc releases, or C/SIMD backends cause abandonment, platform divergence, or reproducible-build breaks. | Exact `Cargo.lock` pins, `G0` license checks, portable-Rust default features, narrow `SigVerifier`/`Hasher` adapter traits, two-implementation cross-checking (`libcrux` vs `RustCrypto`; `slh-dsa` vs `fips205`), and NIST KATs in debug + `--release`. |
| **5** | **`redb` crash, beta quirk, or reorg state corruption** | Incomplete write or storage-engine quirk leaves UTXO index inconsistent with canonical tip block. | Canonical `BijectiveCodec` blocks live in immutable append-only flat files (`BlockArchive`); `redb` serves strictly as a disposable, rebuildable `UtxoIndex` (`--reindex`), updated atomically per block apply/disconnect and tested under crash-injection and multi-depth reorgs. |
| **6** | **Zone 1 dependency creep breaking Aeneas** | Convenience PR adds `serde`, `thiserror`, or `ruint` to `crates/core-types`, stalling Charon+Aeneas extraction (`#80`). | Automated `cargo metadata` CI firewall fails any PR adding non-empty `[dependencies]` to Zone 1 crates. |
| **7** | **Zone 2 consensus-leak (2013 Bitcoin BDB lesson) & 2026 toolchain treadmill** | Internal Zone 2 DB/runtime limits leak into block validity, or monthly Lean/`Charon+Aeneas`/nightly/`Kani` churn stalls consensus delivery or 2035 re-verification. | Strict Zone 1 consensus validation + canonical flat-file archive + full genesis-to-tip cross-client replay catches BDB-style splits; volatile nightly/CI tools stay isolated or scheduled until stable while frozen `*Spec.lean` files stay strictly elementary and zero-`Mathlib`. |

---

## 8. Eight Targeted Adversarial Review Questions for Multi-Model Reviewers

1. **Lean `v4.35.0` vs. `v4.36.0` & GitHub Actions `bubblewrap` Feasibility:** Does `AeneasVerif/aeneas` currently target `v4.35.x` or `v4.36.x` without local patches, and can GitHub-hosted `ubuntu-latest` runners execute `lake check --paranoid`'s `bubblewrap` sandbox cleanly (or should CI use an unprivileged export-check split / container configuration)?
2. **Division of Labor Between AWS `Kani` (`#84`) and Charon+Aeneas (`#80`):** Once mechanical Charon+Aeneas extraction + equivalence proofs land for `emission.rs` (and later `mersenne31.rs` / `merkle.rs` / `codec.rs`), which concrete bug classes does Kani still catch independently (e.g., unsafe `rustc` target semantics, `#[cfg(debug_assertions)]` divergence, bounded slice loops) that justify keeping `G3b` long-term vs. restricting Kani to modules not yet extracted by Aeneas?
3. **Committed Trimmed ACVP Subset (~1–2 MiB) vs. Cached Upstream Download:** For `crates/crypto-diff` (`#85`), is committing a SHA-256-attested trimmed ACVP vector subset for `128s` right for `cargo test --locked` determinism, or should CI fetch + hash-verify the full ~70 MiB `usnistgov/ACVP-Server` JSON corpus in a cached CI job while keeping unit tests fast?
4. **`BijectiveCodec` Representation (`List UInt8` vs. `ByteArray`):** In `lean/wire-codec/` (`#87`), proving `decode_encode` / `encode_decode` over `List UInt8` avoids `ByteArray` slice-indexing boilerplate, whereas production Rust `codec.rs` operates on `&[u8]` slices (extracted by Aeneas as `Slice U8` / lists/arrays). Should `CodecSpec.lean` fix `List UInt8` for ergonomic proofs (with an explicit isomorphism to slice indices) or target `ByteArray` directly?
5. **Zone 1 Minimal `U256([u64; 4])` vs. `ruint` Direct Import:** Is implementing ~150 lines of clean-room checked `U256` inside zero-dependency `crates/core-types` and cross-checking against `ruint` (`#86`) strictly better than pulling `ruint` into `crates/core-types`, given `ruint`'s rolling MSRV (`1.90.0`), optional assembly paths, and Aeneas extraction constraints?
6. **Disposable `redb` Index Over Flat Append-Only Block Files:** Keeping raw canonical `BijectiveCodec` blocks in plain append-only flat files while treating `redb` (`MIT OR Apache-2.0`, upstream beta) strictly as a rebuildable UTXO/header index (`#86`) isolates chain permanence from any 2026 storage engine. Beyond crash-injection and multi-depth reorg tests, what specific `redb` corruption, compaction-bloat, or mmap hazards must be stressed—or is another pure-Rust `G0`-compliant embedded KV store safer even as a rebuildable index?
7. **Minimal `std::thread` Node vs. `tokio` + `tower` for a `2.1 tx/s` Chain:** Does importing `tokio` (dozens of transitive crates) provide measurable P2P DoS resilience at `T = 120 s` / `~2.1 tx/s` over a minimal `std::thread` + bounded-channel pipeline (`Option 5A` vs. `Option 5B`), or is async runtime sprawl avoidable 2026 complexity that harms reproducible builds and 30-year maintenance?
8. **2026 Toolchain Treadmill, Crate Bus-Factor & Future AI Client Rewrites (`RFC-005`):** Which bleeding-edge verifiers (`lake check --paranoid`, `Charon+Aeneas`, `Kani`, `cargo-mutants`) should be hard-blocking on every PR vs. isolated/scheduled so nightly/pre-1.0 churn never stalls consensus delivery, and what concrete `BlockArchive`, narrow adapter-trait, and genesis-to-tip replay invariants guarantee a 2035+ frontier AI can swap or rewrite `crates/node` via `client-maintenance` without risking a Berkeley-DB-style split?
