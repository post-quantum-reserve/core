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
2. **Borrow minimal, replaceable pure-Rust runtime components sparingly:** Flat append-only block archives + disposable `redb` UTXO indexing, `ruint` as a Zone 2 differential oracle, and benchmarking bounded `std::thread` vs. minimal `tokio` core strictly outside the zero-dependency consensus kernel.

### 1.1 Three-Bucket Obsolescence Model & Multi-Decade AI-Maintenance Posture

Every concrete 2026 crate or tool (`redb`, `tokio`, `libcrux` `<0.1`, `slh-dsa`, `fips205`, `Aeneas`, `Kani`, Lean `v4.35+`) will eventually age or be superseded. Under [`RFC-005` (`PR #78`)](https://github.com/post-quantum-reserve/core/pull/78), future frontier AI maintainers can cheaply swap stale crates or synthesize clean-room replacements via non-coercive `client-maintenance` Upgrade Evidence Bundles (UEBs)—**provided** L1 permanence is never coupled to 2026 package internals:

| Obsolescence Bucket | Artifacts Covered | When 2026 Tooling Ages in 2035+ | Design Rule Under `RFC-006` |
| --- | --- | --- | --- |
| **Bucket A — Timeless Protocol Math** | [`crates/core-types`](../crates/core-types), locked `*Spec.lean` statements, `vectors/*.json`, BIP-141/143/152/341 & FIPS 202/205 math | **Zero obsolescence breaks:** a 2035+ AI can discard `crates/node` completely, rewrite it in any stack, and verify against `(genesis_hash, elaborated_spec_term_hash, canonical_vectors_hash)` + mainnet replay | **Zero** external Rust crates (`Zone 1`), **zero** `Mathlib`, strictly elementary `*Spec.lean` types (§2.2) |
| **Bucket B — Disposable Verification & Test Oracles** | Lean `v4.35+` checkers, `Charon+Aeneas`, AWS `Kani`, `cargo-mutants`, `libcrux`, `fips205`/`ruint` differential oracles | **CI-only churn:** never ships in production node runtime or on-disk state; swap tool/oracle cleanly in routine maintenance PRs | Borrow aggressively; isolate nightly/bleeding-edge tools from blocking consensus iteration (§7.3 #7) |
| **Bucket C — Imperative Node Runtime** | `crates/node` storage (`redb`), networking/concurrency, live signature crate | **High operational churn risk** (advisories, abandonment, migration cost, Bitcoin 2013 Berkeley DB-style lock leaks) | Borrow sparingly behind narrow internal traits (`BlockArchive`, `UtxoIndex`, `SigVerifier`, `Hasher`, `PeerTransport`), treat DBs as rebuildable indexes over flat block files, and bound transitive crates (§6) |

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
At the draft baseline (`f918beb`), the following Lake packages pin [`leanprover/lean4:v4.14.0`](../lean/formalization.yaml): [`lean/CoreLemmas/lean-toolchain`](../lean/CoreLemmas/lean-toolchain), [`lean/monetary-invariants/lean-toolchain`](../lean/monetary-invariants/lean-toolchain), [`lean/mersenne31/lean-toolchain`](../lean/mersenne31/lean-toolchain), and `lean/open-challenges/lean-toolchain`. Modern `AeneasVerif/aeneas` tracks contemporary Lean 4 (upstream `backends/lean/lean-toolchain` currently pins `v4.36.0`), causing cross-workspace `.olean` incompatibility whenever proof automation or extracted modules sit on mismatched toolchains (as observed in downstream zkVM extraction repos such as `eth-act/zisk-fv`).

Workstream 1 proposes upgrading **every** package under `lean/`, [`lean/formalization.yaml`](../lean/formalization.yaml), [`.devcontainer/post-create.sh`](../.devcontainer/post-create.sh), [`README.md`](../README.md), and [`.github/workflows/ci-gates.yml`](../.github/workflows/ci-gates.yml) in one synchronized commit to **the exact Lean 4 release pinned by `#80`'s `AeneasVerif/aeneas` commit** (currently `v4.36.0`, or the exact `v4.35.x`/`v4.36.x` release verified at `#80`'s pinned commit).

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
Lean `v4.35.0` adds `lake check` and `lake comparator` (a frontend to `Comparator`), and its release toolchain bundles five external/hardened proof checkers that `lake check --paranoid` runs in addition to Lean's own kernel ([Lean 4.35.0 release notes, "Checking Projects with `lake check` and `lake comparator`"](https://lean-lang.org/doc/reference/latest/releases/v4.35.0/#The-Lean-Language-Reference--Release-Notes--Lean-4___35___0-_LPAR_2026-10-12_RPAR_--Highlights--Checking-Projects-with--lake-check--and--lake-comparator); [de Moura, "Lean Now Ships with Verified Kernels"](https://leodemoura.github.io/blog/2026-10-15-lean-now-ships-with-verified-kernels/)). The release notes say the checker sandbox is currently Linux-only, which §2.4 item 2 covers:

- Lean's default C++ kernel + hardened `leanchecker-paranoid`
- `lean4lean` (Lean-implemented checker) and `nanoda` (Rust-implemented external checker)
- `con-leche` (verified checker in Lean) and `con-ron` (verified checker in Rust)

Integrating `lake check --paranoid` into `g2-lean4-axioms` (complementing [Draft PR #81](https://github.com/post-quantum-reserve/core/pull/81)'s `AxiomCheck.lean` statement-type pins and `verify_spec_lock.py` AST/anti-cheat checks) eliminates single-kernel soundness bugs. We also retain `lake exe axioms` and byte-for-byte `lake exe export-vectors` diffs, and optionally stage `lake comparator --paranoid` against `origin/main` `*Spec.lean` challenge files.

### 2.4 Explicit Migration Risks & CI Verification Gate Before Merging
Before the implementation PR under [`#83`](https://github.com/post-quantum-reserve/core/issues/83) promotes `lake check --paranoid` to a blocking check in [`.github/workflows/ci-gates.yml`](../.github/workflows/ci-gates.yml), it MUST verify:
1. **`default_target` Completeness:** Every proof/spec module in each Lake package is reachable from the package's `default_target` (`lake check` checks default targets, so orphaned files must not skip `--paranoid`).
2. **Linux `bubblewrap` (`bwrap`) Runner Compatibility & Negative Control:** On Linux, `lake check` uses `bubblewrap` sandboxing. Hosted GitHub Actions `ubuntu-latest` runner support MUST be treated as **unverified** until the `#83` PR demonstrates **both** (a) a passing check on valid proofs and (b) a deliberately invalid proof (e.g., `sorry` or native axiom) failing as expected under the exact CI command. If runner AppArmor/userns policy requires splitting export from checking (`--from-export`), **both** the export stage and the checking stage MUST be mandatory in CI before promoting the job to blocking.
3. **Lean Porting Checks:** Fix any `v4.14.0` → `v4.35.0+` elaborator shifts (`backward.isDefEq.respectTransparency.types`, `constructor` disambiguation warnings → `constructor!`, Bool-based `Decidable` `rfl` changes).
4. **Gate `G1` Approval:** Touching `lean-toolchain`, `lean/formalization.yaml`, or `.github/workflows/ci-gates.yml` requires `spec-lock-approved` and two independent review passes ([`AGENTS.md` §1.7](../AGENTS.md)).

---

## 3. Workstream 2 — AWS `Kani` Model Checking (`G3b`) & `cargo-mutants` CI Gate (`G3c`)

- **Tracking Issue:** [`#84`](https://github.com/post-quantum-reserve/core/issues/84)

### 3.1 Zero-Dependency Mechanism & Scope Boundary
Lean 4 proves properties of mathematical models, while `G3` unit tests check sampled inputs—leaving a classic verification gap over **compiled Rust MIR integer semantics, slice bounds, and release/debug behavior** prior to full Aeneas extraction ([`#80`](https://github.com/post-quantum-reserve/core/issues/80)). Both AWS `Kani` and `cargo-mutants` close this gap **with zero external dependencies added to [`crates/core-types/Cargo.toml`](../crates/core-types/Cargo.toml)**:

- **Kani (`#[cfg(kani)]`):** Harnesses live directly inside [`crates/core-types`](../crates/core-types) under `#[cfg(kani)]`, completely invisible to normal `cargo build` / `cargo test` / `cargo deny` (`Cargo.lock` remains untouched).
- **Mutation Testing (`.config/mutants.toml`):** Repo-level configuration controls exclusions/timeouts externally; **`#[mutants::skip]` crate attributes are explicitly forbidden** in `crates/core-types` so no `mutants` dependency ever enters Zone 1.

> [!IMPORTANT]
> **Strict `§8(a)` Trust Boundary & Long-Term Division of Labor:** AWS `Kani` is **bounded** bit-precise CBMC/SAT model checking over Rust MIR (`Gate G3b`). Kani MUST NOT be treated as native-codegen coverage or as a substitute for unbounded Lean 4 proofs required before consensus admission under [`ARCHITECTURE.md` §8(a)](../ARCHITECTURE.md). Even after Charon+Aeneas extraction lands, retain Kani on bounded parser/slice and checked-arithmetic contracts not covered by extraction plus selected independent checks on compiled Rust MIR; retire overlapping harnesses only after an explicit coverage-equivalence review.

### 3.2 Initial Kani Harness Matrix (`crates/core-types`)

| Module | Functions Verified | Symbolic Bounds & Properties Checked |
| --- | --- | --- |
| [`mersenne31.rs`](../crates/core-types/src/mersenne31.rs) | `canonicalize`, `is_canonical`, `from_canonical`, `reduce_step`, `fast_reduce`, `add`, `neg`, `sub`, `mul` | **Full fixed-width `u32`/`u64` inputs:** zero panics/overflows; `canonicalize(a) == a % P`; `from_canonical(a).is_some() == (a < P)`; **full-`u64` `fast_reduce(x) as u64 == x % P_U64`** (`< P`); field ops match modular specs. |
| [`emission.rs`](../crates/core-types/src/emission.rs) | Testnet v0 scheduled supply and subsidy after the [§5 re-lock](./specs/wave2-tier1-consensus.md) | Widen before multiplication and addition in `S(h) = floor(C × h / (h + K))`, with `C = 2_100_000_000_000_000` and `K = 2_629_800`. Check zero genesis, monotonicity, `S < C`, and `subsidy(h) = S(h) − S(h−1)` for positive heights. Exercise the 21 anchors and `u64::MAX` with `u128` intermediates. Report the exact bounds each harness discharges. |
| [`lib.rs`](../crates/core-types/src/lib.rs) | `verify_value_conservation` (legacy arithmetic helper only, see §7.2 for live Spend rules) | **Bounded slices (`0..=8` inputs/outputs):** never panics on `u64::MAX` sums; `Ok(tot)` iff exact `u128` identity `sum_in + subsidy == sum_out` fits in `u64`. |
| [`merkle.rs`](../crates/core-types/src/merkle.rs) | `expected_merkle_depth`, `verify_domain_merkle_proof` | **Full `u64`** `expected_merkle_depth` (`leading_zeros` edge cases `0`, `1`, powers of 2 ± 1, `u64::MAX`); bounded proof length `0..=4` panic-freedom + rejection of `leaf_count == 0`, `leaf_index >= leaf_count`, and mismatched `proof.len()`. |
| Future (`codec.rs`, `u256.rs`) | Wire codecs & `U256`/ASERT | Added alongside Workstreams 4–5 (`decode(encode(x)) == Some((x, &[]))` on bounded byte buffers; full-width carry/borrow checks). |

### 3.3 CI Integration & Supply-Chain Pinning (`G3b` & `G3c`)
Per [GitHub Actions secure-use guidance](https://docs.github.com/en/actions/reference/security/secure-use#using-third-party-actions), every third-party CI action used to install or run verifiers MUST be pinned to an **immutable full 40-character commit SHA** (never a moving major-version tag such as `@v2` or an unnamed tag), and the installed tool versions and artifact digests MUST be pinned separately:

- **`g3b-kani`:** Runs `model-checking/kani-github-action@<full-40-char-commit-sha>` with a separately pinned `kani-version` (and verified installer/artifact digest where supported) on PRs touching `crates/`, enforcing per-harness unwinding/timeout bounds so solver timeouts fail visibly rather than skipping silently.
- **`g3c-mutants-diff`:** Installs `cargo-mutants` via `taiki-e/install-action@<full-40-char-commit-sha>` with an exact pinned `cargo-mutants@<version>` and verified release checksum/digest, running `cargo mutants --in-diff /tmp/pr.diff -p core-types` on PRs modifying Zone 1 Rust code (handling empty-Rust diffs cleanly), supplemented by a scheduled/manual full-crate `core-types` mutation audit (`>95%` catch target outside documented equivalent mutants in `.config/mutants.toml`).

---

## 4. Workstream 3 — Two-Implementation `SLH-DSA` Differential Harness & NIST ACVP (`crates/crypto-diff`)

- **Tracking Issue:** [`#85`](https://github.com/post-quantum-reserve/core/issues/85) · **Builds On:** [`#79`](https://github.com/post-quantum-reserve/core/issues/79) (`libcrux-sha3` & `libcrux-sha2` vs `RustCrypto`)

### 4.1 Satisfying `ARCHITECTURE.md` §8(b) Without Waivers & Binding Evidence to Shipped Profiles
[Architecture §8(b)](../ARCHITECTURE.md) requires pinned, G0-compliant implementations, official known-answer tests and differential checks against an independent implementation in CI for valid and malformed inputs. Use NIST vectors for the FIPS algorithms and the designers’ reference vectors for BLAKE3. Any exception must meet the external audit and maintainer sign-off requirements in §8(b).

Borrowing **[`integritychain/fips205`](https://github.com/integritychain/fips205)** (`Apache-2.0 OR MIT`, `#![no_std]`, zero `alloc`, zero `unsafe`, constant-time keygen/sign) alongside **RustCrypto `slh-dsa`** (`Apache-2.0 OR MIT`) provides two completely independent pure-Rust FIPS 205 codebases inside Zone 2 `crates/crypto-diff`:

| Primitive / Scheme | Implementation A | Implementation B | Additional Oracle | Issue |
| --- | --- | --- | --- | --- |
| `SHA3-256`, `SHAKE256` | `libcrux-sha3` (`MIT`/`Apache-2.0`, portable) | RustCrypto `sha3` | NIST FIPS 202 + `C2SP/wycheproof` | [`#79`](https://github.com/post-quantum-reserve/core/issues/79) |
| `SHA-256` | `libcrux-sha2` (`MIT`/`Apache-2.0`, portable) | RustCrypto `sha2` | [`pq_bench::sha256::sha256`](../crates/pq-bench/src/sha256.rs) + FIPS 180-4 + `wycheproof` | [`#79`](https://github.com/post-quantum-reserve/core/issues/79) |
| `SLH-DSA-SHA2-128s` (`0x01`) & `SLH-DSA-SHAKE-128s` (`0x02`) *(+ optional Category-5 `256s` per [`#72`](https://github.com/post-quantum-reserve/core/issues/72))* | RustCrypto `slh-dsa` | `integritychain/fips205` | Compact SHA-256-attested NIST ACVP FIPS 205 subset + adversarial mutation matrix | [`#85`](https://github.com/post-quantum-reserve/core/issues/85) |
| `BLAKE3` (inner PoW hash) | Shipping implementation to select | Independent reference implementation required | Designers’ official vectors plus 144-byte headers | [Architecture §8(b)](../ARCHITECTURE.md) |

**Mandatory Binding to Shipped Adapter Profiles & §8(a)/§8(b) Suite Separation:**
Passing `crates/crypto-diff` on one package/feature combination does NOT prove safety if `crates/node` compiles or dispatches to a different crate version, feature set, or backend. Therefore:
1. **Per-Profile Evidence:** CI MUST run official known-answer tests and two-implementation differential checks for **every supported shipping adapter profile** compiled by `crates/node`, recording and asserting the exact resolved package version (`Cargo.lock`), enabled Cargo feature flags, target platform/backend (e.g., portable vs. SIMD), and, where applicable, the FIPS parameter set (`SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`).
2. **Two Distinct Verification Suites:**
   - **Raw Primitive Suite (`ARCHITECTURE.md` §8(b)):** Tests the bare FIPS 202 / FIPS 180-4 / FIPS 205 implementations against official NIST ACVP vectors and cross-implementation differential inputs. BLAKE3 needs its own independent comparison, including inputs of exactly 144 bytes.
   - **Node Dispatch & Domain-Wrapper Suite (`ARCHITECTURE.md` §8(a)):** Separate Lean-specified Rust↔Lean differential vectors testing every protocol-level wrapper that calls a primitive (`scheme_id` dispatch, message/sighash framing, domain-separation tags, pure vs. pre-hash mode selection, and context binding). For each canonical header, test both `block_id = SHA3-256(0x06 ‖ header)` and `pow_hash = SHA3-256(0x07 ‖ BLAKE3(header))`. Only the latter is compared with the expanded target, as a big-endian integer, at heights ≥ 1.

### 4.2 Vector Hygiene, FIPS 205 Context Boundaries & Honest `wycheproof` Coverage Boundary
1. **Committed Trimmed ACVP Corpus (~1–2 MiB) + Scheduled Full Upstream Run:** Upstream `usnistgov/ACVP-Server` SLH-DSA JSON suites span tens of megabytes across all 12 parameter sets. For fast, deterministic PR CI, `crates/crypto-diff` embeds a trimmed, deterministically selected subset of official NIST ACVP `keyGen`/`sigGen`/`sigVer` vectors (covering valid + negative verify cases, empty & non-empty `ctx`, and `HashSLH-DSA`) specifically for genesis schemes `SLH-DSA-SHA2-128s` and `SLH-DSA-SHAKE-128s`, accompanied by a deterministic extraction script recording the upstream commit/tag plus SHA-256 digests of both the source ACVP files and the committed trimmed output. The proposed full hash-verified upstream ACVP runs would execute on a scheduled or release-triggered CI workflow. *(Note: `cargo test --workspace --locked` pins dependency resolution, not offline crate availability; truly air-gapped runs additionally require a pre-populated Cargo cache or vendored sources.)*
2. **Explicit `C2SP/wycheproof` Boundary:** As verified during design research, Google/C2SP `wycheproof` provides test vectors for `SHA-2`/`SHA-3` (covered under [`#79`](https://github.com/post-quantum-reserve/core/issues/79)) and `ML-KEM`/`ML-DSA`, **not `SLH-DSA`**. Therefore, `crates/crypto-diff` MUST NOT falsely claim Wycheproof SLH-DSA coverage; instead it enforces a deterministic **Adversarial & Boundary Matrix**:
   - Cross-verify round-trips (`slh-dsa` sign → `fips205` verify; `fips205` sign → `slh-dsa` verify).
   - Systematic bit-flips across signature `R` randomness prefix, FORS subtrees, and XMSS/hypertree auth paths (asserting identical rejection).
   - Wrong key sizes (`!= 32 B`) and truncated/padded signature lengths (`!= 7,856 B` for `128s`).
   - **FIPS 205 context boundaries:** For each genesis scheme, sign and cross-verify at lengths 0, 1 and 255. Both signers and both pure verifiers must reject length 256. Start from a successful verification at 255 and vary only the context. Check different contents at length 255 separately. The live Testnet profile uses pure mode with the empty context.
   - Pure (`0x00`) vs. pre-hash (`0x01`) domain mismatch rejection and cross-`scheme_id` (`0x01` vs. `0x02`) isolation (verified in the §8(a) dispatch/wrapper suite as well as raw primitives).
   - Zero `deny.toml` waivers and zero C/ASM build flags enabled by default (`libcrux` kept portable unless an additional shipping profile is explicitly benchmarked and covered by per-profile CI KATs).

---

## 5. Workstream 4 — Compositional Bijective Wire-Codec Combinators (`lean/wire-codec` + `core-types::codec`)

- **Tracking Issue:** [`#87`](https://github.com/post-quantum-reserve/core/issues/87) · **Discharges:** [`ARCHITECTURE.md` §4.4 & §8](../ARCHITECTURE.md), [`#57`](https://github.com/post-quantum-reserve/core/issues/57), [`#43`](https://github.com/post-quantum-reserve/core/issues/43)

### 5.1 Design Lineage (`EverParse` / `Vest` / `VUPER`)
Wire-format malleability and decoder disagreement are historically catastrophic consensus bugs. Rather than writing bespoke ad-hoc encode/decode proofs per struct, we borrow the compositional **strong-injection + prefix-free surjection** pattern from Microsoft `EverParse`, `Vest` (Verus), and `VUPER` (`arXiv:2608.09094`). Once every primitive and combinator satisfies two compositional laws over its refined value domain, arbitrary nested structs (`BlockHeader`, `Transaction`, `SighashPreimage`) automatically inherit **exact bijection, non-ambiguity, and non-malleability** by structural induction.

### 5.2 Core Lean 4 Interface (`WireCodec/CodecSpec.lean`) & Refined Value Domains
Under a new Lake package `lean/wire-codec/` (with standard `Axioms.lean`, `AxiomCheck.lean` statement-type pinning, `ExportVectors.lean`, and `0 sorry` under `{propext, Classical.choice, Quot.sound}`):

```lean
structure BijectiveCodec (α : Type) where
  encode : α → List UInt8
  decode : List UInt8 → Option (α × List UInt8)
  decode_encode : ∀ (a : α) (rest : List UInt8),
    decode (encode a ++ rest) = some (a, rest)
  encode_decode : ∀ (bs : List UInt8) (a : α) (rest : List UInt8),
    decode bs = some (a, rest) → encode a ++ rest = bs

def BijectiveCodec.decodeExact (c : BijectiveCodec α) (bs : List UInt8) : Option α :=
  match c.decode bs with
  | some (a, []) => some a
  | _            => none
```

**Refined-Domain Requirement (Total `encode` Soundness):** Because `encode : α → List UInt8` is total and `decode_encode` quantifies over *every* inhabitant `a : α`, any length-bounded or canonical primitive MUST carry its validity predicate **in the value type `α`** (for example, `BoundedVec α maxLen := { xs : List α // xs.length ≤ maxLen }`, `FixedBytes N := { bs : List UInt8 // bs.length = N }`, `CanonicalNBits := { n : UInt32 // canonicalNBits n }`, `SchemeId`). A decoder that rejects lists with `len > maxLen` cannot satisfy `decode_encode` over an unrefined `List α` (a list of length `maxLen + 1` would fail to round-trip). Rust (`crates/core-types/src/codec.rs`) MUST mirror these refined domains through validated constructors or fallible checked encoders so invalid values cannot silently encode to unparseable wire bytes.

**Anti-Malleability Scope:** Anti-malleability is stated strictly for **exact decoding** (`decodeExact bs = some a ↔ bs = encode a`, hence `decodeExact bs₁ = some a → decodeExact bs₂ = some a → bs₁ = bs₂`) or equivalently for the **consumed prefix** (`decode bs = some (a, rest) → ∃ p, bs = p ++ rest ∧ p = encode a`), NOT for arbitrary streaming buffers carrying distinct unconsumed trailing suffixes.

**Byte Representation:** `CodecSpec.lean` keeps `List UInt8` in the kernel model for ergonomic, zero-`Mathlib` structural proofs, paired with Rust slice-cursor equivalence proving that `crates/core-types/src/codec.rs` returns the identical value and consumed length/remainder. Switch to `ByteArray` only if proof-performance measurements demonstrate a concrete need.

### 5.3 Primitive & Combinator Catalog

| Category | Primitives / Combinators | Refined Value Type (`α`) & Canonical Wire Invariant |
| --- | --- | --- |
| **Fixed Primitives** | `u8`, `u32le`, `u64le`, `bytesFixed N` | `UInt8`, `UInt32`, `UInt64`, `FixedBytes N` (`bs.length = N`); exact byte count, explicit little-endian byte order, zero trailing-byte slack |
| **Canonical Primitives** | `compactSize`, `canonicalNBits`, `schemeId` | `UInt64` with minimal-prefix encoding (`compactSize` rejects non-minimal `0xFD`/`0xFE`/`0xFF`); `CanonicalNBits` (the `canonicalNBits` predicate of [`wave2-tier1-consensus.md`](./specs/wave2-tier1-consensus.md) §3.3: round-trip `compress(expand(nBits)) == nBits` and `expand(nBits) ≤ 2²⁵²`, `#43`); `SchemeId` (inductive type restricted to ratified genesis IDs `0x01`, `0x02`) |
| **Combinators** | `seq` *(independent & length-prefixed dependent pairs)*, `mapIso`, `vecBounded maxLen`, `refine` | Each preserves `decode_encode` & `encode_decode`; `vecBounded maxLen` targets `BoundedVec α maxLen` (`xs.length ≤ maxLen`, enforcing hard consensus caps `B_max`); `refine P` targets `{ a : α // P a }` |

### 5.4 Initial Consensus Payloads & Rust Alignment
The byte-level target for every payload below is [`rfcs/specs/wave2-tier1-consensus.md`](./specs/wave2-tier1-consensus.md); where this section and the spec differ, the spec wins.

1. **144-Byte Nonce-First `BlockHeader` (spec §2.1):** `nonce[32] ‖ prev_hash[32] ‖ tx_merkle_root[32] ‖ witness_commitment_root[32] ‖ timestamp_u64le ‖ n_bits_u32le (canonicalNBits) ‖ version_u32le`, structured as a dependent/versioned combinator so [`#72`](https://github.com/post-quantum-reserve/core/issues/72)'s optional `176 B` header (tag `0x05` `chain_mmr_root`, deferred pre-Mainnet) plugs in cleanly without rewriting codec theory.
2. **Tagged `BaseTx`, `TxIn`, `TxOut`, `InputWitness` / `TxWitness`, `Transaction`, `Block` & `SighashPreimage` (spec §2.3, §4.1–4.2, §4.4):** `template_tag`-prefixed witnesses with the `SingleSig` `locking_digest = SHA3-256(0x30 ‖ 0x00 ‖ scheme_id ‖ pk)`, and the fixed-width `227 B` `SighashPreimage` over `O(1)` precomputed `0x21..0x25` sub-digests committing to `genesis_hash` and `scheme_id`, laying the groundwork for the Mainnet canonical-sighash theorem ([`ARCHITECTURE.md` §8](../ARCHITECTURE.md)).
3. **Zero-Dependency Rust Mirror (`crates/core-types/src/codec.rs`) & `vectors/codec_vectors.json`:** Explicit slice-cursor parser (`#![forbid(unsafe_code)]`, zero allocations required for header/fixed validation, Charon+Aeneas-friendly) with validated constructors / checked encoders mirroring the refined Lean value domains. Differential vectors MUST cover **both encoding and decoding boundary cases**: valid round-trips (`len == 0`, `len == maxLen`, `compactSize` tier edges `0xFC`/`0xFD`/`0xFFFF`/`0x10000`/`0xFFFFFFFF`/`0x100000000`, `MAX_NBITS = 0x2010_0000`), checked-encoder rejections (`len == maxLen + 1`, non-canonical `n_bits`, invalid `scheme_id`), and negative wire-decoding cases (truncated, trailing garbage, non-minimal `compactSize`, over-limit vectors, invalid `n_bits` including targets above `2²⁵²`, invalid `scheme_id`, invalid `template_tag`), plus the spec's §8 genesis fixtures and §4.4.1 `S-1` sighash vector. The codec must consume the shared [#91](https://github.com/post-quantum-reserve/core/pull/91) Merkle function. Check the transaction and witness roots with their respective tags and counts. CI must reproduce the committed vectors byte for byte and run the Rust comparisons against the same fixture.

---

## 6. Workstream 5 — Pure-Rust `MIT`/`Apache-2.0` Node Infrastructure Stack (`crates/node` Blueprint)

- **Tracking Issue:** [`#86`](https://github.com/post-quantum-reserve/core/issues/86) · **Operationalizes:** [`#63`](https://github.com/post-quantum-reserve/core/issues/63) Pillar B

Before writing imperative Testnet v0 node code (`crates/node`), `RFC-006` fixes a **minimal, replaceable** stack inside Zone 2 so runtime choices from 2026 can be cleanly swapped or rewritten from scratch by future `RFC-005` `client-maintenance` AI maintainers without risking chain permanence or consensus splits:

| Node Layer | Borrowed Crate / Specification | License (`deny.toml`) | Role & Architectural Discipline |
| --- | --- | --- | --- |
| **Canonical Block Archive** | Clean-room append-only flat files (`blk*.dat` pattern) | Zero external crate | **Canonical chain permanence:** versioned, length-bounded, checksummed, explicit-endian envelope wrapping raw `BijectiveCodec` blocks outside any DB engine—trivially readable by any 2035+ client or clean-room rewrite. |
| **Disposable UTXO & Header Index** | [`redb`](https://github.com/cberner/redb) | `MIT OR Apache-2.0` | Strictly a **rebuildable index** (`--reindex` from flat block files recovers cleanly from corruption or storage migration); pure-Rust copy-on-write ACID MVCC (zero C++ FFI/RocksDB). Governed by the combined archive-durability & crash-recovery contract below. |
| **256-Bit Fixed-Point Math (`ASERT` & Work)** | Zero-dep `U256([u64; 4])` in Zone 1 + **`ruint`** oracle in Zone 2 dev/test | `MIT` (`ruint`) | Minimal checked `U256` inside `crates/core-types` keeps Zone 1 dependency-free & Aeneas-extractable ([`#80`](https://github.com/post-quantum-reserve/core/issues/80)); differentially tested against `ruint::Uint<256, 4>` across wide-product and carry/borrow boundaries in Zone 2 and proved in Lean under `ARCHITECTURE.md` §8(a). Cumulative work requires at least 320 bits (§7.2). |
| **Concurrency & Service Isolation** | **Option 5A (Default):** Zcash `zebra`-style pipeline over bounded `std::thread` + bounded channels · **Option 5B (Benchmark-Gated Fallback):** minimal `tokio` core (`net`, `rt-multi-thread`, `sync`, `time` only; no `full`/`tower` sprawl) | `std` *(zero crate)* or `MIT` (`tokio`) | Separates P2P ingestion, stateless verification (PoW + `SLH-DSA` + codec checks), and single-writer contextual UTXO state updates with bounded queues, peer budgets, read deadlines, and reserved progress-critical capacity. Governed by the measurable benchmark gate below. |
| **Chain Sync, Peer Defense & Compact Relay** | Bitcoin Core P2P / BIP-152 + BCH `aserti3-2d` (by clean spec) | Spec clean-room *(avoid `CC0-1.0` `rust-bitcoin`)* | Headers-first cumulative-PoW anti-DoS sync; ASN/subnet outbound peer bucketing against eclipse attacks; BIP-152 Compact Block Relay + per-`scheme_id` witness-compression metering ([`#65`](https://github.com/post-quantum-reserve/core/issues/65), [`a3_starlink.rs`](../crates/adversary-sim/src/a3_starlink.rs)). |
| **Strict Negative Exclusions** | — | — | **Zero** `CC0-1.0`-only crates, **zero** C++ FFI DBs, **zero** elliptic curves/lattices, and **zero** transitive MCP/A2A/LLM/evaluator dependencies anywhere in `crates/node` (`RFC-005` §2.3). |

### 6.1 Combined Archive Durability & Index Recovery Contract
A crash after updating the `redb` tip but before the corresponding flat-file block archive record is durable leaves a committed tip pointing to missing block bytes. Therefore, `BlockArchive` and `UtxoIndex` share **one atomic acceptance contract**:
1. **Archive Envelope:** Every flat-file record MUST specify an explicit envelope format: format version, bounded byte length, explicit byte order (little-endian), and integrity checksum covering header + `BijectiveCodec` block payload.
2. **Write-Ordering & Atomic Index Commit:** The node MUST write and `fsync` the complete archive record **before** publishing any `UtxoIndex` tip referencing it. Each index update MUST commit the UTXO diff, indexed tip hash/height, and archive replay position together in a single `redb` ACID write transaction.
3. **Segment Rotation & Directory Durability:** `fsync` on a file does not make its directory entry durable ([`fsync(2)`](https://man7.org/linux/man-pages/man2/fsync.2.html)). When the archive opens a new segment (create, or create-then-rename from a temporary name), the node MUST `fsync` the new segment file **and** its parent directory before any `UtxoIndex` tip that references a record in that segment commits. Otherwise a power loss can leave a committed tip pointing at a segment file that no longer exists. On platforms without a directory `fsync`, the adapter MUST use the platform's equivalent or refuse to start.
4. **Restart Reconciliation & Corruption Distinction:** On startup, the archive scanner MUST distinguish a **torn final tail record** (safe to truncate/quarantine at record boundary) from **interior checksum/framing corruption** (hard error requiring operator intervention or clean re-sync). Full rebuild/reconciliation from genesis MUST start from `network.expected_genesis_id` and select the active chain strictly via the cumulative-work fork choice of [`rfcs/specs/wave2-tier1-consensus.md`](./specs/wave2-tier1-consensus.md) §1 W2-B(1)—never by archive append order.
5. **Mandatory Crash, Reorg & Resource Measurements:** Before Testnet v0 reliance, `crates/node` MUST pass deterministic crash-injection tests on **both sides** of the archive `fsync` and `redb` commit boundary **and on both sides of the segment-rotation directory `fsync`** (item 3)—including a multi-block reorg with two competing branches persisted in the archive—asserting bit-identical recovered state vs. a clean genesis replay, and MUST measure `redb` space amplification, full `--reindex` rebuild time, and memory/disk use during reorg and compaction.

### 6.2 Thin Replaceable Adapter Boundary, Local Failure Isolation & Concurrency Benchmark Gate
- **Adapter Traits & Local-Failure vs. Protocol-Invalidity Separation:** Every Zone 2 dependency MUST sit behind narrow internal traits (`BlockArchive`, `UtxoIndex`, `SigVerifier`, `Hasher`, `PeerTransport`), never exposing third-party error types, lock internals, or DB semantics into consensus validity (Bitcoin 2013 BDB lesson). A narrow trait alone is insufficient: node validation outcomes MUST explicitly distinguish **deterministic protocol invalidity** (block/tx permanently rejected; peer penalizable) from **local operational failure** (unavailable state, storage I/O error, worker failure/timeout). An injected storage read failure MUST leave the block **retryable**, never permanently invalid or eligible for peer bans.

**Validation and cache behavior** follows [RFC-001, item 3](./001-consensus-and-propagation.md). Reject a malformed delivery or a body with mismatching roots without marking the header ID invalid. Cache permanent invalidity only for a deterministically invalid header or a deterministic consensus failure after both body commitments match. Test a bad body followed by the genuine body under the same header.

A timestamp more than 900 seconds ahead of the local clock defers the block and its descendants. Bound the deferred queue by bytes, block count and future horizon. Eviction must allow later redelivery. Test retry at the exact clock boundary, recovery after a local fault and progress on an unrelated valid branch while the queue is full. These queue limits are local policy.

- **Two-Backend Consensus Equivalence:** CI MUST execute the same consensus vectors and unique greatest-work reorg tests (including fault injection and recovery) against **two distinct storage backends** (e.g., an in-memory reference `UtxoIndex` and `redb`) and assert identical validity decisions and final UTXO state. Before swapping any consensus-adjacent Zone 2 adapter in production, independent replay MUST match validity and state under the same ratified rules.
- **Measurable Concurrency Decision (`Option 5A` vs. `Option 5B`):** Because `~2.1 tx/s` steady-state throughput is **not** the P2P sizing limit (initial block download, peer churn, and compact-block storms dominate concurrency load), `crates/node` defaults to **Option 5A (`std::thread`)** with bounded worker pools, per-peer resource budgets, read deadlines, and separate reserved capacity for progress-critical block/header work. Compare Option 5A against minimal **Option 5B (`tokio` core)** on the same commodity host and matched concurrent sync + connection-churn workload with explicit thresholds for **peak RSS, file descriptors, queue depth, tail time-to-valid-block, and catch-up rate**. Switch to minimal `tokio` **only** if Option 5A misses a threshold and Option 5B clears it within the transitive dependency budget.
- **Transitive Dependency Hygiene:** CI MUST report (and bound by review policy) total transitive crates compiled into `crates/node`, reinforcing low-churn auditability and multi-operator reproducible builds (`RFC-005` §6).

---

## 7. Phased Rollout, `§8(a)` Admission Gate & Tooling Threat Model

### 7.1 Implementation Wave Order

| Wave | Workstream / Issue | Primary Deliverable | Key Dependencies |
| --- | --- | --- | --- |
| **Wave A** *(CI & Verification Bedrock)* | [`#83`](https://github.com/post-quantum-reserve/core/issues/83) · [`#80`](https://github.com/post-quantum-reserve/core/issues/80) · [`#84`](https://github.com/post-quantum-reserve/core/issues/84) | Lean version matched to `#80`'s Aeneas commit + validated `lake check --paranoid`; pinned Charon+Aeneas `emission.rs` pipeline; SHA-pinned `#[cfg(kani)]` harnesses + `cargo-mutants` `--in-diff` gate | Coordinates with [`PR #81`](https://github.com/post-quantum-reserve/core/pull/81) (`Spec-Lock`) |
| **Wave B** *(Crypto & Wire-Format Guarantees)* | [`#79`](https://github.com/post-quantum-reserve/core/issues/79) · [`#85`](https://github.com/post-quantum-reserve/core/issues/85) · [`#87`](https://github.com/post-quantum-reserve/core/issues/87) | `crates/crypto-diff` (per-profile `libcrux` SHA2/SHA3 + `slh-dsa` vs `fips205` + committed trimmed ACVP KATs); `lean/wire-codec` + refined `core-types::codec` + `vectors/codec_vectors.json` | Use the repository’s pinned toolchain. Wave B can proceed alongside the proposed Wave A upgrade. Recheck all packages when the pin changes. |
| **Wave C** *(Pure-Rust Testnet v0 Node)* | [`#86`](https://github.com/post-quantum-reserve/core/issues/86) | Zone 1 proofs for `U256` targets, ASERT and ≥320-bit chainwork + `ruint` differential suite; `crates/node` with flat-archive/`redb` crash & two-backend reorg suites, `zebra` pipeline (`Option 5A` default), BIP-152 relay, and CI `cargo metadata` firewall | **Full §7.2 `ARCHITECTURE.md` §8(a) per-rule admission checklist**, [`#87`](https://github.com/post-quantum-reserve/core/issues/87) (`codec`), [`#85`](https://github.com/post-quantum-reserve/core/issues/85) (`§8(b)` per-profile crypto), [`RFC-001`](./001-consensus-and-propagation.md)–[`003`](./003-pq-cryptography-and-privacy.md) constants |

**CI Rollout Discipline:** Keep `G0`–`G3` and all admitted consensus invariants strictly blocking on every PR. Phase in SHA-pinned `lake check --paranoid` and Aeneas extraction drift checks only after runner/negative-control and coverage validation succeeds; scope `Kani` and `--in-diff` `cargo-mutants` to PRs touching relevant crates, with full mutation and full upstream ACVP sweeps scheduled or release-triggered.

### 7.2 Mandatory Per-Rule `ARCHITECTURE.md` §8(a) Admission Checklist for Wave C
[`ARCHITECTURE.md` §8(a)](../ARCHITECTURE.md) gates **every** protocol-specific rule in `crates/node` (or its workspace dependencies) that decides block/transaction validity or heaviest-work chain selection—not merely arithmetic or raw crypto primitives. Before Wave C wires **any** rule below into live validation or fork choice, all three §8(a) gates MUST be satisfied: **(1)** merged `G1`-locked `*Spec.lean` statement, **(2)** `G2`-passing proof using standard axioms `{propext, Classical.choice, Quot.sound}` only, and **(3)** CI-checked Rust↔Lean differential vectors. Any component missing one or more gates MUST remain explicitly documented as a prototype and MUST NOT be invoked in live consensus validation.

| Consensus Rule / Component | `G1` `*Spec.lean` | `G2` Proof (Std Axioms) | CI Rust↔Lean Vectors | Admission Boundary Note |
| --- | --- | --- | --- | --- |
| **Scheduled emission** | Required (re-lock `EmissionSpec`) | Required | Required | The legacy halving proof cannot admit the Testnet curve. Check all 21 decimal-string anchors. Full-width extraction (#113), Kani (#84) and economic sign-off (#126) are Mainnet freeze work under [Architecture §5](../ARCHITECTURE.md). |
| **Domain-separated, depth-checked Merkle binding** | Required (`#56`) | Required | Required | Remains Rust-only prototype until `#56` lands |
| **Target arithmetic and timestamps** | Required (`AsertSpec`) | Required | Required | Check parent-anchored ASERT, canonical compact targets, timestamp ordering, MTP-11 and the consensus ceiling. Cross-check wide products and carries with the Zone 2 oracle. |
| **Block weight** | Required (`WeightSpec`) | Required | Required | Count header, count prefix, coinbase and all spends. Include 471 extra units per spendable output. Test W-1 through W-3 at the 2,097,152 limit. The 264-input CPU benchmark gates Mainnet weight freeze. |
| **Canonical wire codecs (`BlockHeader`, `BaseTx`, `TxWitness`, `Transaction`, `Block`, `SighashPreimage`)** | Required (`#87`) | Required | Required | Refined domains; encode + decode boundary vectors (§5.4) |
| **Spend authorization** | Required (`SpendSpec`) | Required | Required | Check the locking digest, scheme, per-input sighash and pure empty-context verification together. The raw primitive checks in §4.1 cover a separate requirement. |
| **Contextual state transition** | Required (`SpendSpec`) | Required | Required | Check ordered execution, unique outpoints, spend heights and input ages, burn-inclusive outputs, fees and coinbase ≤ subsidy + fees. A height-1 coinbase fails maturity at 720 and passes maturity at 721. |
| **Network genesis, PoW and fork choice** | Required (`ChainSpec`) | Required | Required | Bind the configured genesis and ancestry. Check the tagged PoW comparison. Start work at zero and add `floor(2²⁵⁶ / (target + 1))` from height 1 in a ≥320-bit accumulator. Rebuild from the archive using the same rule. Equal-work tie breaking stays local. |

The file names follow the proposed division of work in [#114](https://github.com/post-quantum-reserve/core/issues/114). [Wave 2](./specs/wave2-tier1-consensus.md) defines the rules even if the package layout changes.

### 7.3 Tooling & Borrowed-Stack Threat Model

| # | Failure Mode / Attack Vector | Concrete Risk | Control Under `RFC-006` |
| --- | --- | --- | --- |
| **1** | **Lean native-axiom smuggling or skipped `default_target`** | A PR uses `bv_decide`/`native_decide` or puts unproved code in a file outside `default_target`, sneaking unsound axioms or unchecked modules past CI. | Static scanner + `lake exe axioms` + negative-control-validated `lake check --paranoid` + explicit CI test asserting every `.lean` module under `lean/<pkg>/` is covered by `default_target` (building on [`PR #81`](https://github.com/post-quantum-reserve/core/pull/81)). |
| **2** | **Kani bounded-unwinding false confidence or CI action compromise** | Small loop unwinds (`#[kani::unwind(N)]`) hide overflow/panic bugs, or a moving GitHub Action tag (`@v2`) executes tampered installer code. | Kani is strictly additive (`G3b`), banned from replacing unbounded Lean `§8(a)` theorems; every `#[kani::assume]` requires inline review justification; all third-party actions pinned to full 40-char commit SHAs + pinned tool versions/digests (§3.3). |
| **3** | **Mutation-testing timeout / equivalent-mutant fatigue** | Running full `cargo-mutants` blocks PR velocity or causes reviewers to ignore surviving mutants. | PR CI runs incremental `--in-diff -p core-types` only; external `.config/mutants.toml` only (zero Zone 1 macro crates); scheduled sweep monitors overall catch rate. |
| **4** | **Crypto profile drift, pre-1.0 crate churn, or C/ASM divergence** | `crates/crypto-diff` passes on one feature/backend while `crates/node` compiles or dispatches to another, or pre-1.0 crates regress/diverge across platforms. | Per-shipping-profile CI KAT + two-implementation cross-checks (`libcrux` vs `RustCrypto`; `slh-dsa` vs `fips205`), separate `§8(a)` dispatch/wrapper vectors, exact `Cargo.lock` pins, `G0` license checks, and portable-Rust default features (§4.1–4.2). |
| **5** | **Archive/index crash split, `redb` beta quirk, or local I/O treated as invalid block** | Crash between archive write and `redb` commit leaves dangling tip, or transient storage error permanently bans a valid block/peer. | Combined archive-fsync-before-index-commit contract (§6.1), explicit local-failure vs. protocol-invalidity outcomes, two-backend consensus/reorg tests, crash-injection tests on both sides of sync/commit, and fork-choice-driven `--reindex` (§6.2). |
| **6** | **Zone 1 dependency creep breaking Aeneas** | Convenience PR adds `serde`, `thiserror`, or `ruint` to `crates/core-types`, stalling Charon+Aeneas extraction (`#80`). | Automated `cargo metadata` CI firewall fails any PR adding non-empty `[dependencies]` to Zone 1 crates. |
| **7** | **Zone 2 consensus-leak (2013 Bitcoin BDB lesson) & 2026 toolchain treadmill** | Unadmitted node rules or Zone 2 DB/runtime limits leak into block validity, or monthly Lean/`Charon+Aeneas`/nightly/`Kani` churn stalls consensus delivery. | Full §7.2 `§8(a)` per-rule admission gate + narrow adapter traits + two-backend/cross-client replay catches BDB-style splits; volatile nightly/CI verifiers stay phased/scheduled until validated while frozen `*Spec.lean` files stay strictly elementary and zero-`Mathlib`. |

---

## 8. Adversarial Review Questions & Baseline Decisions for Independent Passes

The baseline positions below incorporate the Codex advisory pass on `5d64aaa0` and are recorded here for independent non-author reviewers (`AGENTS.md` §1.7) to challenge, refine, or ratify:

1. **Lean `v4.35.x` vs. `v4.36.x` & GitHub Actions `bubblewrap` Feasibility:** *Baseline:* Pin all Lake packages to the exact Lean release required by `#80`'s pinned `AeneasVerif/aeneas` commit (currently `v4.36.0` upstream); treat hosted-runner `bubblewrap` support as unverified until both positive and deliberately-invalid proof controls pass; if using `--from-export`, make both export and checking mandatory before promoting the job to blocking. *Review question:* Are there any `v4.36.0` compatibility blockers across our existing Lean packages?
2. **Division of Labor Between AWS `Kani` (`#84`) and Charon+Aeneas (`#80`):** *Baseline:* Keep Kani on bounded parser/slice and checked-arithmetic contracts not covered by extraction plus selected independent checks on compiled Rust MIR; retire overlapping harnesses only after reviewing equivalent coverage; never treat Kani as native codegen coverage or a Lean substitute. *Review question:* Which specific `core-types` contracts should remain permanently dual-checked?
3. **Committed Trimmed ACVP Subset (~1–2 MiB) vs. Full Upstream Corpus:** *Baseline:* Commit the trimmed, deterministically selected upstream ACVP corpus (with source revision and source/output SHA-256 hashes) for fast PR CI, and run the full hash-verified upstream corpus on a scheduled/release workflow (explicitly noting `--locked` alone does not guarantee offline dependency fetches without cache/vendoring). *Review question:* Does the trimmed selection matrix omit any critical FIPS 205 corner case?
4. **`BijectiveCodec` Representation (`List UInt8` vs. `ByteArray`) & Refined Domains:** *Baseline:* Keep `List UInt8` in `CodecSpec.lean` with refined value domains (`BoundedVec`, `FixedBytes`, `CanonicalNBits`, `SchemeId`), exact/consumed-prefix anti-malleability, and Rust slice-cursor equivalence returning the same value and consumed length/remainder; switch to `ByteArray` only if measurement proves necessary. *Review question:* Are all planned consensus structs cleanly expressible under this refined combinator set?
5. **Target and cumulative work:** Keep checked `U256` target arithmetic in Zone 1 and the independent `ruint` oracle in Zone 2. Which accumulator of at least 320 bits gives the simplest carry and replay proofs, and which boundary vectors establish agreement with Lean `Nat`?
6. **Disposable `redb` Index Over Flat Append-Only Block Files:** *Baseline:* Keep `redb` as the first rebuildable-index candidate under the combined archive-fsync-before-index-commit contract (§6.1) and two-backend equivalence/fault-isolation contract (§6.2), measuring space amplification, rebuild time, and reorg/compaction resource usage. *Review question:* Are there additional `redb` mmap/compaction hazards not yet covered by §6.1–6.2?
7. **Minimal `std::thread` (`Option 5A`) vs. Minimal `tokio` (`Option 5B`):** *Baseline:* Default to bounded `std::thread` (`Option 5A`) with peer budgets, read deadlines, and reserved progress-critical capacity; benchmark against minimal `tokio` (`Option 5B`) under concurrent sync and connection churn (not just `~2.1 tx/s` steady-state), switching only if threads miss explicit RSS/FD/queue/tail-latency/catch-up thresholds that `tokio` clears within the dependency budget. *Review question:* Are the benchmark metrics and failure thresholds in §6.2 sufficient to settle 5A vs. 5B objectively?
8. **CI Blocking Discipline & Future AI Client Rewrites (`RFC-005`):** *Baseline:* Keep `G0`–`G3` and all §7.2-admitted invariants blocking; phase in SHA-pinned paranoid checking and Aeneas extraction drift checks after runner/coverage validation; scope Kani and `--in-diff` mutants to relevant changes with scheduled full sweeps; require independent replay to match validity and state under the same ratified rules before swapping any consensus-adjacent adapter. *Review question:* Do any §7.2 admission gates or §6.1–6.2 invariants still leave room for a silent consensus split during an `RFC-005` `client-maintenance` rewrite?
