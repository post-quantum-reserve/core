# Specification: Held-Out Comparator, Transitive Closure & Multi-Kernel Verification (`G2+`)

- **Status:** Draft Specification for Independent Review (`AGENTS.md` §1.7) — Off-blocking until validated behind [`#83`](https://github.com/post-quantum-reserve/core/issues/83) and [`#188`](https://github.com/post-quantum-reserve/core/pull/188)
- **Linked Issues & Context:** [`#83`](https://github.com/post-quantum-reserve/core/issues/83), [`#190`](https://github.com/post-quantum-reserve/core/issues/190); companions: [`aarch64-binary-and-effects-verification.md`](./aarch64-binary-and-effects-verification.md) and [`symbolic-authority-and-vault-traces.md`](./symbolic-authority-and-vault-traces.md)
- **Governance Anchor:** [`CONSTITUTION.md`](../../CONSTITUTION.md) §§3.1–3.3 and [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §8. Pre-launch: no coin exists yet. This specification adds **no** L1 consensus rule, **no** external runtime service dependency, and **no** new Testnet v0 admission blocker until separately promoted after CI validation.

---

## 1. Problem & Motivation

Gate `G1` ([`CONSTITUTION.md`](../../CONSTITUTION.md) §3.3) protects `*Spec.lean` files by file path, and Gate `G2` runs `lake build && lake exe axioms`. As AI-generated Lean 4 proofs scale from hundreds of lines to tens of thousands—and as contributors or replacement maintainers refactor implementations ([`#190`](https://github.com/post-quantum-reserve/core/issues/190))—file-path locking and single-kernel typechecking leave four structural blind spots:

1. **Transitive definition drift:** A theorem name and top-level signature in `*Spec.lean` can stay visually unchanged while an imported helper definition changes its meaning. In the [`#83`](https://github.com/post-quantum-reserve/core/issues/83) / [`#190`](https://github.com/post-quantum-reserve/core/issues/190) local control on [`EmissionSpec.lean`](../../lean/monetary-invariants/MonetaryInvariants/EmissionSpec.lean), changing the legacy halving interval from `210,000` to `209,999` still produced a kernel-accepted proof of the 21 million maximum theorem under the exact same theorem name.
2. **Proof-tree unfolding & vacuity smuggling:** If a headline specification imports a proof module or leaves an existential/precondition uninhabited (for example, contradictory hypotheses equivalent to `False`), Lean's kernel accepts the theorem vacuously while proving nothing about real executions.
3. **Compiler-trust & certificate axioms:** Tactics such as `native_decide` (`ofReduceBool`, `ofReduceNat`) or unverified external SMT certificate axioms expand the trusted computing base (TCB) to Lean's compiler and code generator unless mechanically rejected at the exported declaration boundary.
4. **Single-checker failure mode:** Relying solely on Lean's default C++ kernel leaves one checker implementation in the TCB when checking dense, machine-synthesized proof terms.

Adapting the open-source gatekeeping architecture from Google DeepMind's [`google-deepmind/code-verification`](https://github.com/google-deepmind/code-verification) (`Apache-2.0`) and Lean `v4.35+` / `v4.36.0` (`lake comparator`, `lake check --paranoid`, and Lean FRO's Aeneas-verified Rust kernel `con-ron`), this specification defines **`G2+`**: a vendor-neutral, fully offline verification gate for all locked Lean packages under [`lean/`](../../lean/formalization.yaml).

---

### Calibration against [#221](https://github.com/post-quantum-reserve/core/pull/221)

Record the pilot at 94bd593 as **local export replay plus CI rebuild**. It isolates Lean 4.35.0 for the pinned upstream ISA model. Core retains its own toolchain. The same operator replayed the three theorem exports with leanchecker and con-ron in verified mode. GitHub Actions checked the Lean declarations and matched the object bytes. Neither result establishes independent approval of the intended specification, offline second-operator reproduction or the complete G2+ matrix.

For the next payment proof, freeze the arithmetic reference, all transitive definitions, register convention and input/output relation outside the solution tree before proof generation. As a distinguishing control change an inclusive comparison to a strict one under the same declaration name. Require statement comparison to reject that change and require a separate equality witness. Report an unsupported checker as inconclusive for that check. Avoid modifying Core's toolchain or imposing the full matrix on this isolated experiment.

## 2. Normative Requirements

### 2.1 Strict Three-Tier Trusted Computing Base (TCB) & Import Isolation

Every verified Lake package registered in [`lean/formalization.yaml`](../../lean/formalization.yaml) MUST enforce strict DAG layering between trusted specifications and untrusted proofs:

| Tier | Scope | Human Review Obligation | Mechanical Invariant |
| --- | --- | --- | --- |
| **Tier 1 (`*Spec.lean` / `Challenge`)** | Top-level locked theorem statements and their direct parameter/return types | **Read 100% line-by-line** | Must **never** import `*Proofs.lean`, intermediate reduction DSLs, or generated object-atom trees. Contains definitions and target statement signatures only. |
| **Tier 2 (`Repo Definitions`)** | Pure definitions in `lean/CoreLemmas/` or `*Defs.lean` transitively unfolded by Tier-1 theorem types | **Read every unfolded definition** | Audited by transitive declaration-closure walk over compiled `.olean` / exported streams (`0` constants from `*Proofs.lean` permitted in any headline type closure). |
| **Tier 3 (`Foundations`)** | Pinned Lean `v4.36.0` kernel(s), `Init`/`Std`, and the three standard axioms (`std3`) | Shared open-source foundation (multi-kernel checked) | Permitted axioms strictly `⊆ {propext, Classical.choice, Quot.sound}`. Zero `sorryAx`, `ofReduceBool`, `ofReduceNat`, `trustCompiler`, or custom `axiom` / `@[extern]` / `@[implemented_by]` / `@[csimp]`. |
| **Untrusted (`*Proofs.lean`, `Tests/`)** | Proof terms, tactics, intermediate lemmas, and automation helpers | **Zero soundness trust** (checked by kernels) | May use `grind`, `vcgen`, or proof-producing external solvers whose certificates elaborate to pure kernel terms under `std3`. Must never use `bv_decide` or `native_decide` in committed proofs ([`#83`](https://github.com/post-quantum-reserve/core/issues/83)). |

#### Mandatory Module Trust Banners
Every `.lean` file in a `G1`-locked package MUST begin its module docstring with one of four machine-verified trust banners matching the computed transitive closure of the package's headline theorems:
- `Trusted: the statement.` — Tier-1 locked specification file.
- `Trusted: definitions used by the statement.` — Every definition in the file enters at least one headline theorem's type closure.
- `Trusted in part (<explicit symbol list>).` — Only the named definitions enter a headline theorem's type closure; all remaining declarations are kernel-checked helpers.
- `Checked by Lean.` — Zero definitions in the file are unfolded by any headline theorem statement.

A CI check MUST fail closed if an edit causes a `Checked by Lean.` or `Trusted in part` module to expose a new unfolded definition in a headline closure without updating its banner and triggering `G1` review.

---

### 2.2 Mandatory Non-Vacuity & Distinguishing Controls

A proof of a universal implication `∀ x, Pre x → Post x` is **incomplete** for `G1` lock approval without machine-checked evidence that its premises are satisfiable and its conclusion is discriminating:

1. **Kernel-Checked Non-Vacuity Witness (`NonVacuity.lean`):** Every `G1`-locked universal theorem (and every custom multi-clause state invariant) MUST carry a paired, `0 sorry` existence theorem (`theorem <name>_nonvacuous : ∃ x, Pre x` or a concrete reachable execution trace proved under `std3`) compiled in the default Lake build.
2. **Distinguishing Control Pair:** Before locking or re-locking a critical monetary or security specification, authors MUST demonstrate:
   - **One concrete mutant / wrong rule** that compiles and for which the locked property is **provably false** (*checked disproof*, `¬ Spec candidate_wrong`), such as the `209,999`-block shifted halving interval or the height-`6,253` one-atom shifted emission formula (cumulative `scheduledSupplyAfter(6,253)` of `4,981,424,880,304` instead of `4,981,424,880,303` atoms, equal at every other height, in [`#142`](https://github.com/post-quantum-reserve/core/issues/142) / [`#194`](https://github.com/post-quantum-reserve/core/pull/194)).
   - **One equivalent implementation or proof rewrite** that continues to satisfy the unchanged reference (*checked proof*), confirming the specification states behavioral semantics rather than mirroring one syntactic formula.

---

### 2.3 Held-Out Reference Comparison (`lake comparator`)

To guarantee that proof workers cannot silently alter a theorem statement or any transitive definition it depends on:

1. **Held-Out Baseline Materialization:** At verification time, the CI runner (or local self-verify script) materializes `ComparatorChallenge` directly from the **trusted base commit** (`origin/main` or the latest `spec-lock-approved` reference commit) into a write-protected directory outside the candidate working tree.
2. **Challenge vs. Solution Export Comparison:** `lake comparator` exports both `ComparatorChallenge` (using official `leanexport`) and the candidate branch's `ComparatorSolution`, verifying:
   - Exact structural and definitional equality of every headline theorem name, type, and transitively referenced constant definition;
   - Transitive axiom set strictly within `{propext, Classical.choice, Quot.sound}`;
   - Replay from raw exported declaration streams rather than trusting precompiled `.olean` artifacts from the working tree.
3. **Default-Target Completeness:** Every `.lean` module under `lean/<pkg>/` MUST be reachable from the package's `default_target` (enforced by [`scripts/repo_lint.py`](../../scripts/repo_lint.py)) so no module can bypass `lake check` or `lake comparator`.

---

### 2.4 Sandbox Modes & Five-Kernel Defense-in-Depth

Because Lean `v4.35+` / `v4.36.0` `lake comparator` and `lake check --paranoid` invoke Linux `bubblewrap` (`bwrap`), and containerized CI runners frequently restrict nested `procfs` mounts inside unprivileged user namespaces ([`#83`](https://github.com/post-quantum-reserve/core/issues/83)), the runner MUST classify sandbox execution explicitly and **never** silently drop isolation:

| Sandbox Mode | Invocation & Isolation | Permitted Where | Audit Record |
| --- | --- | --- | --- |
| **`strict` (Default)** | `env -i bwrap --clearenv --unshare-all --ro-bind /usr /usr` plus read-only binds of `/bin`, `/lib*`, `/etc/ssl` and the pinned Lean toolchain directory, the candidate and reference trees bound read-only, `--tmpfs /tmp --tmpfs /home --tmpfs /root --tmpfs /run --dev /dev --proc /proc` (zero network, isolated PID/IPC/UTS/user namespaces). The host root is never bound whole, so home directories, SSH keys and persisted Git credentials are not visible. CI checkouts use `persist-credentials: false`. | Local developer Linux workstations, dedicated VM runners, and release/Passport verification runs | `sandbox_mode: "strict"` |
| **`container-shim` (Explicit Opt-In Only)** | Requires `PQR_ALLOW_CONTAINER_BWRAP_SHIM=1`; retains `env -i --clearenv`, the same minimal read-only binds as `strict` (never the whole host root), `--tmpfs /tmp --tmpfs /home --tmpfs /root --tmpfs /run`, and `--unshare-ipc --unshare-uts --unshare-net`, plus `--unshare-user --unshare-pid` wherever the host allows them. It never bind-mounts host `/proc`: when nested `--proc /proc` is denied it mounts an empty `--tmpfs /proc`, and if a checker then needs procfs the run fails closed. The job's process tree must hold no CI secrets or tokens | Hosted containerized GitHub Actions runners (`ubuntu-latest`) **only** after verifying `strict` fails with `EPERM` on `procfs` | `sandbox_mode: "container-shim"` logged as a visible CI warning |

#### Multi-Kernel Replay Matrix
Every exported `ComparatorSolution` declaration stream MUST be replayed and accepted (`exit = 0`, zero declines, zero OOM aborts) by diverse independent checkers across three implementation languages:

1. **`leanchecker --from-export` / `leanchecker-paranoid`** (C++ reference kernel, fresh environment).
2. **`lean4lean`** (independent Lean-in-Lean kernel re-implementation).
3. **`nanoda`** (independent Rust export checker outside the Lean/C++ runtime).
4. **`con-leche`** (Lean FRO's Lean kernel formally proved conditionally consistent).
5. **`con-ron --verified`** (Lean FRO's parallel Rust port verified via Aeneas to refine `con-leche`'s checking algorithm outside Lean's runtime and bignum library).

*Note on stack budgets:* If future binary-verification DAGs exceed the default `1 GiB` worker thread stack of bundled `con-ron`, only the outer thread-stack size in `driver.rs` may be raised (verifying `0` diff in the Aeneas-verified `con-ron-core` crate, matching `google-deepmind/code-verification` `comparator/install-tools.sh`).

---

### 2.5 Blind-Critic Specification Amendment Protocol

When an autonomous or human proof campaign encounters an unprovable obligation because a draft specification misstates benign boundary behavior, prover sessions MUST NOT edit `*Spec.lean` directly:

1. **Counterexample First:** The prover submits an amendment proposal containing (a) the minimal diff (`≤ 10` lines in one definition), and (b) an executable counterexample or kernel-checked refutation showing why the original statement fails on valid behavior.
2. **Context-Isolated Critic Review:** Any AI review pass evaluating the amendment MUST run in a **fresh session that never sees the prover's failed proof attempts or scratch logs** (preventing goal-weakening rationalization), and from an eligible independent model family under [`AGENTS.md`](../../AGENTS.md) §1.7.
3. **Invariants Required for Acceptance:** An amendment is eligible for human maintainer `spec-lock-approved` sign-off **only if** all existing `NonVacuity.lean` witnesses and distinguishing wrong-rule disproofs continue to pass without weakening any security or monetary guarantee.

---

## 3. Rollout Sequence & Acceptance Criteria

1. **Phase A (Toolchain Baseline — [`#188`](https://github.com/post-quantum-reserve/core/pull/188) & [`#193`](https://github.com/post-quantum-reserve/core/pull/193)):** Land synchronized `leanprover/lean4:v4.36.0` across all Lake packages and environment-derived axiom reporting.
2. **Phase B (Non-Blocking `G2+` Telemetry):** Add `scripts/check_trusted_closure.py` (or Lean `TrustedClosure` facet) plus `lake comparator` and 5-kernel export replay as a non-blocking GitHub Actions job (`G2-paranoid`). Measure wall time, peak RSS, and `bwrap` mode on `ubuntu-latest`, and verify detection on three negative CI fixtures:
   - Fixture 1: `209,999` halving constant altered in a Tier-2 helper while keeping Tier-1 theorem signature identical (`MUST FAIL` `lake comparator`).
   - Fixture 2: Contradictory hypothesis (`h : x < 0` on `Nat`) without satisfiable `NonVacuity` witness (`MUST FAIL` non-vacuity check).
   - Fixture 3: Proof using `native_decide` or unfolding a `*Proofs.lean` definition in a headline type (`MUST FAIL` axiom / closure audit).
3. **Phase C (Promotion Decision):** Promote `G2+` to a required blocking CI check via a dedicated `spec-lock-approved` workflow PR **only if** full workspace multi-kernel replay completes in `< 180 seconds` and `< 8 GiB` RSS on standard GitHub Actions runners with zero external network calls during checking.

---

*Assisted-by: Google Antigravity (Gemini)*
