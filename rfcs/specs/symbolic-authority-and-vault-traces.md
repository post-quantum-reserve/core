# Specification: Symbolic Trace & Coalition Verification for Delegated Authority & Multi-Lender Vaults

- **Status:** Draft Specification for Independent Review (`AGENTS.md` §1.7) — Off-Consensus Custody, Handover & Vault Formalization
- **Linked Issues & Context:** [`#183`](https://github.com/post-quantum-reserve/core/issues/183), [`#198`](https://github.com/post-quantum-reserve/core/issues/198), [`#189`](https://github.com/post-quantum-reserve/core/issues/189), [`#190`](https://github.com/post-quantum-reserve/core/issues/190), [`#165`](https://github.com/post-quantum-reserve/core/issues/165), and Continuon Aegis `V4` / future `Guard` ([`PR #199`](https://github.com/post-quantum-reserve/core/pull/199)); companions: [`comparator-and-closure-verification.md`](./comparator-and-closure-verification.md) and [`aarch64-binary-and-effects-verification.md`](./aarch64-binary-and-effects-verification.md)
- **Governance Anchor:** [`CONSTITUTION.md`](../../CONSTITUTION.md) §§1.3–1.4, 2.2, 3.1–3.3 and [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §§4.4, 8. Pre-launch: no coin exists yet. All models here describe off-consensus wallet/handover verification over existing Bitcoin or Testnet v0 spend rules and require **zero** L1 smart contracts or consensus changes.

---

## 1. Problem & Why Static Subset Accounting Is Not Enough

Finite subset-sum models (such as `JointSpendSpec` in [`PR #196`](https://github.com/post-quantum-reserve/core/pull/196) and `V1` in [`PR #199`](https://github.com/post-quantum-reserve/core/pull/199)) prove exact maximum pending debit over a **known, fixed inventory of orders at one snapshot**. However, three core Continuon Aegis and Vault problems evolve **across time, missing information, and adversarial coalitions**:

1. **Adversarial Agent Persistence & Withheld Orders (`#183`, Aegis `V4`):** When an owner replaces an AI agent and the original wallet provider disappears, revoking an API credential does not erase private keys or pre-signed partially signed transactions (`PSBT`s) the former agent already received. Worse, the former agent, vanished coordinator, and current agent may collude—withholding operating orders, reordering broadcasts, or waiting for block heights to advance across relative timelocks (`BIP-68` `h_confirm + D` or Continuon `min_input_age_blocks`).
2. **Multi-Lender Collection Starvation (`#198` Continuon Vaults):** Even when aggregate retained value (`80` units across outputs `X = 40` and `Y = 40`) equals aggregate matured obligations (`40` owed to Lender `A` and `40` owed to Lender `B`), permitting an asymmetric fallback route (`A → Y`, `B → X`, **and** `A → X`) creates an execution order where `A` consumes `X` first, leaving `B` with `0` while `Y` sits uncollectable by `B`. Aggregate balance floors cannot detect per-claimant starvation.
3. **Epistemic Indistinguishability (`UNKNOWN` vs. False `MATCH`, `#189`, `#198`, `Case C`):** When an off-chain order, recovery-key custody fact, or competing bid is omitted from a handover export, two distinct real-world histories $\tau_1, \tau_2$ produce the **exact same observable reader bytes** $\mathcal{O}(\tau_1) = \mathcal{O}(\tau_2)$ while supporting different true exposure maxima (`71,000` vs. `40,000` satoshis, or `(40, 80)` vs. `(80, 80)` Vault payouts). A reader must distinguish an unavailable exact answer from a provable bound. Apply T3 separately to each claim.

Inspired by AlphaProof Code's symbolic trace-refinement methodology using [`BobDyLean/dylean`](https://github.com/BobDyLean/dylean) (`Apache-2.0`), this specification formalizes a **Dolev–Yao Symbolic Authority & Settlement Trace Model** in Lean 4 without polluting workspace toolchains.

---

## 2. Two-Stage Toolchain Isolation Rule (Preventing Version & Mathlib Churn)

Upstream `BobDyLean/dylean` actively tracks bleeding-edge Lean releases (including `v4.37.0-rc1`) and carries warns-on-breaking-changes notices, whereas `continuon-org/core` is standardizing on **`leanprover/lean4:v4.36.0`** ([`#83`](https://github.com/post-quantum-reserve/core/issues/83), [`#188`](https://github.com/post-quantum-reserve/core/pull/188)) to align with `Charon + Aeneas` ([`#80`](https://github.com/post-quantum-reserve/core/issues/80), [`#113`](https://github.com/post-quantum-reserve/core/pull/113)). To prevent `.olean` ABI conflicts and Mathlib build bloat in core CI:

1. **Stage 1 (Default — Zero-Dependency Pure-Lean `v4.36.0` Symbolic Trace Core):** Implement the Dolev–Yao trace, monotonic coalition-knowledge closure $\mathcal{K}(\tau)$, UTXO/timelock transition relation, and epistemic observation projection directly in a lightweight, self-contained Lake package (`lean/authority-traces/` or `aegis/lean/`) depending **only** on Lean `v4.36.0` `Init`/`Std` and [`lean/CoreLemmas`](../../lean/CoreLemmas). Zero external git dependencies, `< 15 s` clean build time, and 100% compatible with [`comparator-and-closure-verification.md`](./comparator-and-closure-verification.md) (`G2+`).
2. **Stage 2 (Optional — Isolated Pinned `dylean` Workspace for Multi-Party `Guard` Protocols):** Only when verifying interactive cryptographic message-passing protocols requiring user-defined equational theories (for example, an Aegis `Guard` hardware co-signer challenge-response protocol or hash-based handover attestations), pin an explicit `Apache-2.0` commit SHA of `BobDyLean/dylean` ported/aligned to `v4.36.0` inside an **isolated off-consensus Lake workspace** outside default consensus `G2`.

---

## 3. Formal Transition & Coalition-Knowledge Model (Tier-1 Spec Contract)

### 3.1 Strict Separation of Physical Transitions from Safety Conclusions

To prevent circular specifications (where "permitted transitions" are accidentally defined as transitions that preserve the owner's reserve), every Tier-1 symbolic model MUST define physical ledger and signing mechanics **strictly independently** of the target reserve/solvency theorem:

- ** Principals & Roles:** `Owner`, `OldAgent`, `NewAgent`, `Provider`, and finite `Lender i`. The **Adversarial Coalition** is parameterized explicitly per world (default handover coalition: $\mathcal{C} = \{\texttt{OldAgent}, \texttt{NewAgent}, \texttt{Provider}\}$).
- **Outputs (`Outpoint`):** Tuple `(id, value_atoms, spend_policy, confirm_height)` where `spend_policy` enumerates concrete spending branches:
  - `Immediate(quorum : Finset KeyId)` — spendable at any height $h \ge \text{confirm\_height}$ when all keys in `quorum` sign;
  - `RelativeTimelock(delay_blocks : Nat, quorum : Finset KeyId)` — spendable at candidate block height $h_{\text{next}}$ **if and only if** $h_{\text{next}} \ge \text{confirm\_height} + \text{delay\_blocks}$ (`BIP-68` / Continuon inclusive height-lock semantics) and all keys in `quorum` sign.
- **Monotonic Coalition Knowledge $\mathcal{K}(\tau)$:** Across an append-only event trace $\tau = [e_1, \dots, e_k]$, the coalition's knowledge set $\mathcal{K}(\tau)$ contains:
  1. All secret keys `KeyId` initially assigned or later leaked (`Event.LeakKey k`) to any member of $\mathcal{C}$;
  2. Every pre-signed authorization / PSBT `Auth(inputs, outputs, fee, branch, signers)` ever issued (`Event.IssueOrder` or `Event.DelegateSign`) to any member of $\mathcal{C}$—**Crucially, `Event.ReplaceAgent` or `Event.ProviderOffline` removes zero items from $\mathcal{K}(\tau)$**;
  3. Any fresh transaction `Tx` constructible by the coalition from unspent outputs whose selected `spend_policy` branch has `quorum` entirely derivable from keys and matching `SIGHASH_ALL` authorizations in $\mathcal{K}(\tau)$ at current height $h(\tau)$.
- **Ledger State Transitions (`Step s e s'`):**
  - `Tick`: Advances chain tip $h \mapsto h + 1$ without mutating live UTXOs (potentially enabling `RelativeTimelock` branches once $h + 1 \ge \text{confirm\_height} + D$).
  - `IssueOrder` / `LeakKey` / `Handover`: Updates $\mathcal{K}(\tau)$ without mutating on-chain UTXOs.
  - `Settle tx`: Valid iff `tx.inputs` is nonempty, every input is currently live in `s.utxos`, $\sum \text{inputs} = \sum \text{outputs} + \text{fee}$ (checked natural/integer arithmetic, zero minting), every input branch is satisfied at height $h(s) + 1$ (either by an honest principal action or by coalition capability in $\mathcal{K}(\tau)$), removing `tx.inputs` from `s.utxos` (automatically invalidating conflicting orders) and inserting new outputs with `confirm_height := h(s) + 1`.

---

## 4. Four Required Theorem Classes (`T1`–`T4`)

Every symbolic authority or Vault package MUST register and prove the following theorem families under `std3` axioms only, audited via [`comparator-and-closure-verification.md`](./comparator-and-closure-verification.md):

### `T1` · Funding-Time Reserve Confinement Across Arbitrary Coalition Traces (Aegis `V4`)
Under explicit **Isolated World** premises—(1) opening balance $B_0 = R_0 + O_0$ is split into distinct initial outputs `utxo_reserve` ($R_0$, e.g. `940,000`) and `utxo_operating` ($O_0$, e.g. `60,000`), (2) for every branch of `utxo_reserve` (both normal and `RelativeTimelock` cold-recovery branches maturing within horizon $H_{\max}$, e.g. tip `100,000 → 112,960 → 125,920`), at least one required `KeyId` lies outside $\mathcal{K}(\tau_0)$ and no reserve `Auth` exists in $\mathcal{K}(\tau_0)$, and (3) no reserve key leaks during `[h_0, H_{\max}]`, and the only new reserve signature in that window is the owner's cold-recovery signature on the `RelativeTimelock` branch at or after its maturity (e.g. `125,920`). The theorem and `V4_nonvacuous` use this same premise:
- **Theorem (`reserve_confined_across_handover`):** By induction over **every** reachable trace $\tau$ of arbitrary length up to $H_{\max}$—regardless of withheld operating PSBTs, duplicate copies, coalition transaction reordering, change recycling into agent-controlled scripts, or `OldAgent + NewAgent + Provider` collusion—`utxo_reserve` remains unspent (or exclusively owner-recovered) and total original value leaving owner control is bounded above by $O_0$ (`≤ 60,000`, fees included), excluding only the fee the owner pays in their own cold-recovery spend of `utxo_reserve`.
- **Mandatory Non-Vacuity Trace (`V4_nonvacuous`):** Kernel-checked existence of a valid multi-step trace reaching: initial funding $\to$ `OldAgent` operating spend $\to$ `Handover` (`ProviderOffline` + `NewAgent`) $\to$ `Tick` past `112,960` recovery maturity $\to$ owner cold recovery at `125,920`.

### `T2` · Concrete Coalition Breach & Creditor Starvation Witnesses (`Shared` & `#198` Vaults)
1. **Shared-Authority Refutation (`shared_world_breaches_ceiling`):** Exhibit a kernel-checked reachable trace in the **Shared World** (where a prior authorization in $\mathcal{K}(\tau_0)$ touches `20,000` outside `utxo_operating`) proving total coalition extraction reaches `80,000 > 60,000`, falsifying the isolation ceiling when premise (2) fails.
2. **Multi-Lender Vault Solvency & Starvation Characterization (`#198`):** For a state with matured lender claims $\{L_1, \dots, L_m\}$ and permitted collection routes $G \subseteq \text{Lenders} \times \text{UTXOs}$ under maximal progress (each step settles one available route until none remain, each output and lender used at most once):
   - **Universal Non-Starvation (`vault_all_paid_iff_hall_no_blocking_edge`):** Prove necessary and sufficient conditions on route graph $G$ (and signer availability) under which **every** maximal settlement trace pays 100% of matured lenders (`min_paid = max_paid = ∑ claims`).
   - **Starvation Witness Emitter (`vault_starvation_trace_exists`):** Whenever `min_paid < ∑ claims` (such as `G = {A → Y, B → X, A → X}` where `A` taking `X` leaves `B` unpaid at `40 < 80`), return and verify a concrete valid trace $\tau_{\text{starve}}$ witnessing the exact unpaid claimant and stranded output.

### `T3` · Epistemic Indistinguishability & `UNKNOWN` Soundness (`#189`, `#198`, Aegis `Case C` / `Unresolved`)
Define an explicit **Reader Observation Function** $\mathcal{O}(\tau)$ mapping a ground-truth history $\tau$ to the exact local evidence bundle supplied to an offline reader (snapshot UTXOs, policy, disclosed PSBTs, and independently evidenced key-custody facts, excluding undisclosed items in $\mathcal{K}(\tau)$):
- **Exact values.** Fix a nonempty set of admissible histories consistent with the same observation, horizon and independently established premises. If two give different values for a quantity, no deterministic reader of those bytes can soundly report one exact value across both. This applies separately to maximum debit, minimum payout and eligible price.
- **Bounds.** A debit ceiling c is sound exactly when every compatible history has maximum debit at most c. Refuting that ceiling requires a history exceeding c. Reverse the inequality for a guaranteed payout floor. An empty consistency set cannot justify any positive claim.
- **Controls.** If the only possible maxima are 40,000 and 71,000, the exact answer is unknown. A ceiling of 71,000 holds at equality and satisfies an 80,000 limit. A ceiling of 70,999 fails. At a 60,000 limit the policy result is unresolved unless further evidence decides it. A reader unaware which world holds cannot infer a definite breach from the larger possibility alone.
- **Decisions.** Preserve an established violation with a witness valid across all compatible histories. Otherwise withhold MATCH when required facts are unresolved. Report any sound conditional bound separately. A shared upper bound alone cannot supply missing profile requirements.
- **Unresolved recovery.** For the same observation at height 105,000, exhibit a history preserving the 60,000 operating limit and another admitting coalition recovery that exceeds 60,000 once the next height reaches 112,960. A horizon containing that opportunity cannot certify the 60,000 limit. Report UNKNOWN for that question unless a definite violation is established. Re-evaluate shorter horizons separately.

### `T4` · Refinement Bridge to `aegis-verify.elf` (`V2`/`V3`/`V5` Integration)
Connect the symbolic trace model directly to the executable reader in [`aarch64-binary-and-effects-verification.md`](./aarch64-binary-and-effects-verification.md):
- Prove each claim in the report against every compatible history under independently justified premises. Distinguish exact amounts, conservative bounds and the policy decision. Missing required evidence withholds MATCH. Preserve definite violations, known fields and supported conditional bounds as in T3.

---

## 5. Falsification & Exit Gate

Run the Stage 1 symbolic trace proofs alongside the Q1/Q2 Aegis blind paper and regtest comparison ([`PR #199`](https://github.com/post-quantum-reserve/core/pull/199)) and the Continuon Vaults handover check ([`#198`](https://github.com/post-quantum-reserve/core/issues/198)):
1. **Value Test:** Does the trace-verified reader identify at least one non-obvious multi-order, timelock-maturation (`112,958` vs. `112,959`), or multi-lender starvation hazard (`A → X` blocking `B → X`) that baseline human/wallet review misses, **with zero false `MATCH` outcomes**?
2. **Simplicity Exit Rule:** If ordinary separate UTXO funding and plain wallet descriptors enable independent human readers to reach identical decisions across all held-out `Isolated`, `Shared`, `Unresolved`, and Vault-routing test cases without specialized software, publish the verified Lean trace theorems (`T1`–`T3`) as an open public reference and **do not** introduce proprietary handover formats or extra wallet infrastructure.

---

*Assisted-by: Google Antigravity (Gemini)*
