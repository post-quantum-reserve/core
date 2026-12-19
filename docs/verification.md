# Verifying a replacement client

**Goal.** A new operator should be able to establish which monetary rules a replacement client preserves, even if the original maintainer, AI provider and build service disappear. This is an engineering objective under [Architecture §8](../ARCHITECTURE.md#8-evidence-register--lean-proof-bar). Full client equivalence remains open.

## What to include with a new or changed claim

Put the following four items in the PR description or link to the relevant source and test. Reuse the [existing inventory](../lean/formalization.yaml). One record can cover a group of theorems sharing the same assumptions and tests. Routine edits without a verification claim need no form.

| Item | Evidence a second reader needs |
| --- | --- |
| Rule | Link to the approved revision, theorem name and the definitions that give the statement meaning. Name the decision it protects, input domain, assumptions and exclusions. Identify any proposed changes separately. |
| Scope | Identify the actual object checked, such as a mathematical model, extracted Rust function or exact executable. For a partial result, list what remains to connect it to validation. |
| Controls | Give a reachable positive case and a case that distinguishes the intended rule from a plausible alternative. For a replacement, also show equivalent behavior through a different derivation or implementation. Explain any inapplicable control. |
| Replay | Give a reproducible command or CI run, toolchain pin, revision, covered declarations, axiom report, results and missing checks. When an export is used, record its digest and how it was derived from those sources. |

## What counts as a result?

For each critical monetary guarantee, show both why the implementation satisfies the rule and how the rule distinguishes a materially different behavior. Keep the reference fixed. Humans or AI agents can propose proofs and disproofs. Reviewers should replay each one independently and record a result for each object, including the comparison case. Mark any missing evidence explicitly.

| Result | What a reviewer can reproduce |
| --- | --- |
| Checked proof | A proof checker accepts the stated property for the identified object under the recorded assumptions. |
| Checked disproof | A proof checker accepts the negation of that property for the identified object. For a universal rule, one checked example within its domain can suffice. |
| Inconclusive | Neither result was established. Examples include an unfinished proof, an unavailable artifact, a timeout or a failed replay environment. |

Report a test mismatch, a changed reference or a failed proof check separately. None alone establishes a checked disproof. A correctly rejected input can be evidence **for** a rule. Limit a disproof to the object it covers. If both a proof and a disproof appear for the same claim and object, stop and reconcile the references, assumptions and replay records.

**Worked example.** A shorter halving interval can still satisfy a cap in the [legacy model](../lean/monetary-invariants/MonetaryInvariants/EmissionSpec.lean). For the [Testnet formula](../rfcs/specs/wave2-tier1-consensus.md), ask instead whether the checker accepts exactly the scheduled cumulative amount at each height. The [21 published examples](https://github.com/post-quantum-reserve/core/issues/142#issuecomment-7705456411) also match a schedule that pays one atom early.

In [#194's arithmetic model](https://github.com/post-quantum-reserve/core/blob/a46e9b1846df84adaff87e8723eede00c3e0f126/lean/verification-study/Study/QuotientProofs.lean), `Accounting.exact_checker` proves both directions of acceptance. At height 6,253 the intended total is 4,981,424,880,303 atoms. The [checked comparison](https://github.com/post-quantum-reserve/core/blob/a46e9b1846df84adaff87e8723eede00c3e0f126/lean/verification-study/Study/ExampleProofs.lean) in `Accounting.offset_differs` establishes that the shifted formula gives one more atom there and agrees again at 6,254. This single difference rules out universal agreement between the two formulas. Both results concern models. Evidence about the compiled programs remains open in [#195](https://github.com/post-quantum-reserve/core/issues/195).

## Who decides what was proved?

1. **A human approves the claim.** Before accepting a proof, identify a reviewer-controlled reference outside the candidate's control, including the statement, transitive definitions, imports, domain assumptions and permitted axioms. A digest supplied by the proof author alone cannot establish approval. New specifications follow G1 and independent review. Pending proposals must say so.
2. **Any contributor can produce evidence.** Split large tasks into reusable lemmas. Give each a named statement and a way to check its premises. If the target needs an amendment, record the reason, old and proposed meaning, a distinguishing example or argument, and changes to prior coverage. Return it for the original approval process. Do not let the proof author silently change the target.
3. **A reviewer checks meaning and replay separately.** Start from the trusted base as in [REVIEW.md](../REVIEW.md#2-anti-slop-independence--safety-guardrails). Examine the dependencies that determine meaning. Check whether ordinary successful executions can satisfy the premises. Look for an implementation that always refuses valid work or silently narrows the input domain. Keep tests, kernel acceptance, reference comparison and a formal disproof distinct. A timeout, missing input or failed environment is inconclusive about mathematical truth.
4. **Preserve the actual boundary.** Run the applicable G0–G3 checks. Keep independent review on the current head. Archive the source and replay instructions with the evidence. An independent person should be able to regenerate it without the author’s model. No tool vendor, hosted prover or online approval service becomes part of block validation.

## From an abstract rule to a released client

| Claim | Additional evidence needed |
| --- | --- |
| Model | The statement follows from the declared assumptions. Include reachable examples or satisfiability arguments. A function used as an abstract primitive needs its own implementation evidence under §8(b). |
| Rust implementation | Connect the actual source to the model. For extraction, pin the translator, source inputs and configuration, regenerate and compare, then prove equivalence and state any assumptions about translations or external calls. Vectors and bounded checks keep their own scope. |
| Compiled implementation | Bind the theorem to the loaded bytes and platform semantics. Record build inputs, compiler flags, target, resource limits, runtime and external assumptions. Prove termination and the required output on the supported domain. Explain how the real caller reaches these bytes and uses the result. A reproducible build establishes byte identity only. |
| Replacement client | For the same network, supported state and raw input, establish the same valid and invalid decisions and resulting consensus state under the same approved rules. Include the origin of the state, chainwork and rollback followed by replay. Account separately for unavailable data, local clock deferral, resource failures and choices left to local policy. Only claim the coverage actually demonstrated. |

The last two rows are research goals. Neither is an additional Testnet admission condition.

**When can a reviewer stop assuming compiler correctness?** A direct proof about the exact executable bytes can establish a specific property without assuming that rustc or LLVM translated the source correctly. The claim still depends on the approved specification, proof checker and fidelity of the processor and operating system model. Identify the supported inputs, resource limits and caller obligations. A proof about a result alone gives no timing or physical leakage guarantee. A new build or platform needs evidence that the proof still applies.

## First measurements

- **Reference comparison ([#83](https://github.com/post-quantum-reserve/core/issues/83)).** Compare the current checks, [#81](https://github.com/post-quantum-reserve/core/pull/81) and [Lake Comparator](https://lean-lang.org/doc/reference/latest/Build-Tools-and-Distribution/Lake/) on the same named challenge. Check both altered definitions and alternate correct solutions. Establish sandbox support and default-target coverage separately. Add a blocking check only through a separate reviewed decision if the extra evidence justifies the cost.
- **Binary experiment ([#195](https://github.com/post-quantum-reserve/core/issues/195)).** Use one approved rule for the exact issuance checker and a separate comparison build with the one-atom issuance difference. Seek a proof for the first and a checked disproof for the second. Record each digest, theorem and replay independently, including any proof outside the default build. Repeat with a changed compiler and a second operator. Keep candidate generation local. No extra consensus field is needed.
- **Recovery drill ([#71](https://github.com/post-quantum-reserve/core/issues/71)).** Give independent operators a replacement implementation, an equivalent optimization and an intentional rule difference. With the original service offline, record which rules they can check, which difference they can identify, and all unknowns. Keep the existing drill criteria.

The method draws on [Google DeepMind’s AlphaProof Code work](https://google-deepmind.github.io/code-verification/) on a specific Signal executable. Its [published artifacts](https://github.com/google-deepmind/code-verification/tree/72cffaefbd014bdc9dea1765251eb851cf02914a) are a reference. Evaluate licenses per component under G0 before any reuse. No dependency is introduced here.
