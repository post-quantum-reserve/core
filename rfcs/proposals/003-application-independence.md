# Continuon · Should optional applications enter the Constitution?

- **Target** [RFC-003][rfc] · Draft proposal for discussion · 14 December 2026
- **Author** `@richardmentormatch` · Assisted-by: OpenAI Codex (GPT-6)
- **Recognition** Credit-only policy. No reward or credit requested.
- **Scope** Constitutional wording only. Related research in [#154](https://github.com/post-quantum-reserve/core/issues/154) and [#155](https://github.com/post-quantum-reserve/core/issues/155) stays open.

**Recommendation — clarify the architecture now and keep the Constitution unchanged.** [Section 1.3][current] already rules out general-purpose smart contracts on Layer 1 and excludes shipping Layer 2 complexity at genesis. Section 1.4 protects independent verification. Both allow people to use their own software to decide whether to sign an ordinary payment.

One ambiguity deserves attention. A proof verifier can let a program chosen by an application decide who may spend native coins, even when a node never runs the original program. [Architecture §4.4][arch] already excludes consensus STARK verification. The broader question is whether to make the exclusion independent of proof technology and permanent at the constitutional level.

## A · Recommended architecture wording

Insert the following as item 4 in `ARCHITECTURE.md` §4.4, immediately after the existing item on off-consensus computation.

> **Optional applications.** People may use independent applications to propose transactions, combine payments and check agreements before signing. Layer 1 validates native transactions under its fixed rules. It neither interprets application records nor decides whether a service was delivered. A program chosen by an application cannot determine native spend validity through execution or a general proof verifier. Ordinary verification and the recovery of unrelated savings must remain possible if every such application disappears.

This gives wallet authors a practical test and leaves the permanent rules intact. The proposal can be discussed independently of this edit.

## B · Optional constitutional amendment

Use this only if the project wants the independence of Layer 1 from application rules to be an explicit permanent commitment. Append the following as §1.5 in `CONSTITUTION.md`. Preserve §§1.1–1.4 and §§2–3 verbatim.

> **Application independence.** Anyone may use independent applications to prepare transactions and verify agreements. Layer 1 must determine transaction validity, block validity and chain selection without executing application code, interpreting application state or verifying proofs of application-defined computation. No application or external operator may be required to verify the chain or spend unrelated native coins.

The first sentence makes the freedom to build explicit. The second closes the indirect route through a universal proof verifier. The third protects ordinary holders. **The consequential choice is the second sentence.** It would also exclude a future general verifier that became cheap, transparent and post-quantum before launch. That is a stronger commitment than a decision about today’s technology.

## How either version would apply

| Case | Consequence |
| --- | --- |
| A wallet checks evidence or runs a local program before signing. | Compatible. The application can change without changing native validity. |
| A transaction contains an ordinary digest. | Compatible. Nodes check native encoding and amounts. Participants interpret the committed record. |
| A third party co-signs after judging delivery. | That participant accepts reliance on the co-signer. Layer 1 checks only admitted spending conditions. An unrelated holder needs no such party. |
| A fixed signature threshold, preimage or time condition is proposed. | Still an open [#105][decision] decision. The language grants no approval and removes no existing proof requirement. |
| A proof of a user-chosen program directly releases native funds. | Excluded even if developers call it one fixed template. A proof about the correctness of the fixed Layer 1 rules is a different question. |
| An external service issues a redeemable balance. | Its customers bear the service’s custody and exit risks. The claim gets no native status, privileged settlement or rescue guarantee. |

Neither version changes the ban on admin keys, on-chain governance or general-purpose smart contracts. Neither ships an application layer at genesis, changes the supply rules, creates a cryptography exception or obligates the project to maintain an app.

## Cases reviewers should try to distinguish

1. A user checks a proof locally and then signs. Another user signs the same transaction without checking the proof. Would the same native evidence lead a node to the same decision?
2. A fixed spending condition accepts a preimage. The user selected the hash because of an external agreement. Does B preserve the distinction between checking that preimage and verifying a user-selected program?
3. An application requires a particular operator to co-sign a chosen deposit. Can an unrelated holder still verify the chain, reconstruct ordinary holdings and transact without that operator?
4. An optional client uses a proof about the fixed ledger rules to accelerate its own checks. Would B accidentally forbid that client? Identify the words that need narrowing if so.

The strongest case for B is that a future verifier could recreate general-purpose contracts under another name. The strongest case for A is that the existing prohibition already covers that outcome, while the extra wording risks covering a legitimate fixed condition. A counterexample to either reading is useful evidence.

## Review path

Keep the architecture proposal separate from any edit to the locked Constitution. Under [AGENTS.md §1.7][review], architecture and governance PRs each require two independent review passes on the current head. A constitutional PR also needs the applicable maintainer or accepted-reviewer pass and a maintainer’s `spec-lock-approved` label. The research comments on #154 and #155 do not count toward those passes.

**Decision to record.** Is a proof of arbitrary application logic permanently outside the monetary system by principle, or is its exclusion an architectural judgment to hold through the Mainnet freeze? Choose B only for the first position. Either route permits the proposed experiment today.

Baseline [`7823d9ed`][base]. This note changes no locked text. If B is preferred, the amendment itself goes through a separate, maintainer-authorized change.

[current]: https://github.com/post-quantum-reserve/core/blob/7823d9ed1fd1b029dd9613e67e6d12a677764226/CONSTITUTION.md#L10-L25
[arch]: https://github.com/post-quantum-reserve/core/blob/7823d9ed1fd1b029dd9613e67e6d12a677764226/ARCHITECTURE.md#L87-L90
[decision]: https://github.com/post-quantum-reserve/core/issues/105#issuecomment-7653329492
[review]: https://github.com/post-quantum-reserve/core/blob/7823d9ed1fd1b029dd9613e67e6d12a677764226/AGENTS.md#L33-L47
[base]: https://github.com/post-quantum-reserve/core/tree/7823d9ed1fd1b029dd9613e67e6d12a677764226
[rfc]: https://github.com/post-quantum-reserve/core/blob/7823d9ed1fd1b029dd9613e67e6d12a677764226/rfcs/003-pq-cryptography-and-privacy.md#L30-L37
