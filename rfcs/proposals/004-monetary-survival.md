# RFC proposal — PQR Monetary Survival Doctrine and founding vision

- **Target open RFC** — RFC-004
- **Author** — @richardmentormatch
- **Assisted-by** — OpenAI Codex
- **Status** — Draft for [#127](https://github.com/post-quantum-reserve/core/issues/127), pending independent review
- **Recognition mode** — Credit-only, no reward requested

## 1. Summary and core recommendation

> PQR is a monetary system designed for a world in which intelligence is abundant, technology is continuously reinvented, and credible, enduring commitments remain scarce.

Treat that world as a scenario. A simpler test starts today. If the founding team vanished, could an ordinary holder verify how many coins were issued, what they own and which rules they agreed to? A credible promise must explain who can check it and what happens when the evidence runs out.

## 2. Constitutional compliance check

Keep the [Constitution](../../CONSTITUTION.md) intact. Zero premine, pure PoW, a hard cap, commodity verification and permanent L1 ossification remain binding. No new primitive, trusted setup, dependency, identity test or privileged actor is introduced. The draft asks which commitments merit explicit wording before Mainnet.

## 3. Technical specification

Distinguish three kinds of commitment.

| Commitment | What a holder can check | Boundary |
|---|---|---|
| Issuance | Replay scheduled subsidies, actual claims and fee transfers from genesis | A cap says nothing about purchasing power |
| Ownership | Verify an output and its spending rule against independently validated history | Validation cannot identify an heir or recover missing evidence |
| Continuity | Compare a proposed successor with archived rules, supply and ownership records | Voluntary acceptance has no consensus oracle |

Proposed principles for discussion under [RFC-004](../004-contributor-incentives-and-launch.md):

1. **Independent participation.** No mandatory AI, identity provider, proof of humanity, permanent vendor or privileged machine role. The same transaction rules apply regardless of authorship. Distinguish protocol access from the cost of participation.
2. **Dormancy.** No administrative confiscation, expiry, periodic renewal or inactivity penalty. Document any dependence on monitoring or timely action before describing a custody option as suitable for long absences.
3. **Continuity.** A successor claimant should publish its genesis reference, divergence point, rule differences, reconciliation of supply and balances, and all uncertain or disputed claims. Preserve the original rules for independent verification. Neither a ticker, maintainer endorsement nor an AI evaluation confers authority. No automatic migration, privileged conversion or discretionary reassignment.
4. **Intergenerational responsibility.** Publish at least 1,000 nominal years of scheduled issuance and the first post-subsidy year where applicable. Separate the question of who receives coins from who funds validation, mining and software maintenance. Compare [#126](https://github.com/post-quantum-reserve/core/issues/126) alternatives without selecting a Mainnet curve here.

### Proposed §1.5 — Monetary Continuity

The monetary identity of PQR derives from its independently verifiable genesis, historical issuance, ownership history, monetary constraints and voluntary acceptance.

No organization, developer, artificial intelligence, mining coalition, custodian or government possesses unilateral authority to redefine that identity.

Any proposed successor claiming monetary continuity must preserve the original supply constraints, historical issuance, and legitimate ownership to the extent independently verifiable, without discretionary redistribution or privileged allocation. Adoption must remain voluntary.

No successor acquires canonical status by declaration.

## 4. Scenarios and trade-offs

If two communities claim continuity, a holder should be able to reproduce both accounts and identify disagreement. If reliable ownership evidence no longer exists, record that uncertainty. No rule here selects a winner. If industrial production concentrates, legal access may coexist with expensive practical participation. Measure both.

Test the demand thesis against a successfully migrated Bitcoin, sovereign entitlements, productive assets and direct machine settlement. Ask holders what they would pay for independent settlement and how often. Separate stated preference from observed fees. A result showing little willingness to pay should reopen the funding analysis even if verification works perfectly.

## 5. Verification artifacts and decision request

Proposed exercise for [#71](https://github.com/post-quantum-reserve/core/issues/71) and [#78](https://github.com/post-quantum-reserve/core/pull/78): give two independent teams a public Testnet archive and two synthetic successor descriptions, one with an unexplained allocation. Have each reproduce issuance, identify differences and label unresolved ownership. Publish inputs, resource use and disagreement. A report that simply accepts an endorsement fails the exercise.

This is an unrun exercise. Which principles belong in constitutional text, which in wallet guidance, and which would be misleading to promise at all?
