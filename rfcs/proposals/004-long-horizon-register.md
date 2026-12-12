# RFC proposal — long-horizon acceptance register for Mainnet decisions

- **Target open RFC** — RFC-004
- **Author** — @richardmentormatch
- **Assisted-by** — OpenAI Codex
- **Status** — Draft for [#127](https://github.com/post-quantum-reserve/core/issues/127), pending independent review
- **Recognition mode** — Credit-only, no reward requested

## 1. Summary and core recommendation

Use this register to decide which claims must be resolved before permanent rules are chosen. All rows start **open**. A proposed decision point is a request for evidence, not an additional CI gate. Reviewers should identify any row that can be dropped or consolidated.

## 2. Constitutional compliance check

The [Constitution](../../CONSTITUTION.md) and [Architecture §8](../../ARCHITECTURE.md) govern admission. This document has no execution path, key, voting rule or authority after launch. It leaves zero premine, pure PoW, capped issuance, post-quantum requirements, licensing, trusted-setup prohibition and L1 ossification unchanged.

## 3. Technical specification

**Before freeze** means resolve the stated decision before fixing the affected Mainnet rule. **Advisory** means disclose findings and limitations without conditioning validity on a forecast. If an advisory exercise exposes an irreversible choice, record that choice separately.

| ID | Question | Evidence to publish | Proposed decision point |
|---|---|---|---|
| L1 | Can supply be checked independently? | Replay subsidy, underclaims, fees and reorgs against locked statements and vectors, report time and memory | Before freeze, monetary rules |
| L2 | Can ownership remain dormant? | List all expiry, renewal, monitoring and activity conditions per spend template | Before freeze, templates |
| L3 | Can others reconstruct the protocol? | Two independent builds with original repository unavailable, record missing dependencies and divergent outputs | Before freeze, canonical specification |
| L4 | Can heirs proceed without a vendor? | Synthetic estate restoration report including failures and prerequisites | Before freeze for template dependencies, otherwise advisory |
| L5 | Which mathematical assumptions remain? | Map each property to primitive, shared dependencies, assumption, proof scope and implementation evidence | Before freeze, primitive selection |
| L6 | What funds mining over time? | Independent emission calculation, fee scenarios, endpoint and post-subsidy sensitivity | Before freeze, select a schedule and disclose uncertainty |
| L7 | Who can participate in production? | Hardware access, cost and concentration under competing industrial assumptions | Before freeze, PoW choice |
| L8 | Can genesis and provenance be checked? | Reproduce genesis and archived history, separate attestations from derivable facts | Before freeze for genesis, advisory for social provenance |
| L9 | Can an unaided human participate? | Commodity-node exercise without vendor accounts or AI, document costs and intermediaries | Before freeze for mandatory protocol dependencies |
| L10 | How would competing histories be evaluated? | Compare two voluntary successor claims and record irreconcilable evidence | Advisory, no canonical selector |
| L11 | What would users choose instead? | Demand study with alternatives, willingness to pay and a no-demand case | Advisory |
| L12 | Can obsolete formats be interpreted? | Reconstruct archived vectors and verify them on an independent platform | Before freeze for ambiguous encodings, otherwise advisory |

For each row record the exact question, affected rule, evidence URL and revision, method, environment, observed result, remaining assumptions, dissent, responsible reviewer, date and disposition. Use **open**, **supported within scope**, **revise** or **defer with rationale**. Preserve superseded entries. Revisit an entry when its inputs change. Never infer acceptance from silence.

## 4. Scenarios and trade-offs

Map the additional #127 scenarios to work already underway. Industrial concentration and fast hardware turnover inform L7. AI mediation informs L9. Institutional disappearance and fragmented communities inform L3, L8 and L10. Resource abundance informs L6 and L11. Synthetic records inform L8. Long dormancy informs L2 and L4.

Separate correlated observations. Two builds consuming the same binary distribution do not establish independent reconstruction. A simulation does not prove future demand. Agreement on bytes does not establish historical legitimacy. Record inconclusive results rather than averaging them into a score.

## 5. Verification artifacts and decision request

Example intake for L6, **open**. [#126](https://github.com/post-quantum-reserve/core/issues/126) supplies a proposed formula. Reproduce year 1,000 and 1,001 issuance independently, compare alternative horizons, then state fee assumptions separately. Agreement on the two amounts resolves only arithmetic. The monetary decision remains open.

Suggested order: establish inputs and alternatives first, perform independent Testnet exercises second, then publish decisions and dissent before selecting Mainnet constants. No exercise is recorded as passed here. Which proposed freeze decisions could safely wait?
