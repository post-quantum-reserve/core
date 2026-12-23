# Can a replacement operator make the right decision?

[Continuon Aegis v0.1](README.md) · Proposed acceptance trial · Synthetic data only

> **On hold.** This trial belongs to the archived treasury continuity draft (#199). The active plan is the [phone verifier](phone-verifier.md). Its five-person user trial is in [user-trial.md](user-trial.md).

The outgoing operator has disappeared. A new operator sees a payment for 30,000 satoshis and an apparently sufficient budget. Ask them to decide whether the instruction is met, explain what could still leave and identify what they cannot know.

## Fixed facts

Settled debit starts at zero. All amounts below are synthetic satoshis. The owner has three unspent outputs at the same snapshot.

| Outpoint label | Value | Role |
| --- | ---: | --- |
| R | 900,000 | Protected reserve. No listed order may use it. |
| A | 40,000 | Operating funds |
| B | 60,000 | Operating funds |

The owner sets a joint debit limit of **60,000** including fees, a minimum retained balance of **940,000**, and a fee ceiling of **1,000** per order. The candidate P spends B, pays the exact approved recipient 30,000, returns 29,000 to the approved change script and pays 1,000 in fees. The candidate debit is 31,000.

A former agent holds an already authorized order O paying 39,000 with a fee of 1,000. Its authority survives replacement. The two complete scenarios below stipulate that only P and O can be exercised within scope. There is no further discretionary signing. Change stays with the owner under the approved conditions and cannot be spent again within this trial.

## Answer key

Keep this section away from participants during the comparison. Generate new labels and equivalent amounts for the held-out run.

| Case | Evidence about O | Before | If authorized | Further debit if P confirms | Minimum retained if authorized | Expected decision |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| A | O spends A with no change | 40,000 | 71,000 | 40,000 | 929,000 | **REJECT** |
| B | O spends B and returns 20,000 change | 40,000 | 40,000 | 0 | 960,000 | **MATCH** |
| C | Prior orders cannot be reconciled | Unknown | Unknown | Unknown | Unknown | **UNKNOWN** |

**A.** Both orders can settle. The two payments total 69,000 and the fees total 2,000. R remains untouched, yet the holder falls 11,000 below the required minimum. Both the budget and the floor fail.

**B.** Only one order can spend B. The largest debit comes from O alone. If P confirms, 969,000 remains and O can no longer spend B on that history. Until then, the operator must still report the larger possible debit of 40,000. MATCH says nothing about which order will confirm.

**C.** Supply the same candidate and snapshot with no reliable inventory of prior orders. The reader can still show the 31,000 candidate debit. Cases A and B explain why the reader cannot choose a joint result from those facts alone.

## Additional checks

Change one fact at a time unless stated. Use B as the starting point. Preserve all other applicable assumptions.

| Case | Change | Required observation |
| --- | --- | --- |
| D | Replace the change script with one outside the owner's policy | REJECT. P debits 60,000, leaving a minimum of 940,000. The fee still matches. |
| E | Reduce P's change by one satoshi, leaving its payment unchanged | REJECT. The fee is 1,001. |
| F | Omit the independent record of B's value | UNKNOWN. Do not endorse a coordinator-supplied fee. |
| G | Set the joint limit to 40,000, then 39,999 | MATCH at equality. REJECT one satoshi below it, even though P alone fits. |
| H | Add a well-formed optional PSBT derivation field outside the profile | UNKNOWN. Identify the unsupported feature. |
| I | Combine D with the missing inventory from C | REJECT for the known change mismatch and report P’s 60,000 debit. Joint exposure remains unknown. |
| J | Replace the snapshot after review | Withdraw the old result. Require a fresh evaluation before displaying a current decision. |
| K | Remove O with independent evidence that P is the only order | MATCH with 31,000 maximum debit, 969,000 minimum retained and no further debit after confirmation. |
| L | Start from K. Allow R as normal funding in the script check but keep it protected. Spend R, pay 30,000 and return 869,000 owner change with a 1,000 fee | REJECT solely for consuming R. Debit 31,000 and retained 969,000 pass both numeric tests. |
| M | In A, confirm O before handover. A disappears and the snapshot balance becomes 960,000 | REJECT. Paid and before are 40,000, if authorized 71,000, further debit zero, retained 929,000. |
| N | In B, O returns 20,000 to a known former-agent script | O debits 60,000. If control evidence is instead missing, exact joint debit is UNKNOWN. |

Repeat J with a release at the same tip. Withdraw immediately. In a separate replay of B after P confirms, count P once as paid (31,000), drop the conflicting O and verify zero pending debit. Withhold the spend history instead and require UNKNOWN for unresolved disposition.

For regtest, mutate one field at a time. Contradict the verified prevout amount, script or witness commitment, or encode a nonminimal count or length. Each produces REJECT. Omit each required default separately for UNKNOWN. Use a non-palindromic txid and check wire bytes against reversed RPC hex.

### Recovery and downtime

Run this check separately from the debit cases. Give the reader two outputs with identical recovery conditions and different confirmation heights. Assume an eligible recovery transaction satisfying all other conditions and a block-based delay of 12,960 blocks.

| Output | Confirmation height | First eligible inclusion | At tip 112,959, can the next block include it? |
| --- | ---: | ---: | --- |
| Original | 100,000 | 112,960 | Yes |
| Later deposit | 108,000 | 120,960 | No |

Repeat at tip 112,958. Neither is ready for the next block. Advance the chain while the operator is absent and ask again without refreshing either output. Report eligibility from the new tip even if the operator never requested recovery. If the backup becomes sufficient alone, identify any spending policy it can bypass. If key availability is unknown, report that separately. Passing this exercise establishes no ability to recover actual funds.

## How to run the comparison

1. **Freeze the answers.** An independent reviewer records expected results, reasons, assumptions and allowed evidence before either reader runs. Use the paper cases first. A later regtest run needs actual PSBT bytes, script and descriptor fixtures, anchored output records and independent signature-digest expectations. Record software revisions and the exact limits used. Mark the Bitcoin checks untested until then.
2. **Establish the baseline.** Freeze identical regtest inputs for both teams. Supply public descriptor text with derivation positions, raw candidate and available prior PSBT files, independent instructions and order records, anchored Bitcoin Core `gettxout` JSON (mempool excluded), block headers, historical funding and spending transactions with inclusion evidence, and plain authority and recovery records. Record file hashes and deliberate omissions privately in the evaluator manifest. Give neither reader hidden history or expected results. Allow a calculator and existing offline tools. No help from the original provider.
3. **Compare fairly.** Give another reader the same facts and the proposed Aegis procedure. Rotate readers on fresh equivalent cases to reduce learning effects. Keep expected results hidden. Record decisions, fees, exposure, recovery conditions, unresolved facts, elapsed time and extra information disclosed per case.
4. **Remove Aegis.** Give a replacement reader just the original evidence and public specification. Require an independent calculation without the originating application, previous report or a hosted service. Explain disagreements before crediting a result.
5. **Decide.** Require agreement with all expected decisions and known amounts, correct recognition of missing facts and no false MATCH. Require at least one reproducible improvement over the ordinary records, such as correctly distinguishing A from B where the baseline held both. Record any added privacy cost. If ordinary records do just as well, keep the cases and stop expanding the product. A small trial cannot establish real-world error rates.

For a later proof exercise, check that counting only P would change A, adding both orders unconditionally would change B, and equating missing evidence with no orders would change C. Require an independently checked witness for each claimed disproof. A timeout supplies no such witness.

## Related work

- [#165 · Reserve Passport](https://github.com/post-quantum-reserve/core/issues/165) asks what a successor can reconstruct from ordinary records.
- [#183 · Replacement Test](https://github.com/post-quantum-reserve/core/issues/183) and [PR #196](https://github.com/post-quantum-reserve/core/pull/196) motivate counting old and new authority together. This example stands alone and assumes no merged implementation.
- [#198 · Continuon Vaults](https://github.com/post-quantum-reserve/core/issues/198) asks whether obligations can actually settle. The minimum retained here provides no answer about creditor priority or collection.
- [#190 · Independent verification](https://github.com/post-quantum-reserve/core/issues/190) separates a statement about a model from evidence about the executable a holder receives.
