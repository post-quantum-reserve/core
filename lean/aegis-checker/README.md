# aegis-checker

The phone verifier's checker rules ([aegis/phone-verifier.md](../../aegis/phone-verifier.md) §5) as one executable Lean definition, `Aegis.Checker.check`, with proofs of what a MATCH guarantees and hand-derived test vectors.

```sh
cd lean/aegis-checker
lake build && lake exe axioms
lake exe export-vectors   # prints vectors/aegis_checker_vectors.json
lake exe export-inputs    # prints vectors/aegis_checker_inputs.json
```

## Files

| File | Contents |
| --- | --- |
| [RulesSpec.lean](AegisChecker/RulesSpec.lean) | Decoded PSBT, owner context, findings, `check`, and the statements below |
| [RulesProofs.lean](AegisChecker/RulesProofs.lean) | Proofs of those statements |
| [Vectors.lean](AegisChecker/Vectors.lean) | 32 P01 vectors (baseline plus 31 cases), 87 one-rule vectors and two nominal-size checks |
| [ExportVectors.lean](ExportVectors.lean) | Writes each vector's name, expected decision and expected reasons as JSON |
| [ExportInputs.lean](ExportInputs.lean) | Writes every vector in full (owner context, decoded PSBT, expected decision and findings as structured values) for the Rust checker in [crates/aegis-check](../../crates/aegis-check/README.md) |

## What `check` covers

| Spec | Rule in `RulesSpec.lean` | Result when broken |
| --- | --- | --- |
| §5.1#2 funding | `fundingFindings`, `funding`: hash-checked `NON_WITNESS_UTXO` or the phone's chain source; `WITNESS_UTXO` alone only when every input is Taproot; any disagreement between the three | REJECT on conflict or bad hash/index, HOLD when missing |
| §5.1#3 owner inputs | `locate` within the derivation bounds | HOLD |
| §5.1#4 outputs | `classify`: payee, fresh change (internal), fresh self (external, only without a payee), unknown | REJECT |
| §5.1#5 sighash | `sighashAllowed`: absent, ALL, or DEFAULT on P2TR | REJECT |
| §5.1#6 metadata | `derivationMatches`, `internalKeyMatches`; owner fingerprint on a payee or unknown output | REJECT |
| §5.1#7 allowlist | `globalKeyAllowed`, `inputKeyAllowed`, `outputKeyAllowed` | HOLD |
| §5.2 fee | `feeLimit` = min(rate × nominal vsize, absolute cap); `nominalVsize` per BIP 141 | REJECT |
| §5.1#1 amounts | at least one input and output, every output at or above its dust threshold (`dustLimit`), values and totals within `maxMoney`, outputs ≤ inputs | REJECT |
| §5.2 caps | debit per payment and per rolling 24 h and 30 days; each payee's total per payment and per rolling 24 h and 30 days, from `history` | REJECT |
| §5.2 intended amount | `intendedFindings`: when the owner entered one, the named payee receives exactly that and no other enrolled payee is paid | REJECT |
| §5.2 cooling-off, split change, version, locktime, RBF | `outputFindings`, `txFindings` | HOLD |
| §5.2 relative timelock | `relativeLockFindings`: only a block-based lock no greater than the input's verified confirmations | REJECT; HOLD when confirmations are unknown |
| §5.2 OP_RETURN and non-standard outputs | `scriptKind` | REJECT |
| §5.3 windows | `bound`, `fresh` (a reservation by the same unsigned txid still counts as unused) | (as outputs and inputs) |
| §5.5 chain age | 24 h for everything, 1 h for a non-zero locktime | HOLD |
| §5.6 decision | `verdict`: any REJECT finding wins, then any HOLD, else MATCH. Range checks on outputs and established inputs (`rangeFindings`) and per-payee caps (`payeeCapFindings`) run even when some funding is missing, and `partialAmountFindings` checks MAX_MONEY, fee (against `feeCap`) and spending caps on the established inputs as a lower bound, so missing evidence never hides a definite violation | |

Proved in `RulesProofs.lean`, under the standard axioms only:

- `match_iff_no_findings`, `reject_dominates`: §5.6 precedence.
- `match_outputs`: on MATCH every output is an enrolled payee past its cooling-off, or an owner script inside the window that is unused and not spent by the transaction, on the change chain or in a transaction with no payee.
- `match_amounts`: on MATCH every input's funding is established and pays an owner script; outputs do not exceed inputs; the fee is within both fee caps; the debit is within the per-payment, 24-hour and 30-day caps; each payee's total is within its per-payment, 24-hour and 30-day caps; inputs spend distinct outpoints; and there is at least one input and one output.
- `match_payee_amounts`: on MATCH every output is at or above its dust threshold, and an intended amount the owner entered is exactly what the named payee receives, with no other enrolled payee paid.
- `match_silent_fields`: on MATCH version 2, an allowed locktime, any BIP 68 lock block-based and matured, allowed sighash types, at most one change output, and no RBF signal when the owner disallowed it.

## Trust boundary

`check` reads a decoded PSBT. The decoder owns byte parsing (§5.1#1; a defect there is `DecodeResult.malformed`, which is REJECT), the txid hashes, and the phone's BIP32 derivation in `Account.keys`. A key missing from that table fails safe (HOLD for an input, REJECT for an output). A wrong key is not caught here. Signed-transaction checks (§5.4), the summary (§6), state updates after an approval and the mismatch response (§7) are out of scope.

Amounts are `Nat` here. The rules add amounts before comparing the totals with `maxMoney`, so a `u64` implementation must use checked addition and treat an overflow as a total above `maxMoney` (REJECT). Subtraction must saturate at zero as `Nat` does: `partialAmountFindings` (`est - outSum`, `est - ownerReturn`) and `locktimeAllowed` (`tip - 100`) rely on it, and a wrapping `u64` subtraction would turn the HOLD of `r_taproot_mixed` into a REJECT.

The vectors use toy scripts and keys with the P01 amounts, paths, sequences, locktimes and versions. `vectors/aegis_checker_vectors.json` is an expectation-only manifest: it records each vector's name, decision and required reasons (as Lean `repr` text), not its inputs. The reasons are a required subset: `check` may report further findings, so a differential test compares the decision exactly and the reasons as a subset. `vectors/aegis_checker_inputs.json` (from `export-inputs`) carries the full vectors. The phase-1 reference checker, [crates/aegis-check](../../crates/aegis-check/README.md), replays every one of them on the decoded PSBT and again as real PSBT bytes, with real txids substituted for the toy ones. Neither JSON file is diffed in CI yet: that needs a step in `ci-gates.yml`, which is a G1 change, so regenerate both after editing `Vectors.lean`.

## Choices the spec leaves open

These are marked so a reviewer can overrule them.

**P01 answer key (§10).** Under the default settings every P01 case except two ends in REJECT or HOLD. Case 04 (50,000 raised to 58,000 inside every cap) and case 21 (RBF signalled) MATCH by design: the owner catches 04 on the phone summary, and fee bumping cannot redirect funds. `r_intended_amount` shows 04 becoming REJECT once the owner enters an intended amount, and `r_rbf_disallowed` shows 21 becoming HOLD once the owner turns RBF off.

1. **Intended amount** binds the total paid to the named payee in this transaction, and no other enrolled payee may be paid alongside it. An intended amount for a name not in the payee book is REJECT.
2. **Per-payee rolling caps** use each approval's recorded per-payee totals (`Approval.paid`), counted like the debit caps.
3. **`NON_WITNESS_UTXO` disagreeing with the chain source** is REJECT. §5.1#2 only names disagreements involving `WITNESS_UTXO`.
4. **BIP 68 locks** are REJECT whatever the transaction version. With version 1 they have no effect, but version 1 is HOLD anyway.
5. **Sequence 0** is not a relative lock (lock value zero) but does signal RBF.
6. **A script that is both an enrolled payee and an owner script** is classified as payee. §4.2 now forbids enrolling an owner address, so this only arises from a bad payee book.
7. **A derivation entry on a payee output** is REJECT when it carries the owner's master fingerprint and HOLD (allowlist) otherwise.
8. **A transaction with change but no payee** (a consolidation) is allowed.
9. **Unsupported PSBT versions and an owner window above 1,000** are HOLD.
