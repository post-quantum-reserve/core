# aegis-checker

The phone verifier's checker rules ([aegis/phone-verifier.md](../../aegis/phone-verifier.md) §5) as one executable Lean definition, `Aegis.Checker.check`, with proofs of what a MATCH guarantees and hand-derived test vectors. Around it, a model of the phone's state between checks (§4.2, §4.3, §5.2, §5.3, §5.6 and §8.3): approvals and timed holds, the two clocks, rule changes, stored documents and the sealed file.

```sh
cd lean/aegis-checker
lake build && lake exe axioms
lake exe export-vectors   # prints vectors/aegis_checker_vectors.json
lake exe export-inputs    # prints vectors/aegis_checker_inputs.json
lake exe export-lifecycle-traces   # prints vectors/aegis_lifecycle_traces.json
```

## Files

| File | Contents |
| --- | --- |
| [RulesSpec.lean](AegisChecker/RulesSpec.lean) | Decoded PSBT, owner context, findings, `check`, and the statements below |
| [RulesProofs.lean](AegisChecker/RulesProofs.lean) | Proofs of those statements |
| [Vectors.lean](AegisChecker/Vectors.lean) | 32 P01 vectors (baseline plus 31 cases), 152 one-rule vectors and two nominal-size checks |
| [ExportVectors.lean](ExportVectors.lean) | Writes each vector's name, expected decision and expected reasons as JSON |
| [ExportInputs.lean](ExportInputs.lean) | Writes every vector in full (owner context, decoded PSBT, expected decision and findings as structured values) for the Rust checker in [crates/aegis-check](../../crates/aegis-check/README.md) |
| [ApprovalSpec.lean](AegisChecker/ApprovalSpec.lean), [ApprovalProofs.lean](AegisChecker/ApprovalProofs.lean) | The two clocks and the approval transition table, their statements and proofs |
| [AccountingSpec.lean](AegisChecker/AccountingSpec.lean), [AccountingProofs.lean](AegisChecker/AccountingProofs.lean) | The state between checks (payee book, rules, pending loosenings, approvals, tombstones) and every operation on it, with a store that can fail |
| [PersistenceSpec.lean](AegisChecker/PersistenceSpec.lean), [PersistenceProofs.lean](AegisChecker/PersistenceProofs.lean) | Decoding the stored ledger, which writes need the owner, and the sealed file across crashes and rollbacks |
| [TraceVectors.lean](AegisChecker/TraceVectors.lean) | 50 multi-step state traces, 58 stored-ledger cases, 15 owner-authentication cases and 8 vault traces, with hand-worked expectations |
| [ExportLifecycleTraces.lean](ExportLifecycleTraces.lean) | Writes those traces for the Rust replays |
| [ExportJson.lean](AegisChecker/ExportJson.lean) | JSON encoders shared by the two input exporters |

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
| §5.2 caps | debit per payment and per rolling 24 h and 30 days, skipped for an owner-only transfer (`ownerOnly`: every output change or self, §7 emergency spend; the fee cap still applies); each payee this transaction pays, its total per payment and per rolling 24 h and 30 days, from `history` | WAIT, unless a released timed hold covers the cap (`waived`) |
| §5.2 intended payment | `intendedFindings`: when the owner entered or scanned one, exactly one payee output, paying the named payee exactly that amount, to the BIP 21 request's address when there is one, and no other enrolled payee | REJECT |
| §5.2 cooling-off | `coolingEnd` (at least 24 h whatever the entry says), read against `clock` | WAIT |
| §5.2 split change, version, locktime, RBF | `outputFindings`, `txFindings`; with a hold record the locktime lower bound uses the tip at Confirm (`lockFloorTip`) | HOLD |
| §5.2 relative timelock | `relativeLockFindings`: only a block-based lock no greater than the input's verified confirmations, checked against a tip synced within the hour | REJECT; HOLD when confirmations are unknown or the tip is over an hour old (`staleTip`) |
| §5.2 OP_RETURN and non-standard outputs | `scriptKind` | REJECT |
| §5.3 windows | `bound`, `fresh` (a reservation by the same unsigned txid still counts as unused) | (as outputs and inputs) |
| §5.6 timed hold | `holdFor` takes the hold record only for this exact unsigned txid. `waived` treats a cap as met when the record covers it (lists it with a limit no higher than now, `covers`), 24 h have passed since Confirm on the phone clock and on the tip's median time past, and the tip was synced within the hour. `holdFindings` keeps a hold over a cap running until Confirm + 24 h on both clocks even if no cap is exceeded any more (`holdNotReleased`), and any release needs a tip synced within the hour (`staleTip`). `clock`, the earlier of the phone clock and the median time past, is read by cooling-off, the hold and the rolling windows, with or without a record, so moving the phone clock forward shortens nothing (§3.1) | WAIT while running; HOLD on a stale tip |
| §5.5 chain age | 24 h for everything, 1 h for a non-zero locktime or a BIP 68 relative lock | HOLD |
| §5.6 decision | `verdict`: any REJECT finding wins, then any HOLD, then any WAIT, else MATCH. Range checks on outputs and established inputs (`rangeFindings`) and per-payee caps (`payeeCapFindings`) run even when some funding is missing, and `partialAmountFindings` checks MAX_MONEY, fee (against `feeLimit`, which needs no funding) and spending caps on the established inputs as a lower bound, so missing evidence never hides a definite violation | |

Proved in `RulesProofs.lean`, under the standard axioms only:

- `match_iff_no_findings`, `reject_dominates`: §5.6 precedence.
- `wait_only`: WAIT exactly when there are findings and every one is a cooling-off or cap finding, so nothing else is wrong and no evidence is missing.
- `waiver`: a cap counts as met only through a hold record for this exact unsigned txid that lists it with a limit no higher than the limit now, 24 hours after Confirm on both the phone clock and the median time past of a tip synced within the hour.
- `match_outputs`: on MATCH every output is an enrolled payee past its cooling-off on both clocks, or an owner script inside the window that is unused and not spent by the transaction, on the change chain or in a transaction with no payee.
- `match_amounts`: on MATCH every input's funding is established and pays an owner script; outputs do not exceed inputs; the fee is within both fee caps; the debit is within the per-payment, 24-hour and 30-day caps unless the transfer is owner-only, and each payee the transaction pays has its total within its per-payment, 24-hour and 30-day caps, except where `waived` covers a cap; inputs spend distinct outpoints; and there is at least one input and one output.
- `match_address_caps`: on MATCH, the payments approved to an enrolled address in the last 24 hours or 30 days, whatever name they were made under, plus what this transaction pays to it, stay within the caps of the payee that has the address now, except where `waived` covers a cap. A checker that counts by name alone fails it on the fixture with a payee removed and added again under another name.
- `match_payee_amounts`: on MATCH every output is at or above its dust threshold, and an intended amount the owner entered is exactly what the named payee receives, with no other enrolled payee paid.
- `match_silent_fields`: on MATCH version 2, an allowed locktime, any BIP 68 lock block-based and matured, allowed sighash types, at most one change output, and no RBF signal when the owner disallowed it.
- `statements_nonvacuous` (lesson L-261216-qzii): each statement is stated for any checker (`MatchAmountsFor chk`, …) and applied to `check`. MATCH, WAIT, REJECT and a waiver are each reached on a fixture, and the accept-all checker (or always-true waiver) fails every statement, with the counterexample named in each `acceptAll_fails_*` theorem (an unknown output, a fee over the rate cap, version 1, a dust output). The conditional clauses (an intended payment, RBF turned off, a per-payee rolling cap) are each reached on MATCH and refute accept-all on their own.

## The state between checks

These statements are about the Lean model. The Rust code and the Kotlin vault are not proved.

Proved in `ApprovalProofs.lean`:

- `initial_gate`: MATCH starts a released approval, WAIT a held one, and HOLD or REJECT none.
- `transition_safety`: only a held approval can be cancelled or released, a shown one is never dropped or put back on hold, a conflict on it gives `Voided`, a settled one stays settled, its own confirmation wins, and a payment never shown whose input was spent, or a settled one after 30 days, leaves a tombstone. Cancel keeps the record, which is dropped after 30 days, and a payment never shown is on chain from its first confirmation, cancelled or not.
- `clock_discipline`: a new record is dated by the later clock, and refused when the phone is more than two hours ahead. A delay counted from that date ends only once both clocks have passed it.

Proved in `AccountingProofs.lean`:

- `store_atomicity_and_invariants`: a failed write changes nothing, approves nothing new and is always reported. Every operation keeps txids unique, tombstones apart from live approvals, and a hold record on every held approval, and never forgets a tombstone.
- `show_qr_soundness`: a QR is shown only on MATCH, for a txid that is not settled or tombstoned, with its debit, payee amounts and reserved addresses on record.
- `wait_hold_and_precedence`: confirming a WAIT shows no QR. A release needs MATCH and both clocks past the release time, and a payment the rules now REJECT or HOLD is never answered with "too early".
- `rolling_accounting_and_loosening`: confirming again never counts twice, a spend by another transaction with under six confirmations changes no status, and a loosened rule is scheduled 24 hours after the later clock.
- `operation_effects`: a refused operation changes nothing, and any other gives exactly the next state that `Effect` writes out. A new approval is dated by the later clock, records this transaction's inputs and lists the caps it exceeded; every earlier approval stays, except a cancelled record of the same payment; Cancel, and removing the payee, end only a held one and keep its record; and rules, windows and payees change only as the operation says, apart from due changes settling. An approval made for one instruction, or recorded with another debit, payee totals or reserved addresses, is not shown for this one. A setting outside its limits, and a change to a payee nobody enrolled, must be refused. Cancel of a held approval, removing a payee, recording spends and an allowed change that loosens nothing are never refused while the store works.
- `on_chain_counts` (F-37): whatever happens between checks, an approval keeps counting in the limits with its date and amounts, unless the owner cancels it before its release, another transaction provably took one of its coins, or its 30 days are over. A cancelled one keeps its record, and a sync that shows it in a block, at any depth, makes it count again, also without its payee.
- `protections_hold`: what the functions shared by the model and these statements guarantee. A pending change takes effect only once due on both clocks. A setting counts as a loosening exactly when it leaves some limit looser, and a new setting always replaces a pending one for the same limit. The rules see every approval that was not voided or cancelled, its reserved addresses, its hold record, and each payee's caps and cooling-off start. The recorded debit is what the inputs hold less what comes back to the owner. A hold over a cap lasts at least a day after Confirm, and an address enrolls only if it is a standard type and is neither the owner's nor enrolled already.

Proved in `PersistenceProofs.lean`:

- `ledger_decoding_strictness`: a ledger that decodes keeps every approval and tombstone in order, and gives consistent records: a held, cancelled or on-chain payment was never shown, a released or voided one was shown in full, and only one never shown can be limited to Cancel. Every stored amount, date, input, hold and status is unchanged, whether a payment was shown is read from its stored Relay PSBT and approved transaction, and an instruction that cannot be used limits the approval to Cancel instead of disappearing. A version 3 ledger keeps its list of receive scripts given out, without repeats, and an older one must not have it.
- `unauthenticated_commit_prefix`: a write skips the owner's authentication only if the config is the saved one, possibly with some loosenings settled that are due at one of the checked times.
- `two_phase_vault_crash_and_rollback`: a crash after creating the key is still a clean install, a file that landed before its commit marker is completed, and one that did not land leaves the old file in use. A file that does not match freezes the app, also beside a leftover marker, and only a marker for the next generation can replace the committed one. A frozen app is never opened or written, and only an authenticated recovery of the right file, with chain data imported while frozen, lifts that. `VaultEffect` gives the complete next state of every action.

Each file ends with an audited `*_statements_nonvacuous` theorem: for every statement above, a broken variant (a store failure ignored, a QR shown on WAIT, a loosening due at once, tombstones or earlier approvals forgotten, a cancelled payment forgotten or never counted again, a hold dated 0, a held payment read as never shown, an older file opened beside a leftover marker, no loosening ever recognised, a payee's caps dropped, a recovery without the owner) that fails it.

`all_lifecycle_traces_pass` proves the model agrees with every trace in `TraceVectors.lean`. The Rust side replays the same traces:

| Traces | Replayed by |
| --- | --- |
| State traces | [aegis-check](../../crates/aegis-check/tests/lifecycle_vectors.rs) step by step, and [aegis-jni](../../crates/aegis-jni/tests/lifecycle_vectors.rs) again through the app's stored documents |
| Stored-ledger cases | [aegis-jni](../../crates/aegis-jni/tests/lifecycle_vectors.rs), all 58; [aegis-cli](../../crates/aegis-cli/tests/lifecycle_vectors.rs), the 14 its state file shares |
| Owner-authentication cases | [aegis-jni](../../crates/aegis-jni/tests/lifecycle_vectors.rs), through a Cancel in `App` |
| Vault traces | Nothing yet: `Vault.kt` has no replay |

The smaller functions the statements are written with are not pinned by a statement of their own: `applySetting`, `payee?`, `updateFirstPayee` and the record types. They sit in the same G1-locked files, so changing one needs `spec-lock-approved`, and the traces compare them with Rust. Cancel-only is decided by the decoder but not read by `stepOp`: the app itself refuses to release such an approval.

The model leaves out JSON, hex and PSBT parsing, the seal and the signature themselves, Keystore failures, and `u64` saturation (times and sums are `Nat`).

## Trust boundary

`check` reads a decoded PSBT. The decoder owns byte parsing (§5.1#1; a defect there is `DecodeResult.malformed`, which is REJECT), the txid hashes, and the phone's BIP32 derivation in `Account.keys`. A key missing from that table fails safe (HOLD for an input, REJECT for an output). A wrong key is not caught here. Signed-transaction checks (§5.4), the summary (§6), the reminders and the mismatch response (§7) are out of scope. State updates after an approval, writing the hold record and Cancel are outside `check` and modelled separately (above). The hold record and the rules are the phone's own durable state, and `ctx.rules` holds the rules in effect: a loosened rule reaches it only after its 24-hour cooling-off (§4.3), which the rule store enforces, not `check`.

Amounts are `Nat` here. The rules add amounts before comparing the totals with `maxMoney`, so a `u64` implementation must use checked addition and treat an overflow as a total above `maxMoney` (REJECT). Subtraction must saturate at zero as `Nat` does: `partialAmountFindings` (`est - outSum`, `est - ownerReturn`) and `locktimeAllowed` (`tip - 100`) rely on it, and a wrapping `u64` subtraction would turn the HOLD of `r_taproot_mixed` into a REJECT.

The vectors use toy scripts and keys with the P01 amounts, paths, sequences, locktimes and versions. `vectors/aegis_checker_vectors.json` is an expectation-only manifest: it records each vector's name, decision and required reasons (as Lean `repr` text), not its inputs. The reasons are a required subset: `check` may report further findings, so a differential test compares the decision exactly and the reasons as a subset. `vectors/aegis_checker_inputs.json` (from `export-inputs`) carries the full vectors. The phase-1 reference checker, [crates/aegis-check](../../crates/aegis-check/README.md), replays every one of them on the decoded PSBT and again as real PSBT bytes, with real txids substituted for the toy ones. Gate G1 locks the four `*Spec.lean` files, `lakefile.lean`, which decides the files that supply those modules, and `Axioms.lean`. `lake exe axioms` (from `Axioms.lean`) binds every locked theorem's kernel type to its `*Stmt` definition in its own spec file, and Gate G2 diffs `vectors/aegis_checker_vectors.json` (`export-vectors`), `vectors/aegis_checker_inputs.json` (`export-inputs`) and `vectors/aegis_lifecycle_traces.json` (`export-lifecycle-traces`) byte-for-byte (Lean's `Json` object rendering decides the key order).

## Choices the spec leaves open

These are marked so a reviewer can overrule them.

**P01 answer key (§10).** Under the default settings every P01 case except two ends in REJECT, HOLD or, where its only fault is a cap, WAIT (case 05). Case 04 (50,000 raised to 58,000 inside every cap) and case 21 (RBF signalled) MATCH by design: the owner catches 04 on the phone summary, and fee bumping cannot redirect funds. `r_intended_amount` shows 04 becoming REJECT once the owner enters an intended amount, and `r_rbf_disallowed` shows 21 becoming HOLD once the owner turns RBF off.

1. **Intended payment.** §5.2 asks for exactly one payee output with exactly the intended amount, and for a BIP 21 request that output's script must be the request's address. An intended payment for a name not in the payee book is REJECT. A BIP 21 address the payee book does not hold has no output to match, so it is REJECT too.
2. **Per-payee caps are keyed by payee name.** This transaction's amount to a payee (`paidTo`) counts every output to any entry with that name, rolling totals use each approval's recorded per-name totals (`Approval.paid`), and a hold's limit is the lowest on any entry with that name. A name repeated across entries therefore cannot split a payment under a cap or an intended amount (`r_dup_name_split_cap`, `r_dup_name_intended`).
3. **`NON_WITNESS_UTXO` disagreeing with the chain source** is REJECT. §5.1#2 only names disagreements involving `WITNESS_UTXO`.
4. **BIP 68 locks** are REJECT whatever the transaction version. With version 1 they have no effect, but version 1 is HOLD anyway.
5. **Sequence 0** is not a relative lock (lock value zero) but does signal RBF.
6. **A script that is both an enrolled payee and an owner script** is classified as payee. §4.2 now forbids enrolling an owner address, so this only arises from a bad payee book.
7. **A derivation entry on a payee output** is REJECT when it carries the owner's master fingerprint and HOLD (allowlist) otherwise.
8. **A transaction with change but no payee** (a consolidation) is allowed and, like a self-only transfer, is exempt from the debit caps (`ownerOnly`), since it moves nothing out of the wallet.
9. **Unsupported PSBT versions and an owner window above 1,000** are HOLD.
10. **A hold covers caps by kind and limit.** The record lists each cap exceeded at Confirm with its limit then (`CapKind × Nat`). At release a cap counts as met only if it is listed and its limit now is no lower (`covers`). For a payee cap, "its limit now" is the lowest limit on any entry with that name (`nameLimit`), so a repeated name cannot let a looser entry stand in for a tighter one. A cap the record does not list, or one tightened during the hold, gives WAIT again (§4.3: tightening applies to waiting payments; `r_hold_new_cap`, `r_hold_cap_tightened`). A rolling total that changed during the hold does not matter while the cap is covered.
11. **Release time.** §5.6 sets it to the later of Confirm + 24 h (over a cap) and the end of the payee's cooling-off. Here the cap part is `holdFindings` with `waived` and the cooling-off part is the ordinary cooling-off rule read against the earlier of the two clocks, so each is met only once its own time has passed, which is the same as passing the later of the two.
12. **The hold record is used without a check of its own.** `check` trusts the phone-written `confirmedAt`, `tipAtConfirm` and cap list; it does not recompute that the record was written for a WAIT.
