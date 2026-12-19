import Lean
import AegisChecker

/-!
Prints every vector of `AegisChecker/Vectors.lean` in full, inputs included, as
JSON for the `aegis-check` Rust crate (`crates/aegis-check`). `export-vectors`
prints only the expectations; this file adds the owner context and the decoded
PSBT of each vector, and writes the expected findings as structured values
instead of Lean `repr` text, so the Rust checker can run every vector itself.

The values printed are the hand-written vectors, not `check`'s output;
`all_vectors_pass` proves `check` agrees with them. Byte strings are lowercase
hex. Accounts are printed once, in `accounts`, and each context names its
account by index. `Account.highestUsed` and `Account.window` are functions in Lean and are
printed at both chains.
-/
open Lean Aegis.Checker Aegis.Checker.Vectors

def hexDigit (n : Nat) : Char :=
  if n < 10 then Char.ofNat (48 + n) else Char.ofNat (87 + n)

def hex (b : Bytes) : Json :=
  Json.str (String.join (b.map (fun x => String.ofList [hexDigit (x.toNat / 16), hexDigit (x.toNat % 16)])))

def num (n : Nat) : Json := Json.num (JsonNumber.fromNat n)

def opt {α} (f : α → Json) : Option α → Json
  | some a => f a
  | none => Json.null

def arr {α} (f : α → Json) (l : List α) : Json := Json.arr (l.map f).toArray

def chainName : Chain → String
  | .external => "external"
  | .internal => "internal"

def kindName : ScriptKind → String
  | .p2wpkh => "p2wpkh" | .p2wsh => "p2wsh" | .p2tr => "p2tr" | .p2pkh => "p2pkh"
  | .p2sh => "p2sh" | .opReturn => "op_return" | .other => "other"

def globalKeyName : GlobalKey → String
  | .unsignedTx => "unsigned_tx" | .xpub => "xpub" | .txVersion => "tx_version"
  | .fallbackLocktime => "fallback_locktime" | .inputCount => "input_count"
  | .outputCount => "output_count" | .txModifiable f => s!"tx_modifiable:{f}"
  | .version => "version" | .proprietary => "proprietary" | .other t => s!"other:{t}"

def inputKeyName : InputKey → String
  | .nonWitnessUtxo => "non_witness_utxo" | .witnessUtxo => "witness_utxo"
  | .partialSig => "partial_sig" | .sighashType => "sighash_type"
  | .redeemScript => "redeem_script" | .witnessScript => "witness_script"
  | .bip32Derivation => "bip32_derivation" | .finalScriptSig => "final_scriptsig"
  | .finalScriptWitness => "final_scriptwitness" | .previousTxid => "previous_txid"
  | .outputIndex => "output_index" | .sequence => "sequence"
  | .requiredTimeLocktime => "required_time_locktime"
  | .requiredHeightLocktime => "required_height_locktime"
  | .tapKeySig => "tap_key_sig" | .tapScriptSig => "tap_script_sig"
  | .tapLeafScript => "tap_leaf_script" | .tapBip32Derivation => "tap_bip32_derivation"
  | .tapInternalKey => "tap_internal_key" | .tapMerkleRoot => "tap_merkle_root"
  | .proprietary => "proprietary" | .other t => s!"other:{t}"

def outputKeyName : OutputKey → String
  | .redeemScript => "redeem_script" | .witnessScript => "witness_script"
  | .bip32Derivation => "bip32_derivation" | .amount => "amount" | .script => "script"
  | .tapInternalKey => "tap_internal_key" | .tapTree => "tap_tree"
  | .tapBip32Derivation => "tap_bip32_derivation" | .proprietary => "proprietary"
  | .other t => s!"other:{t}"

def decisionName : Decision → String
  | .matched => "MATCH"
  | .wait => "WAIT"
  | .hold => "HOLD"
  | .reject => "REJECT"

def txOut (t : TxOut) : Json := Json.mkObj [("value", num t.value), ("script", hex t.script)]
def outPoint (o : OutPoint) : Json := Json.mkObj [("txid", hex o.txid), ("vout", num o.vout)]

def keyOrigin (k : KeyOrigin) : Json :=
  Json.mkObj [("key", hex k.key), ("fingerprint", hex k.fingerprint), ("path", arr num k.path)]

def derivation (d : Derivation) : Json :=
  Json.mkObj [("origin", keyOrigin d.origin), ("tap", Json.bool d.tap),
    ("leaf_hashes", arr hex d.leafHashes)]

def prevTx (p : PrevTx) : Json := Json.mkObj [("txid", hex p.txid), ("outputs", arr txOut p.outputs)]

def input (i : Input) : Json :=
  Json.mkObj [("prevout", outPoint i.prevout), ("sequence", num i.sequence),
    ("keys", arr (Json.str ∘ inputKeyName) i.keys),
    ("non_witness_utxo", opt prevTx i.nonWitnessUtxo), ("witness_utxo", opt txOut i.witnessUtxo),
    ("sighash", opt num i.sighash), ("derivations", arr derivation i.derivations),
    ("tap_internal_key", opt hex i.tapInternalKey)]

def output (o : Output) : Json :=
  Json.mkObj [("txout", txOut o.txout), ("keys", arr (Json.str ∘ outputKeyName) o.keys),
    ("derivations", arr derivation o.derivations), ("tap_internal_key", opt hex o.tapInternalKey)]

def psbt (p : Psbt) : Json :=
  Json.mkObj [("psbt_version", num p.psbtVersion), ("global_keys", arr (Json.str ∘ globalKeyName) p.globalKeys),
    ("txid", hex p.txid), ("tx_version", num p.txVersion), ("locktime", num p.locktime),
    ("inputs", arr input p.inputs), ("outputs", arr output p.outputs)]

def derivedKey (k : DerivedKey) : Json :=
  Json.mkObj [("chain", Json.str (chainName k.chain)), ("index", num k.index),
    ("script", hex k.script), ("origin", keyOrigin k.origin)]

def account (a : Account) : Json :=
  Json.mkObj [("kind", Json.str (kindName a.kind)), ("fingerprint", hex a.fingerprint),
    ("keys", arr derivedKey a.keys),
    ("highest_used", Json.mkObj [("external", opt num (a.highestUsed .external)),
                                 ("internal", opt num (a.highestUsed .internal))]),
    ("window", Json.mkObj [("external", num (a.window .external)), ("internal", num (a.window .internal))])]

def payee (e : Payee) : Json :=
  Json.mkObj [("name", Json.str e.name), ("scripts", arr hex e.scripts),
    ("enrolled_at", num e.enrolledAt), ("cooling_off", num e.coolingOff),
    ("cap", opt num e.cap), ("day_cap", opt num e.dayCap), ("month_cap", opt num e.monthCap)]

def rules (r : Rules) : Json :=
  Json.mkObj [("fee_rate_cap", num r.feeRateCap), ("fee_cap", num r.feeCap),
    ("payment_cap", num r.paymentCap), ("day_cap", num r.dayCap), ("month_cap", num r.monthCap),
    ("allow_rbf", Json.bool r.allowRbf)]

def approval (h : Approval) : Json :=
  Json.mkObj [("txid", hex h.txid), ("time", num h.time), ("debit", num h.debit),
    ("voided", Json.bool h.voided),
    ("paid", arr (fun (q : String × Nat) => Json.arr #[Json.str q.1, num q.2]) h.paid)]

def tagged (t : String) (args : List Json) : Json :=
  Json.mkObj [("tag", Json.str t), ("args", Json.arr args.toArray)]

def chainState (c : ChainState) : Json :=
  Json.mkObj [("tip", num c.tip), ("synced_at", num c.syncedAt),
    ("utxos", arr (fun (u : OutPoint × TxOut) => Json.mkObj [("outpoint", outPoint u.1), ("txout", txOut u.2)]) c.utxos),
    ("used", arr hex c.used),
    ("reserved", arr (fun (r : Bytes × Bytes) => Json.mkObj [("script", hex r.1), ("txid", hex r.2)]) c.reserved),
    ("confirmations", arr (fun (u : OutPoint × Nat) => Json.mkObj [("outpoint", outPoint u.1), ("count", num u.2)]) c.confirmations),
    ("mtp", num c.mtp)]

def capKind : CapKind → Json
  | .payee n => tagged "payee" [Json.str n]
  | .payeeDay n => tagged "payee_day" [Json.str n]
  | .payeeMonth n => tagged "payee_month" [Json.str n]
  | .payment => tagged "payment" []
  | .day => tagged "day" []
  | .month => tagged "month" []

def holdRecord (h : HoldRecord) : Json :=
  Json.mkObj [("txid", hex h.txid), ("confirmed_at", num h.confirmedAt),
    ("tip_at_confirm", num h.tipAtConfirm), ("caps", arr (fun (r : CapKind × Nat) => Json.mkObj [("cap", capKind r.1), ("limit", num r.2)]) h.caps)]

/-- `acct` is the index of the context's account in the top-level `accounts` list. -/
def context (c : Context) (acct : Nat) : Json :=
  Json.mkObj [("now", num c.now), ("account", num acct), ("payees", arr payee c.payees),
    ("rules", rules c.rules), ("history", arr approval c.history), ("chain", chainState c.chain),
    ("intended", opt (fun (q : Intended) => Json.mkObj [("name", Json.str q.payee), ("amount", num q.amount),
      ("script", opt hex q.script)]) c.intended),
    ("hold", opt holdRecord c.hold)]

def finding : Finding → Json
  | .unsupportedAccount => tagged "unsupported_account" []
  | .unsupportedPsbtVersion => tagged "unsupported_psbt_version" []
  | .windowTooLarge => tagged "window_too_large" []
  | .staleChainData => tagged "stale_chain_data" []
  | .staleTip => tagged "stale_tip" []
  | .noInputs => tagged "no_inputs" []
  | .noOutputs => tagged "no_outputs" []
  | .duplicateInput o => tagged "duplicate_input" [outPoint o]
  | .globalKeyNotAllowed k => tagged "global_key_not_allowed" [Json.str (globalKeyName k)]
  | .inputKeyNotAllowed o k => tagged "input_key_not_allowed" [outPoint o, Json.str (inputKeyName k)]
  | .outputKeyNotAllowed s k => tagged "output_key_not_allowed" [hex s, Json.str (outputKeyName k)]
  | .prevTxMismatch o => tagged "prev_tx_mismatch" [outPoint o]
  | .prevIndexMissing o => tagged "prev_index_missing" [outPoint o]
  | .fundingConflict o => tagged "funding_conflict" [outPoint o]
  | .fundingMissing o => tagged "funding_missing" [outPoint o]
  | .inputNotOwned o => tagged "input_not_owned" [outPoint o]
  | .sighashNotAllowed o => tagged "sighash_not_allowed" [outPoint o]
  | .inputDerivationMismatch o => tagged "input_derivation_mismatch" [outPoint o]
  | .outputDerivationMismatch s => tagged "output_derivation_mismatch" [hex s]
  | .outputClaimsOwner s => tagged "output_claims_owner" [hex s]
  | .nonStandardOutput s => tagged "non_standard_output" [hex s]
  | .unknownOutput s => tagged "unknown_output" [hex s]
  | .selfInPayment s => tagged "self_in_payment" [hex s]
  | .splitChange => tagged "split_change" []
  | .payeeCoolingOff n => tagged "payee_cooling_off" [Json.str n]
  | .amountOutOfRange => tagged "amount_out_of_range" []
  | .outputsExceedInputs => tagged "outputs_exceed_inputs" []
  | .feeOverCap f c => tagged "fee_over_cap" [num f, num c]
  | .payeeCapExceeded n => tagged "payee_cap_exceeded" [Json.str n]
  | .paymentCapExceeded d => tagged "payment_cap_exceeded" [num d]
  | .dayCapExceeded t => tagged "day_cap_exceeded" [num t]
  | .monthCapExceeded t => tagged "month_cap_exceeded" [num t]
  | .versionNotTwo => tagged "version_not_two" []
  | .locktimeNotAllowed => tagged "locktime_not_allowed" []
  | .relativeTimelock o => tagged "relative_timelock" [outPoint o]
  | .relativeLockAge o => tagged "relative_lock_age" [outPoint o]
  | .rbfNotAllowed => tagged "rbf_not_allowed" []
  | .dustOutput s => tagged "dust_output" [hex s]
  | .intendedAmountMismatch n => tagged "intended_amount_mismatch" [Json.str n]
  | .unintendedPayee s => tagged "unintended_payee" [hex s]
  | .intendedOutputCount n => tagged "intended_output_count" [Json.str n]
  | .intendedScriptMismatch n => tagged "intended_script_mismatch" [Json.str n]
  | .holdNotReleased => tagged "hold_not_released" []
  | .payeeDayCapExceeded n => tagged "payee_day_cap_exceeded" [Json.str n]
  | .payeeMonthCapExceeded n => tagged "payee_month_cap_exceeded" [Json.str n]

/-- The distinct accounts of all vectors, printed once each: every vector shares
one of a few 52-key accounts. -/
def accounts : List Json :=
  ((p01Vectors ++ ruleVectors).map (fun v => account v.2.ctx.account)).foldl
    (fun acc j => if acc.contains j then acc else acc ++ [j]) []

def entry (v : String × Vector) : Json :=
  Json.mkObj [("name", Json.str v.1), ("decision", Json.str (decisionName v.2.expect)),
    ("because", arr finding v.2.because),
    -- Every finding `findings` reports, in order, so a port can be compared
    -- exactly on the decoded PSBT and not only against the required subset.
    ("findings", arr finding (findings v.2.ctx v.2.psbt)),
    ("context", context v.2.ctx (accounts.idxOf (account v.2.ctx.account))),
    ("psbt", psbt v.2.psbt)]

def main : IO Unit :=
  IO.println (Json.mkObj [
    ("accounts", Json.arr accounts.toArray),
    ("p01_vectors", Json.arr (p01Vectors.map entry).toArray),
    ("rule_vectors", Json.arr (ruleVectors.map entry).toArray)]).pretty
