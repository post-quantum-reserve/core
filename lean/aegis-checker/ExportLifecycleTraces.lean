import AegisChecker.TraceVectors
import AegisChecker.ExportJson

/-!
Prints every trace of `AegisChecker/TraceVectors.lean` as JSON for the Rust replays
in `crates/aegis-check`, `crates/aegis-cli` and `crates/aegis-jni`.

The values printed are the hand-written expectations, not the model's output;
`all_lifecycle_traces_pass` proves the model agrees with them. Accounts and PSBTs
are printed once each, and operations name them by index. The encoders shared with
`export-inputs` are in `AegisChecker/ExportJson.lean`.
-/
open Lean Aegis.Checker Aegis.Checker.ExportJson
open Aegis.Approval Aegis.Accounting Aegis.Persistence Aegis.Checker.TraceVectors

def jstr (s : String) : Json := Json.str s

def intendedJson (q : Intended) : Json :=
  Json.mkObj [("name", jstr q.payee), ("amount", num q.amount), ("script", opt hex q.script)]

def statusName : Status → String
  | .held => "held" | .released => "released" | .voided => "voided" | .mined => "mined"

def methodName : Method → String
  | .scanned => "scanned" | .typedAndConfirmed => "typed_and_confirmed"

def payeeEntryJson (e : PayeeEntry) : Json :=
  Json.mkObj [("name", jstr e.name),
    ("addresses", arr (fun (a : PayeeAddress) => Json.mkObj [("script", hex a.script),
      ("added_at", num a.addedAt), ("method", jstr (methodName a.method))]) e.addresses),
    ("cooling_off", num e.coolingOff), ("cap", opt num e.cap),
    ("day_cap", opt num e.dayCap), ("month_cap", opt num e.monthCap)]

def settingJson : Setting → Json
  | .feeRateCap v => tagged "fee_rate_cap" [num v]
  | .feeCap v => tagged "fee_cap" [num v]
  | .paymentCap v => tagged "payment_cap" [num v]
  | .dayCap v => tagged "day_cap" [num v]
  | .monthCap v => tagged "month_cap" [num v]
  | .allowRbf v => tagged "allow_rbf" [Json.bool v]
  | .window c v => tagged "window" [jstr (chainName c), num v]
  | .payeeCap n v => tagged "payee_cap" [jstr n, opt num v]
  | .payeeDayCap n v => tagged "payee_day_cap" [jstr n, opt num v]
  | .payeeMonthCap n v => tagged "payee_month_cap" [jstr n, opt num v]
  | .coolingOff n v => tagged "cooling_off" [jstr n, num v]

def windowJson (w : PerChain Nat) : Json :=
  Json.mkObj [("external", num w.external), ("internal", num w.internal)]

def pendingJson (l : List (Nat × Setting)) : Json :=
  arr (fun (q : Nat × Setting) =>
    Json.mkObj [("effective_at", num q.1), ("setting", settingJson q.2)]) l

def recordFields (txid : Bytes) (confirmedAt debit : Nat) (paid : List (String × Nat))
    (reserved : List Bytes) (inputs : List OutPoint) (hold : Option HoldRecord)
    (releaseAt : Nat) : List (String × Json) :=
  [("txid", hex txid), ("confirmed_at", num confirmedAt), ("debit", num debit),
    ("paid", arr (fun (q : String × Nat) => Json.arr #[jstr q.1, num q.2]) paid),
    ("reserved", arr hex reserved), ("inputs", arr outPoint inputs),
    ("hold", opt holdRecord hold), ("release_at", num releaseAt)]

def recordJson (a : ApprovalRecord) : Json :=
  Json.mkObj (recordFields a.txid a.confirmedAt a.debit a.paid a.reserved a.inputs a.hold
    a.releaseAt ++ [("status", jstr (statusName a.status)),
    ("intended", opt intendedJson a.intended)])

def stateJson (s : State) : Json :=
  Json.mkObj [("payees", arr payeeEntryJson s.payees), ("rules", rules s.rules),
    ("window", windowJson s.window), ("pending", pendingJson s.pending),
    ("approvals", arr recordJson s.approvals), ("spent", arr hex s.spent)]

def reservedJson (l : List (Bytes × Bytes)) : Json :=
  arr (fun (r : Bytes × Bytes) => Json.mkObj [("script", hex r.1), ("txid", hex r.2)]) l

/-! ## Operations -/

def opAccount? : Op → Option Account
  | .confirm e _ | .release e _ => some e.account
  | .addPayee a .. | .addAddress a .. => some a
  | _ => none

def opPsbt? : Op → Option Psbt
  | .confirm _ p | .release _ p => some p
  | _ => none

def allOps : List Op := stateTraces.flatMap (fun t => t.steps.map TraceStep.op)

def distinct (l : List Json) : List Json :=
  l.foldl (fun acc j => if acc.contains j then acc else acc ++ [j]) []

def accounts : List Json := distinct (allOps.filterMap (fun o => (opAccount? o).map account))
def psbts : List Json := distinct (allOps.filterMap (fun o => (opPsbt? o).map ExportJson.psbt))

def accountIdx (a : Account) : Json := num (accounts.idxOf (account a))

def externalJson (e : External) : List (String × Json) :=
  [("now", num e.now), ("account", accountIdx e.account), ("chain", chainState e.chain),
    ("intended", opt intendedJson e.intended)]

def clocksJson (c : Clocks) : Json :=
  Json.mkObj [("phone", num c.phone), ("mtp", num c.mtp)]

def opJson : Op → Json
  | .confirm e p => Json.mkObj (("op", jstr "confirm") ::
      ("psbt", num (psbts.idxOf (ExportJson.psbt p))) :: externalJson e)
  | .release e p => Json.mkObj (("op", jstr "release") ::
      ("psbt", num (psbts.idxOf (ExportJson.psbt p))) :: externalJson e)
  | .cancel t => Json.mkObj [("op", jstr "cancel"), ("txid", hex t)]
  | .observeSpends l c => Json.mkObj [("op", jstr "observe_spends"),
      ("spends", arr (fun (s : OutPoint × Txid × Nat) => Json.mkObj [("outpoint", outPoint s.1),
        ("by", hex s.2.1), ("confirmations", num s.2.2)]) l), ("clocks", clocksJson c)]
  | .setRule s c => Json.mkObj [("op", jstr "set_rule"), ("setting", settingJson s),
      ("clocks", clocksJson c)]
  | .addPayee a n s m co c => Json.mkObj [("op", jstr "add_payee"), ("account", accountIdx a),
      ("name", jstr n), ("script", hex s), ("method", jstr (methodName m)),
      ("cooling_off", num co), ("clocks", clocksJson c)]
  | .addAddress a n s m c => Json.mkObj [("op", jstr "add_address"), ("account", accountIdx a),
      ("name", jstr n), ("script", hex s), ("method", jstr (methodName m)),
      ("clocks", clocksJson c)]
  | .removePayee n => Json.mkObj [("op", jstr "remove_payee"), ("name", jstr n)]

def errorJson : StateError → Json
  | .storeErr => tagged "store" []
  | .notApprovable d fs => tagged "not_approvable" [jstr (decisionName d), arr finding fs]
  | .notHeld => tagged "not_held" []
  | .spent => tagged "spent" []
  | .changed => tagged "changed" []
  | .tooEarly t => tagged "too_early" [num t]
  | .unknownPayee => tagged "unknown_payee" []
  | .duplicateName => tagged "duplicate_name" []
  | .scriptInUse => tagged "script_in_use" []
  | .ownScript => tagged "own_script" []
  | .nonStandardScript => tagged "non_standard_script" []
  | .coolingOffTooShort => tagged "cooling_off_too_short" []
  | .windowTooLarge => tagged "window_too_large" []
  | .clockAhead => tagged "clock_ahead" []

def outcomeJson : Outcome → Json
  | .showQr t => tagged "show_qr" [hex t]
  | .held t r => tagged "held" [hex t, num r]
  | .ok => tagged "ok" []
  | .cancelled l => tagged "cancelled" [arr hex l]
  | .effectiveAt t => tagged "effective_at" [num t]
  | .err e => tagged "error" [errorJson e]

def stepJson (s : TraceStep) : Json :=
  Json.mkObj [
    ("store", jstr (match s.store with | .commitOk => "commit_ok" | .commitErr => "commit_err")),
    ("op", opJson s.op), ("outcome", outcomeJson s.out), ("state", stateJson s.post),
    ("reserved", reservedJson s.reserved)]

def stateTraceJson (t : StateTrace) : Json :=
  Json.mkObj [("name", jstr t.name), ("initial", stateJson t.init),
    ("steps", arr stepJson t.steps)]

/-! ## Stored documents and the vault -/

def storedIntentJson : StoredIntent → Json
  | .none => Json.null
  | .valid i => intendedJson i
  | .unavailable => jstr "unavailable"

def rawApprovalJson (r : RawApprovalEntry) : Json :=
  Json.mkObj (recordFields r.txid r.confirmedAt r.debit r.paid r.reserved r.inputs r.hold
    r.releaseAt ++ [("status", jstr r.statusName), ("voided", opt Json.bool r.voidedFlag),
    ("mined", opt Json.bool r.minedFlag), ("intended", storedIntentJson r.intent)])

def rawExtraJson (x : RawExtraEntry) : Json :=
  Json.mkObj [("txid", hex x.txid), ("psbt_txid", opt hex x.psbtTxid),
    ("relay_txid", opt hex x.relayTxid), ("approved_txid", opt hex x.approvedTxid),
    ("psbt_outputs", arr txOut x.psbtOutputs)]

def decodedJson (d : DecodedLedger) : Json :=
  Json.mkObj [("approvals", arr recordJson d.approvals), ("spent", arr hex d.spent),
    ("given_out", arr hex d.givenOut),
    ("extras", arr (fun (x : DecodedExtra) => Json.mkObj [("txid", hex x.txid),
      ("exposed", Json.bool x.exposed), ("cancel_only", Json.bool x.cancelOnly)]) d.extras)]

def ledgerCaseJson (c : LedgerDecodeCase) : Json :=
  Json.mkObj [("name", jstr c.name), ("shared", Json.bool c.shared),
    ("version", num c.doc.version), ("approvals", arr rawApprovalJson c.doc.approvals),
    ("spent", arr hex c.doc.spent), ("given_out", opt (arr hex) c.doc.givenOut),
    ("extras", arr rawExtraJson c.doc.extras),
    -- null: the ledger is refused.
    ("expect", opt decodedJson c.expect)]

def enrollJson (e : EnrollRecord) : Json :=
  Json.mkObj [("descriptor", jstr e.descriptor), ("network", jstr e.network)]

def configJson (c : ConfigSnapshot) : Json :=
  Json.mkObj [("enroll", opt enrollJson c.enroll), ("payees", arr payeeEntryJson c.payees),
    ("rules", rules c.rules), ("window", windowJson c.window), ("pending", pendingJson c.pending)]

def authCaseJson (c : CommitAuthCase) : Json :=
  Json.mkObj [("name", jstr c.name), ("saved", configJson c.saved),
    ("enroll", opt enrollJson c.enroll), ("state", stateJson c.state),
    ("rule_now", num c.ruleNow), ("unchanged", Json.bool c.unchanged)]

def markerJson (m : Marker) : Json :=
  Json.mkObj [("gen", num m.gen), ("digest", hex m.digest)]

def chainMetaJson (c : ChainMeta) : Json :=
  Json.mkObj [("mtp", num c.mtp), ("synced_at", num c.syncedAt)]

def vaultJson (v : VaultState) : Json :=
  Json.mkObj [("seal_key_exists", Json.bool v.sealKeyExists),
    ("committed", opt markerJson v.committed), ("pending", opt markerJson v.pending),
    ("disk_digest", opt hex v.diskDigest), ("frozen", Json.bool v.frozen),
    ("reimported", opt chainMetaJson v.reimported)]

def cutName : SealCut → String
  | .afterSealKey => "after_seal_key"
  | .afterPendingBeforeFile => "after_pending_before_file"
  | .afterFileBeforeCommit => "after_file_before_commit"
  | .complete => "complete"

def vaultEventJson : VaultEvent → Json
  | .act .openOrCheck => tagged "open" []
  | .act (.seal d c) => tagged "seal" [hex d, jstr (cutName c)]
  | .act (.importChain c) => tagged "import_chain" [chainMetaJson c]
  | .act (.recover a n r) => tagged "recover" [Json.bool a, num n, Json.bool r]
  | .replaceFile d => tagged "replace_file" [opt hex d]

def vaultResultJson : VaultResult → Json
  | .cleanInstall => tagged "clean_install" []
  | .ready g d => tagged "ready" [num g, hex d]
  | .wrotePartial => tagged "wrote_partial" []
  | .froze => tagged "froze" []
  | .imported => tagged "imported" []
  | .recovered g d => tagged "recovered" [num g, hex d]
  | .refused => tagged "refused" []

def vaultTraceJson (t : VaultTrace) : Json :=
  Json.mkObj [("name", jstr t.name), ("initial", vaultJson t.init),
    ("steps", arr (fun (s : VaultTraceStep) => Json.mkObj [("event", vaultEventJson s.event),
      ("outcome", opt vaultResultJson s.out), ("state", vaultJson s.post)]) t.steps)]

def main : IO Unit :=
  IO.println (Json.mkObj [
    ("accounts", Json.arr accounts.toArray),
    ("psbts", Json.arr psbts.toArray),
    ("state_traces", arr stateTraceJson stateTraces),
    ("persistence_traces", Json.mkObj [
      ("ledger_decode_cases", arr ledgerCaseJson ledgerCases),
      ("commit_auth_cases", arr authCaseJson commitAuthCases),
      ("vault_traces", arr vaultTraceJson vaultTraces)])]).pretty
