import Lean
import AegisChecker.Vectors
import AegisChecker.ExportJson

/-!
Prints every vector of `AegisChecker/Vectors.lean` in full, inputs included, as
JSON for the `aegis-check` Rust crate (`crates/aegis-check`). `export-vectors`
prints only the expectations; this file adds the owner context and the decoded
PSBT of each vector, and writes the expected findings as structured values
instead of Lean `repr` text, so the Rust checker can run every vector itself.

The values printed are the hand-written vectors, not `check`'s output;
`all_vectors_pass` proves `check` agrees with them. Byte strings are lowercase
hex. Accounts are printed once, in `accounts`, and each context names its
account by index. The encoders are in `AegisChecker/ExportJson.lean`.
-/
open Lean Aegis.Checker Aegis.Checker.Vectors Aegis.Checker.ExportJson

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
