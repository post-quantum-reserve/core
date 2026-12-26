import Lean
import AegisChecker.Vectors

/-!
Prints the expected decision and reasons of every vector in
`AegisChecker/Vectors.lean` as JSON, for the phase-1 reference checker.
The values printed are the hand-written expectations, not `check`'s output;
`all_vectors_pass` proves the two agree. This is an expectation-only manifest:
the vectors' inputs are not exported, and findings are Lean `repr` text.
-/
open Lean Aegis.Checker Aegis.Checker.Vectors

def decisionName : Decision → String
  | .matched => "MATCH"
  | .wait => "WAIT"
  | .hold => "HOLD"
  | .reject => "REJECT"

def entry (v : String × Vector) : Json :=
  Json.mkObj [("name", Json.str v.1), ("decision", Json.str (decisionName v.2.expect)),
    ("because", Json.arr (v.2.because.map (fun f => Json.str ((repr f).pretty 1000000))).toArray)]

def main : IO Unit :=
  IO.println (Json.mkObj [
    ("p01_vectors", Json.arr (p01Vectors.map entry).toArray),
    ("rule_vectors", Json.arr (ruleVectors.map entry).toArray)]).pretty
