namespace Mersenne31

/-- Mersenne31 prime modulus: `p = 2^31 - 1 = 2147483647`. -/
def P : Nat := 2 ^ 31 - 1

/-- Single fast Mersenne31 bit-shift reduction step: `(x & p) + (x >> 31)`. -/
def reduceStep (x : Nat) : Nat :=
  (x &&& P) + (x >>> 31)

/-- Two-step branchless-friendly fast reduction with final canonical subtraction for `x < 2^62`. -/
def fastReduce (x : Nat) : Nat :=
  let s1 := reduceStep x
  let s2 := reduceStep s1
  if s2 ≥ P then s2 - P else s2

/-- Exact Mersenne31 addition on canonical elements `a, b < P`. -/
def addRaw (a b : Nat) : Nat :=
  let s := a + b
  if s ≥ P then s - P else s

/-- Exact Mersenne31 additive inverse on canonical element `a < P`. -/
def negRaw (a : Nat) : Nat :=
  if a = 0 then 0 else P - a

/-- Exact Mersenne31 subtraction on canonical elements `a, b < P`. -/
def subRaw (a b : Nat) : Nat :=
  if a ≥ b then a - b else a + P - b

/-- Exact Mersenne31 multiplication using fast bit-shift reduction `(x & p) + (x >> 31)`. -/
def mulRaw (a b : Nat) : Nat :=
  fastReduce (a * b)

/-- Statement definitions locked in Spec (proved in Mersenne31Proofs.lean). -/
def ReduceStepModEqStmt : Prop :=
  ∀ x : Nat, reduceStep x % P = x % P

def FastReduceLtPStmt : Prop :=
  ∀ x : Nat, x < 2 ^ 62 → fastReduce x < P

def FastReduceEqModStmt : Prop :=
  ∀ x : Nat, x < 2 ^ 62 → fastReduce x = x % P

def AddClosureStmt : Prop :=
  ∀ a b : Nat, a < P → b < P → addRaw a b < P

def NegClosureStmt : Prop :=
  ∀ a : Nat, a < P → negRaw a < P

def SubClosureStmt : Prop :=
  ∀ a b : Nat, a < P → b < P → subRaw a b < P

def MulClosureStmt : Prop :=
  ∀ a b : Nat, a < P → b < P → mulRaw a b < P

def AddEqModStmt : Prop :=
  ∀ a b : Nat, a < P → b < P → addRaw a b = (a + b) % P

def MulEqModStmt : Prop :=
  ∀ a b : Nat, a < P → b < P → mulRaw a b = (a * b) % P

def AddCommStmt : Prop :=
  ∀ a b : Nat, a < P → b < P → addRaw a b = addRaw b a

def AddAssocStmt : Prop :=
  ∀ a b c : Nat, a < P → b < P → c < P → addRaw (addRaw a b) c = addRaw a (addRaw b c)

def AddZeroStmt : Prop :=
  ∀ a : Nat, a < P → addRaw a 0 = a

def AddNegSelfStmt : Prop :=
  ∀ a : Nat, a < P → addRaw a (negRaw a) = 0

def SubEqAddNegStmt : Prop :=
  ∀ a b : Nat, a < P → b < P → subRaw a b = addRaw a (negRaw b)

def SubAddCancelStmt : Prop :=
  ∀ a b : Nat, a < P → b < P → addRaw (subRaw a b) b = a

def MulCommStmt : Prop :=
  ∀ a b : Nat, a < P → b < P → mulRaw a b = mulRaw b a

def MulAssocStmt : Prop :=
  ∀ a b c : Nat, a < P → b < P → c < P → mulRaw (mulRaw a b) c = mulRaw a (mulRaw b c)

def MulOneStmt : Prop :=
  ∀ a : Nat, a < P → mulRaw a 1 = a

def MulZeroStmt : Prop :=
  ∀ a : Nat, a < P → mulRaw a 0 = 0

def LeftDistribStmt : Prop :=
  ∀ a b c : Nat, a < P → b < P → c < P →
    mulRaw a (addRaw b c) = addRaw (mulRaw a b) (mulRaw a c)

def RightDistribStmt : Prop :=
  ∀ a b c : Nat, a < P → b < P → c < P →
    mulRaw (addRaw a b) c = addRaw (mulRaw a c) (mulRaw b c)

end Mersenne31
