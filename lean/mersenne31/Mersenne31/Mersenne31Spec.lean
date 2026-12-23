namespace Mersenne31

/-- The Mersenne31 prime modulus `p = 2^31 - 1 = 2147483647`. -/
def P : Nat := 2 ^ 31 - 1

/-- Single fast Mersenne31 bit-shift fold `(x & p) + (x >> 31)` with zero division instructions. -/
def reduceStep (x : Nat) : Nat :=
  (x &&& P) + (x >>> 31)

/--
  Exact division-free Mersenne31 reduction for any 62-bit product (`x < 2^62`, covering all
  products `a * b` of 31-bit field elements): two bit-shift folds followed by one final
  conditional subtraction of `P`.
-/
def fastReduce (x : Nat) : Nat :=
  let s1 := reduceStep x
  let s2 := reduceStep s1
  if P ≤ s2 then s2 - P else s2

/-- Exact Mersenne31 field addition for canonical elements `a, b < P`. -/
def add (a b : Nat) : Nat :=
  let s := a + b
  if P ≤ s then s - P else s

/-- Exact Mersenne31 field negation for canonical element `a < P`. -/
def neg (a : Nat) : Nat :=
  if a = 0 then 0 else P - a

/-- Exact Mersenne31 field subtraction for canonical elements `a, b < P`. -/
def sub (a b : Nat) : Nat :=
  if b ≤ a then a - b else (a + P) - b

/-- Exact Mersenne31 field multiplication via fast bit-shift reduction. -/
def mul (a b : Nat) : Nat :=
  fastReduce (a * b)

/-- The four field operations, so that a statement about several of them still has
one parameter. -/
structure FieldOps where
  add : Nat → Nat → Nat
  sub : Nat → Nat → Nat
  neg : Nat → Nat
  mul : Nat → Nat → Nat

/-- The operations defined above. -/
def fieldOps : FieldOps := { add := add, sub := sub, neg := neg, mul := mul }

/-! Each locked statement `XStmt` is a one-argument predicate `XFor` applied to the
definition it constrains. G2 (`Axioms.lean`) requires an audited theorem
`¬ XFor broken` for some other candidate (`L-261216-qzii`). -/

/-- `fold` preserves the residue mod `P` for all `x : Nat`. -/
def ReduceStepModFor (fold : Nat → Nat) : Prop :=
  ∀ x : Nat, (fold x) % P = x % P

/-- Locked Statement 1: Single bit-shift fold `(x & P) + (x >> 31)` preserves residue mod `P` for all `x : Nat`. -/
def ReduceStepModStmt : Prop := ReduceStepModFor reduceStep

/-- `reduce` equals `Nat.mod x (2^31 - 1)` for all `x < 2^62`. -/
def FastReduceEqModFor (reduce : Nat → Nat) : Prop :=
  ∀ x : Nat, x < 2 ^ 62 → reduce x = x % P

/-- Locked Statement 2: Fast bit-shift reduction equals `Nat.mod x (2^31 - 1)` for all `x < 2^62`. -/
def FastReduceEqModStmt : Prop := FastReduceEqModFor fastReduce

/-- `reduce` is closed in `[0, P)` for all `x < 2^62`. -/
def FastReduceClosureFor (reduce : Nat → Nat) : Prop :=
  ∀ x : Nat, x < 2 ^ 62 → reduce x < P

/-- Locked Statement 3: Fast bit-shift reduction is closed in `[0, P)` for all `x < 2^62`. -/
def FastReduceClosureStmt : Prop := FastReduceClosureFor fastReduce

/-- All four operations keep canonical field elements `< P`. -/
def FieldClosureFor (o : FieldOps) : Prop :=
  ∀ a b : Nat, a < P → b < P →
    o.add a b < P ∧ o.sub a b < P ∧ o.neg a < P ∧ o.mul a b < P

/-- Locked Statement 4: Closure of `add`, `sub`, `neg`, and `mul` on canonical field elements `< P`. -/
def FieldClosureStmt : Prop := FieldClosureFor fieldOps

/-- Addition and multiplication commute. -/
def FieldCommFor (o : FieldOps) : Prop :=
  ∀ a b : Nat, a < P → b < P →
    o.add a b = o.add b a ∧ o.mul a b = o.mul b a

/-- Locked Statement 5: Commutativity of Mersenne31 addition and multiplication. -/
def FieldCommStmt : Prop := FieldCommFor fieldOps

/-- Addition and multiplication associate. -/
def FieldAssocFor (o : FieldOps) : Prop :=
  ∀ a b c : Nat, a < P → b < P → c < P →
    o.add (o.add a b) c = o.add a (o.add b c) ∧
    o.mul (o.mul a b) c = o.mul a (o.mul b c)

/-- Locked Statement 6: Associativity of Mersenne31 addition and multiplication. -/
def FieldAssocStmt : Prop := FieldAssocFor fieldOps

/-- Multiplication distributes over addition on both sides. -/
def FieldDistribFor (o : FieldOps) : Prop :=
  ∀ a b c : Nat, a < P → b < P → c < P →
    o.mul a (o.add b c) = o.add (o.mul a b) (o.mul a c) ∧
    o.mul (o.add a b) c = o.add (o.mul a c) (o.mul b c)

/-- Locked Statement 7: Left and right distributivity of multiplication over addition. -/
def FieldDistribStmt : Prop := FieldDistribFor fieldOps

/-- Identities, negation and subtraction behave as in a field. -/
def FieldIdentityInverseFor (o : FieldOps) : Prop :=
  ∀ a b : Nat, a < P → b < P →
    o.add a 0 = a ∧
    o.add 0 a = a ∧
    o.mul a 1 = a ∧
    o.mul 1 a = a ∧
    o.add a (o.neg a) = 0 ∧
    o.sub a b = o.add a (o.neg b) ∧
    o.add (o.sub a b) b = a

/-- Locked Statement 8: Additive identity, multiplicative identity, negation inverse, and subtraction cancellation. -/
def FieldIdentityInverseStmt : Prop := FieldIdentityInverseFor fieldOps

end Mersenne31
