import Std
namespace Receipt

/- #189. The buyer received compute A and storage X. In the two possible
   worlds, B and Y both declined or both sent timely, eligible lower bids.
   Only the paid pair appears on the surviving receipt. -/
structure World where
  a : Nat
  x : Nat
  b : Option Nat
  y : Option Nat

abbrev View := Nat × Nat × Nat

def visible (w : World) : View := (w.a, w.x, 100)
def best (w : World) : Nat :=
  min w.a (w.b.getD w.a) + min w.x (w.y.getD w.x) + 100
def bestPaid (w : World) : Bool := w.a + w.x + 100 == best w

def declined : World := ⟨6000,4000,none,none⟩
def cheaper : World := ⟨6000,4000,some 5900,some 3900⟩

def MustAbstainStmt : Prop :=
  ∀ reader : View → Option Bool,
    (∀ (w : World) (answer : Bool), reader (visible w) = some answer →
      bestPaid w = answer) → reader (visible declined) = none

end Receipt
