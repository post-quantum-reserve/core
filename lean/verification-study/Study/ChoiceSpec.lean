import Std

/- A fixed catalogue of already authorized alternatives on one history.
   Inputs are identifiers for original outputs, never child payments.
   Jobs are canonical owner assignments, one charge per job within a single offer.
   All other constraints are abstracted. Mutual exclusion on this history is
   the only reason two offers cannot both settle in the model. -/
namespace Choice

structure Offer where
  jobs : List Nat
  inputs : List Nat
  deriving DecidableEq, Repr

abbrev Catalogue := List Offer

def Disjoint (xs ys : List Nat) : Prop := ∀ x ∈ xs, x ∉ ys

/-- Selection order is arbitrary, but no input can occur in two selected offers. -/
def Feasible (menu picked : Catalogue) : Prop :=
  (∀ a ∈ picked, a ∈ menu) ∧ picked.Pairwise (fun a b => Disjoint a.inputs b.inputs)

/-- Property of every feasible list, quantified over lists of any length. -/
def AtMostOnce (menu : Catalogue) : Prop :=
  ∀ picked, Feasible menu picked → picked.Pairwise (fun a b => Disjoint a.jobs b.jobs)

/-- Finite local criterion on the advertised catalogue. -/
def PairRule (menu : Catalogue) : Prop :=
  ∀ a ∈ menu, ∀ b ∈ menu, Disjoint a.inputs b.inputs → Disjoint a.jobs b.jobs

def check (menu : Catalogue) : Bool :=
  menu.all fun a => menu.all fun b =>
    (a.inputs.any fun i => b.inputs.contains i) ||
    (a.jobs.all fun j => !(b.jobs.contains j))

/-- One safe extension rule. The only new comparisons necessary are
    across the boundary if the two catalogues have already passed. -/
def Cross (x y : Catalogue) : Prop :=
  ∀ a ∈ x, ∀ b ∈ y, Disjoint a.inputs b.inputs → Disjoint a.jobs b.jobs

def CheckStmt : Prop := ∀ menu, check menu = true ↔ AtMostOnce menu

def HandoverStmt : Prop := ∀ x y,
  AtMostOnce (x ++ y) ↔ AtMostOnce x ∧ AtMostOnce y ∧ Cross x y

/- Projection of the 10 alternatives in #183 comment 7705752957.
   1, 2, 3 identify compute, storage and recovery jobs, respectively.
   Each has a corresponding original funding output. Provider and price
   do not enter this particular property. -/
def ten : Catalogue :=
  [⟨[1], [1]⟩, ⟨[1], [1]⟩, ⟨[2], [2]⟩, ⟨[2], [2]⟩,
   ⟨[3], [3]⟩, ⟨[3], [3]⟩, ⟨[1,2], [1,2]⟩, ⟨[1,3], [1,3]⟩,
   ⟨[2,3], [2,3]⟩, ⟨[1,2,3], [1,2,3]⟩]

def a : Offer := ⟨[7], [1,2]⟩
def b : Offer := ⟨[7], [2,3]⟩
def c : Offer := ⟨[7], [1,3]⟩
def d : Offer := ⟨[7], [3]⟩

end Choice
