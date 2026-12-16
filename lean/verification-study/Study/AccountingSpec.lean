import Std

/- Research model of amounts. No native consensus rule.
Amounts are unbounded naturals. Live means present in the UTXO set,
including immature outputs. Values abstract away identities and keys. -/
namespace Accounting

def cap : Nat := 2100000000000000
def period : Nat := 2629800
def scheduled (height : Nat) : Nat := cap * height / (height + period)
def subsidy (h : Nat) : Nat := scheduled h - scheduled (h - 1)

def total : List Nat → Nat
  | [] => 0
  | x :: xs => x + total xs

/-- Each spend removes a sub-multiset from the current bag of values.
    Outputs from one step can feed a later step. Fees and burns are separate. -/
inductive Moves : List Nat → List Nat → Nat → Nat → Prop where
  | done (coins) : Moves coins coins 0 0
  | spend {old taken kept made final : List Nat} {burn fee laterFees laterBurns : Nat}
      (remove : old.Perm (taken ++ kept))
      (balance : total made + burn + fee = total taken)
      (rest : Moves (made ++ kept) final laterFees laterBurns) :
      Moves old final (fee + laterFees) (burn + laterBurns)

/-- One branch from empty genesis. Coinbase enters after the spend batch,
    so it cannot finance that batch. Shortfall includes any unclaimed fees.
    Coinbase maturity on later blocks and other validity checks are abstracted. -/
inductive History : Nat → List Nat → Nat → Nat → Prop where
  | genesis : History 0 [] 0 0
  | block {h burned short fees burn : Nat} {prev post coinbase : List Nat}
      (parent : History h prev burned short)
      (txs : Moves prev post fees burn)
      (limit : total coinbase ≤ subsidy (h+1) + fees) :
      History (h+1) (coinbase ++ post) (burned + burn)
        (short + (subsidy (h+1) + fees - total coinbase))

def ExactAccounting : Prop :=
  ∀ {h live burned short}, History h live burned short →
    total live + burned + short = scheduled h

def LiveCap : Prop :=
  ∀ {h live burned short}, History h live burned short → total live < cap

end Accounting
