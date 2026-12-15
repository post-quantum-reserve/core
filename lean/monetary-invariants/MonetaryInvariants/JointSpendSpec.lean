import Std

/- Research for #183 and #190. Amounts are unbounded synthetic units.
Each offer is a fixed authorization against one or more original outputs.
The price includes all value leaving the owner except the separately
accounted fee. Change must remain with the owner. The caller supplies
a complete catalogue on one history. No general signing keys, child
payments, refill or other restrictions on co-settlement are modeled. -/
namespace JointSpend

structure Offer where
  first : Nat
  others : List Nat
  price : Nat
  fee : Nat

def inputs (o : Offer) := o.first :: o.others

def debit : List Offer → Nat
  | [] => 0
  | o :: rest => o.price + o.fee + debit rest

/-- A selection lists offers in catalogue order. Settlement order is immaterial
    under the fixed-original-input assumption. A spent identifier cannot recur,
    including within a single offer. -/
def Feasible (spent : List Nat) (menu picked : List Offer) : Prop :=
  picked.Sublist menu ∧ (spent ++ picked.flatMap inputs).Nodup

/-- Small reference search. Either skip the offer or commit its inputs and
    consider only the remaining offers. Exponential in the worst case. -/
def maximum (spent : List Nat) : List Offer → Nat
  | [] => 0
  | o :: rest =>
    let skip := maximum spent rest
    if (spent ++ inputs o).Nodup then
      max skip (o.price + o.fee + maximum (spent ++ inputs o) rest)
    else skip

/-- Show both directions. An upper bound alone could overstate exposure. -/
def MaximumStmt : Prop :=
  ∀ (spent : List Nat) (menu : List Offer), spent.Nodup →
    (∀ picked, Feasible spent menu picked → debit picked ≤ maximum spent menu) ∧
    (∃ picked, Feasible spent menu picked ∧ debit picked = maximum spent menu)

/-- Paid includes fees already spent from this budget. The input IDs in spent
    cover settlements which consume original outputs in the catalogue. -/
def BudgetStmt : Prop :=
  ∀ (paid limit : Nat) (spent : List Nat) (old replacement : List Offer), spent.Nodup →
    (paid + maximum spent (old ++ replacement) ≤ limit ↔
      ∀ picked, Feasible spent (old ++ replacement) picked → paid + debit picked ≤ limit)

/-- For a funded catalogue the calculated floor is attainable. Requiring it
    to be funded prevents a negative balance being truncated to zero. -/
def RetainedStmt : Prop :=
  ∀ (reserve paid : Nat) (spent : List Nat) (menu : List Offer), spent.Nodup →
    paid + maximum spent menu ≤ reserve →
    let floor := reserve - (paid + maximum spent menu)
    (∀ picked, Feasible spent menu picked → floor + paid + debit picked ≤ reserve) ∧
    (∃ picked, Feasible spent menu picked ∧ floor + paid + debit picked = reserve)

end JointSpend
