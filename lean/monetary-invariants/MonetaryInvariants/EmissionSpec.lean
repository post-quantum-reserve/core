namespace MonetaryInvariants

/-- Bitcoin-style halving interval (210,000 blocks per halving epoch). -/
def halvingInterval : Nat := 210000

/-- Initial block subsidy in atomic base units (50 * 10^8). -/
def initialSubsidy : Nat := 5000000000

/-- Hard monetary supply cap in atomic base units (21,000,000 * 10^8). -/
def maxSupplyCap : Nat := 2100000000000000

/-- Deterministic integer-halving subsidy for halving epoch `e` (`initialSubsidy >> e`). -/
def epochSubsidy (e : Nat) : Nat :=
  initialSubsidy / (2 ^ e)

/-- Block subsidy at block height `h` (0-indexed). -/
def blockSubsidy (h : Nat) : Nat :=
  epochSubsidy (h / halvingInterval)

/-- Cumulative supply emitted across the first `n` complete halving epochs. -/
def cumulativeEpochSupply : Nat → Nat
  | 0 => 0
  | n + 1 => cumulativeEpochSupply n + halvingInterval * epochSubsidy n

/-- Cumulative supply emitted across the first `h` blocks (heights `0 .. h - 1`). -/
def cumulativeBlockSupply : Nat → Nat
  | 0 => 0
  | h + 1 => cumulativeBlockSupply h + blockSubsidy h

/-- Locked Statement 1: After 33 halvings (`2^33 > 5_000_000_000`), block subsidy is strictly zero. -/
def EpochSubsidyZeroAfter33Stmt : Prop :=
  ∀ e : Nat, 33 ≤ e → epochSubsidy e = 0

/-- Locked Statement 2: Total emitted supply across ANY number of halving epochs never exceeds `maxSupplyCap`. -/
def CumulativeEpochSupplyLeCapStmt : Prop :=
  ∀ n : Nat, cumulativeEpochSupply n ≤ maxSupplyCap

/-- Locked Statement 3: Total emitted supply across ANY block height `h : Nat` forever never exceeds `maxSupplyCap`. -/
def CumulativeBlockSupplyLeCapStmt : Prop :=
  ∀ h : Nat, cumulativeBlockSupply h ≤ maxSupplyCap

end MonetaryInvariants
