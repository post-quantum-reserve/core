import Aeneas
import EmissionAeneas.Generated
import EmissionAeneas.PureEquivalence

/-!
# Equivalence and panic/overflow-freedom for the extracted functions

For every input, each extracted monadic function in
`EmissionAeneas.Generated` (the unmodified Charon+Aeneas output for
`emission.rs`) succeeds — Aeneas `spec` is total correctness, so success
means the Rust code cannot panic or overflow — and returns the pure
model's value, hence the spec-locked `MonetaryInvariants.EmissionSpec`
value. The cap corollaries transfer the spec's locked statements to the
extracted code.

Overflow-freedom rests on the envelope
`34 * 210000 * 5000000000 < 2^64`: every product is at most
`210000 * 5000000000`, the loop sums at most 33 such terms, the shift is
only evaluated below epoch 33, and the only divisions are by `210000 ≠ 0`.
-/

namespace EmissionAeneas

open Aeneas Aeneas.Std Result MonetaryInvariants ci_emission

/-! ## Values of the extracted constants -/

theorem HALVING_INTERVAL_val : emission.HALVING_INTERVAL.val = 210000 := by
  unfold emission.HALVING_INTERVAL
  decide

theorem INITIAL_SUBSIDY_val : emission.INITIAL_SUBSIDY.val = 5000000000 := by
  unfold emission.INITIAL_SUBSIDY
  decide

theorem TERMINAL_HALVING_EPOCH_val :
    emission.TERMINAL_HALVING_EPOCH.val = 33 := by
  unfold emission.TERMINAL_HALVING_EPOCH
  decide

/-! ## `epoch_subsidy` and `block_subsidy` -/

@[step]
theorem epoch_subsidy_spec (e : Std.U64) :
    emission.epoch_subsidy e ⦃ r => r.val = epochSubsidyRust e.val ⦄ := by
  unfold emission.epoch_subsidy
  by_cases h : e ≥ emission.TERMINAL_HALVING_EPOCH
  · rw [ite_eq_left h]
    have hv : e.val ≥ 33 := by
      have hT := TERMINAL_HALVING_EPOCH_val
      scalar_tac
    rw [Aeneas.Std.WP.spec_ok]
    have h0 : (0#u64).val = 0 := by decide
    rw [h0]
    unfold epochSubsidyRust terminalHalvingEpoch
    rw [ite_eq_left hv]
  · rw [ite_eq_right h]
    have hv : e.val < 33 := by
      have hT := TERMINAL_HALVING_EPOCH_val
      scalar_tac
    apply Aeneas.Std.WP.spec_mono (Std.U64.ShiftRight_spec _ _ (by scalar_tac))
    intro r hr
    obtain ⟨hrv, _⟩ := hr
    rw [hrv]
    simp [epochSubsidyRust, terminalHalvingEpoch, initialSubsidy, hv,
      INITIAL_SUBSIDY_val, Nat.shiftRight_eq_div_pow]

@[step]
theorem block_subsidy_spec (h : Std.U64) :
    emission.block_subsidy h ⦃ r => r.val = blockSubsidyRust h.val ⦄ := by
  unfold emission.block_subsidy
  have hH : emission.HALVING_INTERVAL.val = 210000 := HALVING_INTERVAL_val
  let* ⟨i, hi⟩ ← Std.U64.div_spec h (by scalar_tac)
  have hiv : i.val = h.val / 210000 := by scalar_tac
  let* ⟨r, hr⟩ ← epoch_subsidy_spec i
  rw [hr]
  unfold blockSubsidyRust halvingInterval
  rw [hiv]

/-! ## The cumulative-supply loop -/

/-- Remaining epoch sum: `F e k = Σ_{i<k} halvingInterval * epochSubsidyRust (e+i)`. -/
def F : Nat → Nat → Nat
  | _, 0 => 0
  | e, k + 1 => halvingInterval * epochSubsidyRust e + F (e + 1) k

theorem F_le (e k : Nat) : F e k ≤ k * (halvingInterval * initialSubsidy) := by
  induction k generalizing e with
  | zero => exact Nat.zero_le _
  | succ k ih =>
    unfold F
    have h1 : halvingInterval * epochSubsidyRust e
        ≤ halvingInterval * initialSubsidy :=
      Nat.mul_le_mul (Nat.le_refl _) (epochSubsidyRust_le e)
    have h2 : (k + 1) * (halvingInterval * initialSubsidy)
        = halvingInterval * initialSubsidy + k * (halvingInterval * initialSubsidy) := by
      rw [Nat.add_mul, Nat.one_mul, Nat.add_comm]
    rw [h2]
    exact Nat.add_le_add h1 (ih (e + 1))

theorem F_add (e a b : Nat) : F e (a + b) = F e a + F (e + a) b := by
  induction a generalizing e with
  | zero => simp [F]
  | succ a ih =>
    have h1 : F e (a + 1 + b)
        = halvingInterval * epochSubsidyRust e + F (e + 1) (a + b) := by
      have : a + 1 + b = (a + b) + 1 := by omega
      rw [this]; rfl
    have h2 : F e (a + 1) = halvingInterval * epochSubsidyRust e + F (e + 1) a := rfl
    rw [h1, h2, ih]
    have h3 : e + 1 + a = e + (a + 1) := by omega
    rw [h3]; omega

/-- `F 0 k` is the pure model's capped fold. -/
theorem F_zero_eq (k : Nat) :
    F 0 k = (List.range k).foldl (fun t e => t + halvingInterval * epochSubsidyRust e) 0 := by
  have hFold : ∀ (k e acc : Nat),
      (List.range k).foldl (fun t i => t + halvingInterval * epochSubsidyRust (e + i)) acc
        = acc + F e k := by
    intro k
    induction k with
    | zero => intro e acc; rfl
    | succ k ih =>
      intro e acc
      rw [List.range_succ, List.foldl_append]
      simp only [List.foldl_cons, List.foldl_nil]
      rw [ih]
      have hF : F e (k + 1) = F e k + halvingInterval * epochSubsidyRust (e + k) := by
        have h := F_add e k 1
        have h1 : F (e + k) 1 = halvingInterval * epochSubsidyRust (e + k) := rfl
        rw [h1] at h
        exact h
      rw [hF]; omega
  have h := hFold k 0 0
  simpa using h.symm

theorem loop_body_spec (capped : Std.U64) (hc : capped.val ≤ 33) (C : Nat)
    (total e : Std.U64) (he : e.val ≤ capped.val)
    (hC : total.val + F e.val (capped.val - e.val) = C)
    (hb : total.val + F e.val (capped.val - e.val) < 2 ^ 64) :
    emission.cumulative_epoch_supply_loop.body capped total e ⦃ r =>
      match r with
      | .done y => y.val = C
      | .cont (total', e') =>
          (e'.val ≤ capped.val ∧
            total'.val + F e'.val (capped.val - e'.val) = C ∧
            total'.val + F e'.val (capped.val - e'.val) < 2 ^ 64) ∧
          capped.val - e'.val < capped.val - e.val ⦄ := by
  unfold emission.cumulative_epoch_supply_loop.body
  by_cases hlt : e < capped
  · rw [ite_eq_left hlt]
    have hv : e.val < capped.val := by scalar_tac
    have hF : F e.val (capped.val - e.val)
        = halvingInterval * epochSubsidyRust e.val
          + F (e.val + 1) (capped.val - (e.val + 1)) := by
      have hk : capped.val - e.val = (capped.val - (e.val + 1)) + 1 := by omega
      rw [hk]; rfl
    let* ⟨i, hi⟩ ← epoch_subsidy_spec e
    have hmulb : emission.HALVING_INTERVAL.val * i.val < 2 ^ 64 := by
      rw [hi, HALVING_INTERVAL_val]
      have hle : epochSubsidyRust e.val ≤ 5000000000 := by
        have hle := epochSubsidyRust_le e.val
        unfold initialSubsidy at hle
        exact hle
      calc 210000 * epochSubsidyRust e.val ≤ 210000 * 5000000000 :=
            Nat.mul_le_mul_left _ hle
        _ < 2 ^ 64 := by decide
    let* ⟨i1, hi1⟩ ← Std.U64.mul_spec (by scalar_tac)
    have hi1v : i1.val = emission.HALVING_INTERVAL.val * i.val := by scalar_tac
    have haddb : total.val + i1.val < 2 ^ 64 := by
      rw [hi1v, hi, HALVING_INTERVAL_val]
      show total.val + halvingInterval * epochSubsidyRust e.val < 2 ^ 64
      omega
    let* ⟨total1, ht1⟩ ← Std.U64.add_spec (by scalar_tac)
    have ht1v : total1.val = total.val + i1.val := by scalar_tac
    let* ⟨e1, he1⟩ ← Std.U64.add_spec (by scalar_tac)
    have he1v : e1.val = e.val + 1 := by scalar_tac
    show (e1.val ≤ capped.val ∧
        total1.val + F e1.val (capped.val - e1.val) = C ∧
        total1.val + F e1.val (capped.val - e1.val) < 2 ^ 64) ∧
      capped.val - e1.val < capped.val - e.val
    refine ⟨⟨?_, ?_, ?_⟩, ?_⟩
    · rw [he1v]; omega
    · rw [ht1v, hi1v, hi, HALVING_INTERVAL_val, he1v]
      show total.val + halvingInterval * epochSubsidyRust e.val
          + F (e.val + 1) (capped.val - (e.val + 1)) = C
      omega
    · rw [ht1v, hi1v, hi, HALVING_INTERVAL_val, he1v]
      show total.val + halvingInterval * epochSubsidyRust e.val
          + F (e.val + 1) (capped.val - (e.val + 1)) < 2 ^ 64
      omega
    · rw [he1v]; omega
  · rw [ite_eq_right hlt]
    have hv : e.val = capped.val := by scalar_tac
    rw [Aeneas.Std.WP.spec_ok]
    show total.val = C
    have hF0 : F e.val (capped.val - e.val) = 0 := by
      rw [hv, Nat.sub_self]
    omega

@[step]
theorem loop_spec (capped total e : Std.U64) (hc : capped.val ≤ 33)
    (he : e.val ≤ capped.val)
    (hb : total.val + F e.val (capped.val - e.val) < 2 ^ 64) :
    emission.cumulative_epoch_supply_loop capped total e ⦃ r =>
      r.val = total.val + F e.val (capped.val - e.val) ⦄ := by
  unfold emission.cumulative_epoch_supply_loop
  apply Aeneas.Std.loop.spec_decr_nat
    (measure := fun (p : Std.U64 × Std.U64) => capped.val - p.2.val)
    (inv := fun (p : Std.U64 × Std.U64) =>
      p.2.val ≤ capped.val ∧
      p.1.val + F p.2.val (capped.val - p.2.val)
        = total.val + F e.val (capped.val - e.val) ∧
      p.1.val + F p.2.val (capped.val - p.2.val) < 2 ^ 64)
  · intro ⟨t, e'⟩ hinv
    obtain ⟨h1, h2, h3⟩ := hinv
    exact loop_body_spec capped hc _ t e' h1 h2 h3
  · exact ⟨he, rfl, hb⟩

@[step]
theorem cumulative_epoch_supply_spec (epochs : Std.U64) :
    emission.cumulative_epoch_supply epochs ⦃ r =>
      r.val = cumulativeEpochSupplyRust epochs.val ⦄ := by
  unfold emission.cumulative_epoch_supply
  let* ⟨capped, hc⟩ ← (show
      lift (core.cmp.impls.OrdU64.min epochs emission.TERMINAL_HALVING_EPOCH)
        ⦃ c => c.val = Min.min epochs.val 33 ⦄ from by
      simp [lift, core.cmp.impls.OrdU64.min_val, TERMINAL_HALVING_EPOCH_val])
  have hc' : capped.val = Nat.min epochs.val 33 := hc
  have hc33 : capped.val ≤ 33 := by
    rw [hc']; exact Nat.min_le_right _ _
  have hb : (0#u64).val + F (0#u64).val (capped.val - (0#u64).val) < 2 ^ 64 := by
    have h0 : (0#u64).val = 0 := by decide
    rw [h0]
    simp only [Nat.sub_zero, Nat.zero_add]
    have hF := F_le 0 capped.val
    have h33 : capped.val * (halvingInterval * initialSubsidy)
        ≤ 33 * (halvingInterval * initialSubsidy) :=
      Nat.mul_le_mul_right _ hc33
    have henv := envelope_lt
    omega
  let* ⟨r, hr⟩ ← loop_spec capped 0#u64 0#u64 hc33 (by scalar_tac) hb
  rw [hr]
  have h0 : (0#u64).val = 0 := by decide
  rw [h0]
  simp only [Nat.sub_zero, Nat.zero_add]
  unfold cumulativeEpochSupplyRust terminalHalvingEpoch
  rw [← hc', F_zero_eq]

@[step]
theorem cumulative_block_supply_spec (h : Std.U64) :
    emission.cumulative_block_supply h ⦃ r =>
      r.val = cumulativeBlockSupplyRust h.val ⦄ := by
  unfold emission.cumulative_block_supply
  have hH : emission.HALVING_INTERVAL.val = 210000 := HALVING_INTERVAL_val
  let* ⟨full, hfull⟩ ← Std.U64.div_spec h (by scalar_tac)
  have hfullv : full.val = h.val / 210000 := by scalar_tac
  let* ⟨rem, hrem⟩ ← Std.U64.rem_spec h (by scalar_tac)
  have hremv : rem.val = h.val % 210000 := by scalar_tac
  let* ⟨base, hbase⟩ ← cumulative_epoch_supply_spec full
  let* ⟨s, hs⟩ ← epoch_subsidy_spec full
  have hmulb : rem.val * s.val < 2 ^ 64 := by
    rw [hremv, hs]
    have h1 : h.val % 210000 * epochSubsidyRust full.val
        ≤ 210000 * 5000000000 := by
      apply Nat.mul_le_mul
      · have hlt := Nat.mod_lt h.val (show 0 < 210000 by decide)
        omega
      · have hle := epochSubsidyRust_le full.val
        unfold initialSubsidy at hle
        exact hle
    calc h.val % 210000 * epochSubsidyRust full.val
        ≤ 210000 * 5000000000 := h1
      _ < 2 ^ 64 := by decide
  let* ⟨tail, htail⟩ ← Std.U64.mul_spec (by scalar_tac)
  have htailv : tail.val = rem.val * s.val := by scalar_tac
  have haddb : base.val + tail.val < 2 ^ 64 := by
    rw [htailv, hbase, hs, hremv, hfullv]
    show cumulativeBlockSupplyRust h.val < 2 ^ 64
    exact cumulativeBlockSupplyRust_lt_u64 _
  let* ⟨r, hr⟩ ← Std.U64.add_spec (by scalar_tac)
  have hrv : r.val = base.val + tail.val := by scalar_tac
  rw [hrv, htailv, hbase, hs, hremv, hfullv]
  simp only [cumulativeBlockSupplyRust, halvingInterval]

/-! ## Headline theorems: equivalence with the spec, caps, panic-freedom -/

theorem epoch_subsidy_eq_spec (e : Std.U64) :
    emission.epoch_subsidy e ⦃ r =>
      r.val = MonetaryInvariants.epochSubsidy e.val ⦄ := by
  apply Aeneas.Std.WP.spec_mono (epoch_subsidy_spec e)
  intro r hr
  rw [hr, epochSubsidyRust_eq]

theorem block_subsidy_eq_spec (h : Std.U64) :
    emission.block_subsidy h ⦃ r =>
      r.val = MonetaryInvariants.blockSubsidy h.val ⦄ := by
  apply Aeneas.Std.WP.spec_mono (block_subsidy_spec h)
  intro r hr
  rw [hr, blockSubsidyRust_eq]

theorem cumulative_epoch_supply_eq_spec (n : Std.U64) :
    emission.cumulative_epoch_supply n ⦃ r =>
      r.val = MonetaryInvariants.cumulativeEpochSupply n.val ⦄ := by
  apply Aeneas.Std.WP.spec_mono (cumulative_epoch_supply_spec n)
  intro r hr
  rw [hr, cumulativeEpochSupplyRust_eq]

theorem cumulative_block_supply_eq_spec (h : Std.U64) :
    emission.cumulative_block_supply h ⦃ r =>
      r.val = MonetaryInvariants.cumulativeBlockSupply h.val ⦄ := by
  apply Aeneas.Std.WP.spec_mono (cumulative_block_supply_spec h)
  intro r hr
  rw [hr, cumulativeBlockSupplyRust_eq]

/-- Panic/overflow-freedom, stated directly: every extracted function
succeeds on every input (`spec` with the trivial postcondition). -/
theorem no_panic :
    (∀ e : Std.U64, emission.epoch_subsidy e ⦃ _ => True ⦄) ∧
    (∀ h : Std.U64, emission.block_subsidy h ⦃ _ => True ⦄) ∧
    (∀ n : Std.U64, emission.cumulative_epoch_supply n ⦃ _ => True ⦄) ∧
    (∀ h : Std.U64, emission.cumulative_block_supply h ⦃ _ => True ⦄) := by
  refine ⟨fun e => ?_, fun h => ?_, fun n => ?_, fun h => ?_⟩
  · apply Aeneas.Std.WP.spec_mono (epoch_subsidy_spec e)
    intro r _
    trivial
  · apply Aeneas.Std.WP.spec_mono (block_subsidy_spec h)
    intro r _
    trivial
  · apply Aeneas.Std.WP.spec_mono (cumulative_epoch_supply_spec n)
    intro r _
    trivial
  · apply Aeneas.Std.WP.spec_mono (cumulative_block_supply_spec h)
    intro r _
    trivial

/-- Supply cap for the extracted code (spec Statement 3, transferred). -/
theorem cumulative_block_supply_le_cap_spec (h : Std.U64) :
    emission.cumulative_block_supply h ⦃ r =>
      r.val ≤ MonetaryInvariants.maxSupplyCap ⦄ := by
  apply Aeneas.Std.WP.spec_mono (cumulative_block_supply_eq_spec h)
  intro r hr
  rw [hr]
  exact cumulativeBlockSupply_le_cap _

/-- Supply cap for the extracted code (spec Statement 2, transferred). -/
theorem cumulative_epoch_supply_le_cap_spec (n : Std.U64) :
    emission.cumulative_epoch_supply n ⦃ r =>
      r.val ≤ MonetaryInvariants.maxSupplyCap ⦄ := by
  apply Aeneas.Std.WP.spec_mono (cumulative_epoch_supply_eq_spec n)
  intro r hr
  rw [hr]
  exact cumulativeEpochSupply_le_cap _

/-- Terminal subsidy for the extracted code (spec Statement 1, transferred). -/
theorem epoch_subsidy_zero_after_33_spec (e : Std.U64) (he : 33 ≤ e.val) :
    emission.epoch_subsidy e ⦃ r => r.val = 0 ⦄ := by
  apply Aeneas.Std.WP.spec_mono (epoch_subsidy_eq_spec e)
  intro r hr
  rw [hr]
  exact epochSubsidy_zero_after_33 _ he

end EmissionAeneas
