import RulesAeneas.Statements

/-!
Arithmetic about the limbs of a `U256`, shared by the proofs about `u256.rs`.
-/

open Aeneas Aeneas.Std Result
open core_types

namespace RulesAeneas

theorem limbs_lt : ∀ l : List Std.U64, limbs l < 2 ^ (64 * l.length)
  | [] => by simp [limbs]
  | a :: t => by
    have := limbs_lt t
    have ha : a.val < 2 ^ 64 := by scalar_tac
    rw [List.length_cons, Nat.mul_add, Nat.pow_add, limbs]
    simp only [Nat.mul_one]
    generalize 2 ^ (64 * t.length) = P at *
    omega

theorem toNat_lt (x : u256.U256) : toNat x < 2 ^ 256 := by
  have := limbs_lt x.val
  have hl : x.val.length = 4 := by scalar_tac
  rw [hl] at this
  exact this

theorem limbs_set : ∀ (l : List Std.U64) (i : Nat) (v : Std.U64) (h : i < l.length),
    limbs (l.set i v) + 2 ^ (64 * i) * l[i].val = limbs l + 2 ^ (64 * i) * v.val
  | a :: t, 0, v, _ => by simp [limbs]; omega
  | a :: t, i + 1, v, h => by
    have := limbs_set t i v (by simpa using h)
    simp only [List.set_cons_succ, limbs, List.getElem_cons_succ, Nat.mul_add, Nat.pow_add]
    simp only [Nat.mul_one, Nat.mul_right_comm _ (2 ^ 64)]
    generalize 2 ^ (64 * i) * _ = A at *
    generalize 2 ^ (64 * i) * _ = B at *
    omega

theorem limb_eq : ∀ (l : List Std.U64) (i : Nat) (h : i < l.length),
    l[i].val = limbs l / 2 ^ (64 * i) % 2 ^ 64
  | a :: t, 0, _ => by
    have ha : a.val < 2 ^ 64 := by scalar_tac
    simp only [List.getElem_cons_zero, limbs, Nat.mul_zero, Nat.pow_zero, Nat.div_one]
    omega
  | a :: t, i + 1, h => by
    have ha : a.val < 2 ^ 64 := by scalar_tac
    have := limb_eq t i (by simpa using h)
    rw [List.getElem_cons_succ, this, limbs, Nat.mul_add, Nat.add_comm (64 * i), Nat.pow_add,
      ← Nat.div_div_eq_div_mul, show 64 * 1 = 64 from rfl,
      show (a.val + 2 ^ 64 * limbs t) / 2 ^ 64 = limbs t by omega]

theorem limbs_take_succ : ∀ (l : List Std.U64) (i : Nat) (h : i < l.length),
    limbs (l.take (i + 1)) = limbs (l.take i) + 2 ^ (64 * i) * l[i].val
  | a :: t, 0, _ => by simp [limbs]
  | a :: t, i + 1, h => by
    have := limbs_take_succ t i (by simpa using h)
    rw [List.take_succ_cons, limbs, this, List.take_succ_cons, limbs, List.getElem_cons_succ,
      Nat.mul_add 64 i 1, Nat.pow_add]
    ring

/-! ## Division, one bit at a time -/

/-- One division step -/
theorem div_step_nat {n b D : Nat} (hD : 0 < D) (hb : b < 2) :
    (if D ≤ 2 * (n % D) + b then (2 * n + b) / D = 2 * (n / D) + 1 ∧ (2 * n + b) % D = 2 * (n % D) + b - D
     else (2 * n + b) / D = 2 * (n / D) ∧ (2 * n + b) % D = 2 * (n % D) + b) := by
  have h1 := Nat.div_add_mod n D
  have h2 := Nat.mod_lt n hD
  generalize hq : n / D = q at *
  generalize hr : n % D = r at *
  have e : 2 * n + b = (2 * r + b) + D * (2 * q) := by
    rw [Nat.mul_left_comm]; omega
  split
  · have e' : 2 * n + b = (2 * r + b - D) + D * (2 * q + 1) := by
      rw [Nat.mul_add]; omega
    rw [e', Nat.add_mul_div_left _ _ hD, Nat.add_mul_mod_self_left,
      Nat.div_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)]
    omega
  · rw [e, Nat.add_mul_div_left _ _ hD, Nat.add_mul_mod_self_left,
      Nat.div_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)]
    omega

theorem limb_room {x b : Nat} (hx : x < 2 ^ 64) (hb : b < 64) (hd : 2 ^ (b + 1) ∣ x) :
    x + 2 ^ b < 2 ^ 64 := by
  have hp : 2 ^ (b+1) ∣ 2 ^ 64 := Nat.pow_dvd_pow 2 (by omega)
  obtain ⟨u, hu⟩ := hd; obtain ⟨v, hv⟩ := hp
  have hb0 : 0 < 2 ^ b := Nat.pow_pos (by decide)
  rw [show 2 ^ (b + 1) = 2 ^ b * 2 from Nat.pow_succ ..] at hu hv
  generalize 2 ^ b = B at *
  have : u < v := by
    apply Nat.lt_of_mul_lt_mul_left (a := B * 2); omega
  have := Nat.mul_le_mul_left (B * 2) (show u + 1 ≤ v from this)
  rw [Nat.mul_add] at this
  omega

theorem shift_half (N k : Nat) : N / 2 ^ k = 2 * (N / 2 ^ (k + 1)) + N / 2 ^ k % 2 := by
  rw [Nat.pow_succ, ← Nat.div_div_eq_div_mul]; omega

theorem limb_bit (N l b : Nat) (hb : b < 64) :
    N / 2 ^ (64 * l) % 2 ^ 64 / 2 ^ b % 2 = N / 2 ^ (64 * l + b) % 2 := by
  rw [Nat.pow_add, ← Nat.div_div_eq_div_mul]
  generalize N / 2 ^ (64 * l) = M
  have h : (2:Nat) ^ 64 = 2 ^ b * 2 ^ (64 - b) := by rw [← Nat.pow_add]; congr 1; omega
  rw [h, Nat.mod_mul_right_div_self, Nat.mod_mod_of_dvd]
  exact ⟨2 ^ (64 - b - 1), by rw [Nat.mul_comm, ← Nat.pow_succ]; congr 1; omega⟩

theorem limb_dvd {q l b : Nat} (hb : b < 64) (hd : 2 ^ (64 * l + b + 1) ∣ q) :
    2 ^ (b + 1) ∣ q / 2 ^ (64 * l) % 2 ^ 64 := by
  have hp : 2 ^ (b+1) ∣ 2 ^ 64 := Nat.pow_dvd_pow 2 (by omega)
  rw [Nat.dvd_mod_iff hp]
  obtain ⟨u, rfl⟩ := hd
  rw [Nat.add_assoc, Nat.pow_add 2 (64 * l), Nat.mul_assoc, Nat.mul_div_cancel_left _ (Nat.pow_pos (by decide))]
  exact ⟨u, rfl⟩

end RulesAeneas
