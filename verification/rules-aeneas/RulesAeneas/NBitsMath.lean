import WireCodec.CodecProofs

/-! Arithmetic about the locked `compress`, `expand` and `canonicalNBits`, in the form that the
Rust computes them. Nothing here mentions the translated code. -/

namespace RulesAeneas

open WireCodec

theorem lt_of_top_zero {t : Nat} (h : t < 256 ^ 32) :
    ∀ i, i ≤ 32 → (∀ j, j < i → t / 256 ^ (31 - j) % 256 = 0) → t < 256 ^ (32 - i)
  | 0, _, _ => h
  | i + 1, hi, hz => by
    have ih := lt_of_top_zero h i (by omega) (fun j hj => hz j (by omega))
    have h0 := hz i (by omega)
    rw [show 32 - i = (31 - i) + 1 by omega, Nat.pow_succ, Nat.mul_comm] at ih
    have : t / 256 ^ (31 - i) < 256 := Nat.div_lt_of_lt_mul (by rw [Nat.mul_comm]; exact ih)
    rw [show 32 - (i + 1) = 31 - i by omega]
    exact (Nat.div_eq_zero_iff_lt (Nat.pow_pos (by decide))).mp
      (by rwa [Nat.mod_eq_of_lt this] at h0)

/-- `compress` from the three bytes that `compress` in `asert.rs` reads. -/
theorem compress_bytes {t k b0 b1 b2 : Nat} (hk : 1 ≤ k) (hhi : t < 256 ^ k)
    (h0 : b0 = t / 256 ^ (k - 1) % 256) (hne : b0 ≠ 0)
    (h1 : b1 = if 2 ≤ k then t / 256 ^ (k - 2) % 256 else 0)
    (h2 : b2 = if 3 ≤ k then t / 256 ^ (k - 3) % 256 else 0) :
    WireCodec.compress t = if b0 < 128 then k * 2 ^ 24 + b0 * 65536 + b1 * 256 + b2
      else (k + 1) * 2 ^ 24 + b0 * 256 + b1 := by
  have hlo : 256 ^ (k - 1) ≤ t := by
    refine Nat.le_of_not_lt fun h => hne ?_
    rw [h0, Nat.div_eq_of_lt h]
  rw [WireCodec.compress_eq hk hlo hhi]
  by_cases h3 : 3 ≤ k
  · obtain ⟨m, rfl⟩ : ∃ m, k = m + 3 := ⟨k - 3, by omega⟩
    rw [ite_eq_left h3] at h2
    rw [ite_eq_left (by omega)] at h1
    simp only [show m + 3 - 1 = m + 2 by omega, show m + 3 - 2 = m + 1 by omega,
      Nat.add_sub_cancel] at *
    have hc : t / 256 ^ m < 2 ^ 24 := Nat.div_lt_of_lt_mul (by rw [Nat.pow_add] at hhi; exact hhi)
    rw [show m + 2 = m + 1 + 1 from rfl, Nat.pow_succ, ← Nat.div_div_eq_div_mul, Nat.pow_succ,
      ← Nat.div_div_eq_div_mul] at h0
    rw [Nat.pow_succ, ← Nat.div_div_eq_div_mul] at h1
    have e : (if m + 3 ≤ 3 then t * 256 ^ (3 - (m + 3)) else t / 256 ^ m) = t / 256 ^ m := by
      split
      · obtain rfl : m = 0 := by omega
        simp
      · rfl
    rw [e]
    generalize t / 256 ^ m = c at *
    split <;> split <;> omega
  · rw [ite_eq_right h3] at h2
    by_cases hk2 : k = 2
    · subst hk2
      simp at h1 h0 hhi ⊢
      split <;> split <;> omega
    · obtain rfl : k = 1 := by omega
      simp at h1 h0 hhi ⊢
      split <;> split <;> omega

theorem expand_shift {n : Nat} (he : n / 2 ^ 24 ≤ 32) :
    n % 2 ^ 23 * 2 ^ 232 / 2 ^ (8 * (32 - n / 2 ^ 24)) = expand n := by
  unfold expand nbitsExp nbitsMant
  rw [show n % 2 ^ 24 % 2 ^ 23 = n % 2 ^ 23 by omega]
  generalize n / 2 ^ 24 = e at *
  generalize n % 2 ^ 23 = m
  have h8 : ∀ k, (256:Nat) ^ k = 2 ^ (8 * k) := fun k => by rw [Nat.pow_mul]
  rw [h8, h8]
  split
  · rw [show 8 * (32 - e) = 232 + 8 * (3 - e) by omega, Nat.pow_add, ← Nat.div_div_eq_div_mul,
      Nat.mul_div_cancel _ (by decide)]
  · rw [show 232 = 8 * (e - 3) + 8 * (32 - e) by omega, Nat.pow_add, ← Nat.mul_assoc,
      Nat.mul_div_cancel _ (Nat.pow_pos (by decide))]

theorem canonical_unfold (n : Nat) : canonicalNBits n = true ↔
    n < 2 ^ 32 ∧ 1 ≤ n / 2 ^ 24 ∧ n / 2 ^ 24 ≤ 32 ∧ n % 2 ^ 24 ≠ 0 ∧ n % 2 ^ 24 < 2 ^ 23 ∧
      compress (expand n) = n ∧ expand n ≤ MAX_TARGET := by
  simp only [canonicalNBits, Bool.and_eq_true, decide_eq_true_eq, and_assoc]
  rfl

theorem canonical_iff {n : Nat} (hn : n < 2 ^ 32) :
    canonicalNBits n = true ↔ n / 2 ^ 24 ≤ 32 ∧ 1 ≤ expand n ∧ expand n ≤ MAX_TARGET ∧
      compress (expand n) = n := by
  rw [canonical_unfold]
  constructor
  · rintro ⟨-, h1, h32, hne, -, hc, hm⟩
    refine ⟨h32, ?_, hm, hc⟩
    by_cases h0 : expand n = 0
    · rw [h0, show compress 0 = 0 by decide] at hc
      omega
    · omega
  · rintro ⟨he, h1, hm, hc⟩
    obtain ⟨hs, hlo, hhi⟩ := byteLen_spec (t := expand n) (by omega)
    have hq := compress_eq hs hlo hhi
    rw [hc] at hq
    generalize hk : byteLen (expand n) = k at *
    generalize hcc : (if k ≤ 3 then expand n * 256 ^ (3 - k) else expand n / 256 ^ (k - 3)) = c at *
    have hc24 : 65536 ≤ c ∧ c < 2 ^ 24 := by
      subst hcc
      split
      · rcases (by omega : k = 1 ∨ k = 2 ∨ k = 3) with rfl | rfl | rfl <;> simp at hlo hhi ⊢ <;> omega
      · constructor
        · rw [Nat.le_div_iff_mul_le (Nat.pow_pos (by decide))]
          rw [show k - 1 = 2 + (k - 3) by omega, Nat.pow_add] at hlo
          exact hlo
        · apply Nat.div_lt_of_lt_mul
          rw [show k = k - 3 + 3 by omega, Nat.pow_add] at hhi
          exact hhi
    refine ⟨hn, ?_, he, ?_, ?_, hc, hm⟩ <;> split at hq <;> omega

end RulesAeneas
