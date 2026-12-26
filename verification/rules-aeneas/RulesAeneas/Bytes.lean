import RulesAeneas.Statements

/-! Rust bytes as the bytes of the locked specifications. -/

open Aeneas Aeneas.Std Result

namespace RulesAeneas

/-- A specification in the library's `⦃ ⦄` form says that the function returns. -/
theorem returns {α : Type} {x : Result α} {P : α → Prop} (h : x ⦃ a => P a ⦄) :
    ∃ a, x = ok a ∧ P a := by
  cases x with
  | ret a => exact ⟨a, rfl, (WP.spec_ok _).mp h⟩
  | vis e k => exact ((WP.spec_vis e k).mp h).elim
  | div => exact (WP.spec_div.mp h).elim

theorem byte_toNat (b : Std.U8) : (byte b).toNat = b.val := by
  have : b.val < 256 := by scalar_tac
  simp [byte, Nat.mod_eq_of_lt this]

theorem byte_inj {a b : Std.U8} (h : byte a = byte b) : a = b := by
  have := congrArg UInt8.toNat h
  rw [byte_toNat, byte_toNat] at this
  scalar_tac

theorem bytes_inj {a b : List Std.U8} (h : bytes a = bytes b) : a = b :=
  List.map_injective_iff.mpr (fun _ _ => byte_inj) h

end RulesAeneas
