import Study.ChoiceSpec
namespace Choice

theorem pair_iff (menu : Catalogue) : PairRule menu ↔ AtMostOnce menu := by
  constructor
  · intro pair picked h
    exact h.2.imp_of_mem (fun a b disj => pair _ (h.1 _ a) _ (h.1 _ b) disj)
  · intro safe a ha b hb separate
    have feasible : Feasible menu [a,b] := by
      constructor
      · intro x hx
        simp at hx
        rcases hx with rfl | rfl
        · exact ha
        · exact hb
      · simpa using separate
    have h := safe [a, b] feasible
    simpa using h

theorem check_iff : CheckStmt := by
  intro menu
  rw [← pair_iff]
  simp [check, PairRule, Disjoint, List.all_eq_true, List.any_eq_true]
  constructor
  · intro h a ha b hb disj
    rcases h a ha b hb with ⟨i, ia, ib⟩ | ok
    · exact (disj i ia ib).elim
    · exact ok
  · intro h a ha b hb
    by_cases common : ∃ i ∈ a.inputs, i ∈ b.inputs
    · exact Or.inl common
    · exact Or.inr (h a ha b hb (fun i ia ib => common ⟨i,ia,ib⟩))

theorem ten_safe : AtMostOnce ten := (check_iff _).mp (by decide)

theorem other_funding_fails : ¬AtMostOnce (⟨[1], [3]⟩ :: ten) := by
  rw [← check_iff _]
  decide

/-- Joining two catalogs requires a cross-check. Each can pass alone. -/
theorem merge_requires_recheck :
    AtMostOnce [⟨[1], [3]⟩] ∧ AtMostOnce ten ∧ ¬AtMostOnce ([⟨[1], [3]⟩] ++ ten) :=
  ⟨(check_iff _).mp (by decide), ten_safe, other_funding_fails⟩

theorem disjoint_swap {xs ys : List Nat} (h : Disjoint xs ys) : Disjoint ys xs :=
  fun i yi xi => h i xi yi

theorem handover : HandoverStmt := by
  intro x y
  rw [← pair_iff, ← pair_iff, ← pair_iff]
  constructor
  · intro ok
    exact ⟨fun a ha b hb => ok a (List.mem_append.mpr (.inl ha)) b (List.mem_append.mpr (.inl hb)),
           fun a ha b hb => ok a (List.mem_append.mpr (.inr ha)) b (List.mem_append.mpr (.inr hb)),
           fun a ha b hb => ok a (List.mem_append.mpr (.inl ha)) b (List.mem_append.mpr (.inr hb))⟩
  · rintro ⟨sx, sy, cross⟩ a ha b hb d
    rcases List.mem_append.mp ha with ax | ay <;> rcases List.mem_append.mp hb with bx | by'
    · exact sx a ax b bx d
    · exact cross a ax b by' d
    · exact disjoint_swap (cross b bx a ay (disjoint_swap d))
    · exact sy a ay b by' d

end Choice
