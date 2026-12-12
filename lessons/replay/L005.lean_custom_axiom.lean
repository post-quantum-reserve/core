-- Line comment mentioning sorry must not trigger L005.
/- Nested /- sorry -/ block comment must not trigger L005. -/
def okMsg : String := "sorryAx"

axiom customSoundnessHole : False

unsafe def badUnsafe : Nat := 0

theorem unprovenGoal : True := by sorry
