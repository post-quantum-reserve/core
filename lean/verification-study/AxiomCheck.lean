import Study

example : Accounting.ExactAccounting := Accounting.accounting
example : Accounting.LiveCap := Accounting.live_cap
example : Accounting.ExactChecker := Accounting.exact_checker
example : Accounting.Fits := Accounting.fits

example : Choice.CheckStmt := Choice.check_iff
example : Choice.HandoverStmt := Choice.handover
example : Receipt.MustAbstainStmt := Receipt.must_abstain

example : ∀ menu, Choice.check menu = true ↔ Choice.AtMostOnce menu := Choice.check_iff
example : ∀ x y, Choice.AtMostOnce (x ++ y) ↔
    Choice.AtMostOnce x ∧ Choice.AtMostOnce y ∧ Choice.Cross x y := Choice.handover
example : ∀ reader : Receipt.View → Option Bool,
    (∀ w ans, reader (Receipt.visible w) = some ans → Receipt.bestPaid w = ans) →
    reader (Receipt.visible Receipt.declined) = none := Receipt.must_abstain

#print axioms Accounting.scheduled_lt
#print axioms Accounting.scheduled_step
#print axioms Accounting.adjacent
#print axioms Accounting.total_append
#print axioms Accounting.total_perm
#print axioms Accounting.moves_balance
#print axioms Accounting.accounting
#print axioms Accounting.live_cap
#print axioms Accounting.branch_totals
#print axioms Accounting.check_anchors
#print axioms Choice.pair_iff
#print axioms Choice.check_iff
#print axioms Choice.ten_safe
#print axioms Choice.other_funding_fails
#print axioms Choice.merge_requires_recheck
#print axioms Choice.disjoint_swap
#print axioms Choice.handover
#print axioms Accounting.wait_blocks
#print axioms Accounting.two_histories
#print axioms Accounting.live_only_false
#print axioms Accounting.offset_differs
#print axioms Choice.triangle
#print axioms Choice.independent_funding
#print axioms Accounting.exact_checker
#print axioms Accounting.fits
#print axioms Accounting.certified_subsidy
#print axioms Receipt.same_receipt
#print axioms Receipt.must_abstain
