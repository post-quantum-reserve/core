import Guard

namespace PaymentGuard.Upgrade
open Arm64
set_option maxRecDepth 8192
set_option maxHeartbeats 4000000

-- Rust 1.91 selected conditional moves instead of conditional branches.
def image : List (BitVec 8) := [9, 0, 2, 203, 72, 0, 128, 82, 42, 1, 1, 203, 63, 1, 4, 235, 8, 129, 159, 154, 95, 1, 3, 235, 138, 0, 128, 82, 8, 149, 136, 154, 63, 1, 1, 235, 137, 0, 128, 82, 72, 49, 136, 154, 31, 0, 2, 235, 32, 49, 136, 154, 192, 3, 95, 214]
def code : Mem Unit := Mem.ofFn (fun a => image[a.toNat - 4096]?.getD 0)
  (fun a => if 4096 ≤ a.toNat ∧ a.toNat < 4152 then some Perm.rx else none)

def start (i p c f d : W) : State := { PaymentGuard.start i p c f d with mem := code }

def atPC (pc : W) (ins : Instr) : Prop :=
  pc.toNat % 4 = 0 ∧ code.canExec pc 4 = true ∧ decode (code.read32 pc) = some ins

theorem next (prog : CpuProgram) (s : State) (ins : Instr) (pc : W)
    (h : atPC pc ins) (hp : s.pc = pc) (hm : s.mem = code)
    (hr : s.status = .Running) (hn : ins ≠ .system false 0#16) :
    Step prog s (execInstPure ins s) := by
  apply Step.exec hr _ hn
  simp [CpuProgram.fetchMem, hp, hm, h.1, h.2.1, h.2.2]
theorem loc0 : atPC 4096 (.addSubShift .W64 .SUB (.gpr 9) (.gpr 0) (.gpr 2) .LSL 0) := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc1 : atPC 4100 (.moveWide .W32 .MOVZ (.gpr 8) 2 0) := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc2 : atPC 4104 (.addSubShift .W64 .SUB (.gpr 10) (.gpr 9) (.gpr 1) .LSL 0) := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc3 : atPC 4108 (.addSubShift .W64 .SUBS .xzr (.gpr 9) (.gpr 4) .LSL 0) := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc4 : atPC 4112 (.condSelect .W64 .CSEL (.gpr 8) (.gpr 8) .xzr .HI) := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc5 : atPC 4116 (.addSubShift .W64 .SUBS .xzr (.gpr 10) (.gpr 3) .LSL 0) := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc6 : atPC 4120 (.moveWide .W32 .MOVZ (.gpr 10) 4 0) := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc7 : atPC 4124 (.condSelect .W64 .CSINC (.gpr 8) (.gpr 8) (.gpr 8) .LS) := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc8 : atPC 4128 (.addSubShift .W64 .SUBS .xzr (.gpr 9) (.gpr 1) .LSL 0) := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc9 : atPC 4132 (.moveWide .W32 .MOVZ (.gpr 9) 4 0) := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc10 : atPC 4136 (.condSelect .W64 .CSEL (.gpr 8) (.gpr 10) (.gpr 8) .CC) := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc11 : atPC 4140 (.addSubShift .W64 .SUBS .xzr (.gpr 0) (.gpr 2) .LSL 0) := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc12 : atPC 4144 (.condSelect .W64 .CSEL (.gpr 0) (.gpr 9) (.gpr 8) .CC) := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc13 : atPC 4148 (.ret (.gpr 30)) := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩

def selected (i p c f d : W) : W :=
  let debit := (diff i c).1
  let fee := (diff debit p).1
  let bit := if ConditionHolds .HI (diff debit d).2 then (2 : W) else 0
  let flags := if ConditionHolds .LS (diff fee f).2 then bit else bit + 1
  if ConditionHolds .CC (diff i c).2 then 4 else
  if ConditionHolds .CC (diff debit p).2 then 4 else flags

theorem high (x y : W) :
    ConditionHolds .HI (diff x y).2 = !decide (x.toNat ≤ y.toNat) := by
  rw [← lowerSame]
  simp [ConditionHolds]

theorem selectedEq (i p c f d : W) :
    (selected i p c f d).toNat = status i.toNat p.toNat c.toNat f.toNat d.toNat := by
  unfold selected status
  dsimp only
  rw [high, lowerSame]
  simp only [ConditionHolds, carry, Bool.not_eq_true', decide_eq_false_iff_not, decide_eq_true_eq]
  split
  · rw [ite_eq_left (show p.toNat + c.toNat > i.toNat by omega)]; rfl
  · have debitNat : (diff i c).1.toNat = i.toNat - c.toNat := by
      rw [value, BitVec.toNat_sub_of_le (BitVec.le_def.mpr (by omega))]
    split
    · rw [ite_eq_left (show p.toNat + c.toNat > i.toNat by omega)]; rfl
    · have hf : (diff (diff i c).1 p).1.toNat = i.toNat - (p.toNat + c.toNat) := by
        rw [value, BitVec.toNat_sub_of_le (BitVec.le_def.mpr (by omega))]
        omega
      have hd : (diff i c).1.toNat = p.toNat + (i.toNat - (p.toNat + c.toNat)) := by omega
      rw [ite_eq_right (show ¬ p.toNat + c.toNat > i.toNat by omega), hf, hd]
      simp only [ite_not]
      split <;> split <;> rfl

def Returns (prog : CpuProgram) (s : State) (n result : Nat) : Prop :=
  ∃ t, Trace prog n s t ∧ t.pc = 8192 ∧ t.mem = code ∧
    t.status = .Running ∧ (t.regs.read 0).toNat = result

theorem advance {prog : CpuProgram} {s t : State} {n result : Nat}
    (step : Step prog s t) (rest : Returns prog t n result) :
    Returns prog s (n+1) result := by
  obtain ⟨u,h,q⟩ := rest
  exact ⟨u,.more step h,q⟩

theorem guarded (prog : CpuProgram) (i p c f d : W) :
    Returns prog (start i p c f d) 14 (status i.toNat p.toNat c.toNat f.toNat d.toNat) := by
  rw [← selectedEq]
  refine advance (next _ _ _ _ loc0 rfl rfl rfl (by intro h; cases h)) ?_
  refine advance (next _ _ _ _ loc1 rfl rfl rfl (by intro h; cases h)) ?_
  refine advance (next _ _ _ _ loc2 rfl rfl rfl (by intro h; cases h)) ?_
  refine advance (next _ _ _ _ loc3 rfl rfl rfl (by intro h; cases h)) ?_
  refine advance (next _ _ _ _ loc4 rfl rfl rfl (by intro h; cases h)) ?_
  refine advance (next _ _ _ _ loc5 rfl rfl rfl (by intro h; cases h)) ?_
  refine advance (next _ _ _ _ loc6 rfl rfl rfl (by intro h; cases h)) ?_
  refine advance (next _ _ _ _ loc7 rfl rfl rfl (by intro h; cases h)) ?_
  refine advance (next _ _ _ _ loc8 rfl rfl rfl (by intro h; cases h)) ?_
  refine advance (next _ _ _ _ loc9 rfl rfl rfl (by intro h; cases h)) ?_
  refine advance (next _ _ _ _ loc10 rfl rfl rfl (by intro h; cases h)) ?_
  refine advance (next _ _ _ _ loc11 rfl rfl rfl (by intro h; cases h)) ?_
  refine advance (next _ _ _ _ loc12 rfl rfl rfl (by intro h; cases h)) ?_
  refine advance (next _ _ _ _ loc13 rfl rfl rfl (by intro h; cases h)) ?_
  exact ⟨_, .done _, rfl, rfl, rfl, rfl⟩
#print axioms guarded
end PaymentGuard.Upgrade
