import Reference
import Arm64.Trusted.ISA

namespace PaymentGuard
open Arm64
abbrev W := BitVec 64
abbrev State := CpuState Unit Unit
set_option maxRecDepth 8192
set_option maxHeartbeats 4000000

def diff (x y : W) := AddWithCarry64 x (~~~(shiftVal .W64 y .LSL 0)) true

theorem value (x y : W) : (diff x y).1 = x - y := by
  change BitVec.setWidth 64 (1#65 + ((~~~(y <<< 0)).setWidth 65 + x.setWidth 65)) = _
  rw [BitVec.setWidth_add _ _ (by decide), BitVec.setWidth_add _ _ (by decide),
      BitVec.setWidth_setWidth_of_le _ (by decide), BitVec.setWidth_setWidth_of_le _ (by decide)]
  simp only [BitVec.setWidth_eq, BitVec.shiftLeft_zero]
  rw [BitVec.sub_eq_add_neg, BitVec.neg_eq_not_add]
  change 1#64 + (~~~y + x) = _
  ac_rfl

theorem carry (x y : W) : (diff x y).2.c = decide (y.toNat ≤ x.toNat) := by
  change (1#65 + ((~~~(y <<< 0)).setWidth 65 + x.setWidth 65)).msb = _
  rw [BitVec.msb_eq_decide, BitVec.shiftLeft_zero]
  simp only [BitVec.toNat_add, BitVec.toNat_setWidth, BitVec.toNat_not,
    BitVec.toNat_ofNat, decide_eq_decide]
  have hx := x.isLt
  have hy := y.isLt
  omega

theorem lowerSame (x y : W) :
    ConditionHolds .LS (diff x y).2 = decide (x.toNat ≤ y.toNat) := by
  change (!((diff x y).2.c && !((diff x y).1 == 0#64))) = _
  rw [value, carry]
  by_cases h : y.toNat ≤ x.toNat
  · have hsub := BitVec.toNat_sub_of_le (BitVec.le_def.mpr h)
    apply Bool.eq_iff_iff.mpr
    simp [h]
    rw [← BitVec.toNat_inj]
    change (x-y).toNat = 0 ↔ _
    omega
  · simp [h, show x.toNat ≤ y.toNat by omega]

def image : List (BitVec 8) := [8, 0, 2, 235, 98, 0, 0, 84, 128, 0, 128, 82, 192, 3, 95, 214, 9, 1, 1, 235, 98, 0, 0, 84, 128, 0, 128, 82, 192, 3, 95, 214, 31, 1, 4, 235, 232, 151, 159, 26, 63, 1, 3, 235, 233, 151, 159, 26, 32, 5, 8, 170, 192, 3, 95, 214]

def code : Mem Unit := Mem.ofFn (fun a => image[a.toNat - 4096]?.getD 0)
  (fun a => if 4096 ≤ a.toNat ∧ a.toNat < 4152 then some Perm.rx else none)

def start (i p c f d : W) : State :=
  { os := (), pc := 4096, mem := code
    regs := ⟨fun n => if n = 0 then i else if n = 1 then p else if n = 2 then c
      else if n = 3 then f else if n = 4 then d else if n = 30 then 8192 else 0⟩ }

def debit : Instr := .addSubShift .W64 .SUBS (.gpr 8) (.gpr 0) (.gpr 2) .LSL 0
def fee : Instr := .addSubShift .W64 .SUBS (.gpr 9) (.gpr 8) (.gpr 1) .LSL 0
def branch : Instr := .bCond .CS 12
def invalid : Instr := .moveWide .W32 .MOVZ (.gpr 0) 4 0
def ret : Instr := .ret (.gpr 30)
def cmpD : Instr := .addSubShift .W64 .SUBS .xzr (.gpr 8) (.gpr 4) .LSL 0
def cmpF : Instr := .addSubShift .W64 .SUBS .xzr (.gpr 9) (.gpr 3) .LSL 0
def flagD : Instr := .condSelect .W32 .CSINC (.gpr 8) .xzr .xzr .LS
def flagF : Instr := .condSelect .W32 .CSINC (.gpr 9) .xzr .xzr .LS
def combine : Instr := .logicalShift .W64 .ORR (.gpr 0) (.gpr 9) (.gpr 8) .LSL 1

def atPC (pc : W) (ins : Instr) : Prop :=
  pc.toNat % 4 = 0 ∧ code.canExec pc 4 = true ∧ decode (code.read32 pc) = some ins

theorem next (prog : CpuProgram) (s : State) (ins : Instr) (pc : W)
    (h : atPC pc ins) (hp : s.pc = pc) (hm : s.mem = code)
    (hr : s.status = .Running) (hn : ins ≠ .system false 0#16) :
    Step prog s (execInstPure ins s) := by
  apply Step.exec hr _ hn
  simp [CpuProgram.fetchMem, hp, hm, h.1, h.2.1, h.2.2]
theorem loc0 : atPC 4096 debit := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc1 : atPC 4100 branch := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc2 : atPC 4104 invalid := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc3 : atPC 4108 ret := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc4 : atPC 4112 fee := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc5 : atPC 4116 branch := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc6 : atPC 4120 invalid := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc7 : atPC 4124 ret := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc8 : atPC 4128 cmpD := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc9 : atPC 4132 flagD := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc10 : atPC 4136 cmpF := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc11 : atPC 4140 flagF := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc12 : atPC 4144 combine := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩
theorem loc13 : atPC 4148 ret := by
  exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩

-- A trace of exactly n steps, ending at a caller address with unchanged memory.
inductive Trace (prog : CpuProgram) : Nat → State → State → Prop where
  | done (s) : Trace prog 0 s s
  | more {n s t u} : Step prog s t → Trace prog n t u → Trace prog (n+1) s u

def Returns (prog : CpuProgram) (s : State) (n result : Nat) : Prop :=
  ∃ t, Trace prog n s t ∧ t.pc = 8192 ∧ t.mem = code ∧
    t.status = .Running ∧ (t.regs.read 0).toNat = result

theorem advance {prog : CpuProgram} {s t : State} {n result : Nat}
    (step : Step prog s t) (rest : Returns prog t n result) :
    Returns prog s (n+1) result := by
  obtain ⟨u,h,q⟩ := rest
  exact ⟨u,.more step h,q⟩

theorem jump {s : State} {b : Bool} (h : s.pstate.c = b) :
    execInstPure branch s = (if b then s.setPC (s.pc + 12) else s.advancePC) := by
  change (if s.pstate.c then s.setPC (s.pc + 12) else s.advancePC) = _
  rw [h]

theorem badChange (prog : CpuProgram) (i p c f d : W) (h : i.toNat < c.toNat) :
    Returns prog (start i p c f d) 4 4 := by
  refine advance (next _ _ _ _ loc0 rfl rfl rfl (by intro h; cases h)) ?_
  refine advance (next _ _ _ _ loc1 rfl rfl rfl (by intro h; cases h)) ?_
  have hc : (diff i c).2.c = false := by rw [carry]; simp [Nat.not_le.mpr h]
  rw [jump (b := false) hc]
  refine advance (next _ _ _ _ loc2 rfl rfl rfl (by intro h; cases h)) ?_
  refine advance (next _ _ _ _ loc3 rfl rfl rfl (by intro h; cases h)) ?_
  exact ⟨_, .done _, rfl, rfl, rfl, rfl⟩

def flag (x y : W) : W :=
  ((if ConditionHolds .LS (diff x y).2 then (0#64) else (0#64 + 1#64)).truncate 32).zeroExtend 64

theorem flagValue (x y : W) :
    flag x y = if x.toNat ≤ y.toNat then 0 else 1 := by
  unfold flag
  rw [lowerSame]
  by_cases h : x.toNat ≤ y.toNat <;> simp [h] <;> rfl

theorem packed (x y f d : W) :
    (flag x f ||| (flag y d <<< 1)).toNat =
    (if x.toNat ≤ f.toNat then 0 else 1) + (if y.toNat ≤ d.toNat then 0 else 2) := by
  rw [flagValue, flagValue]
  split <;> split <;> decide

theorem guarded (prog : CpuProgram) (i p c f d : W) :
    ∃ n, n ≤ 10 ∧ Returns prog (start i p c f d) n
      (status i.toNat p.toNat c.toNat f.toNat d.toNat) := by
  unfold status
  by_cases h : i.toNat < c.toNat
  · rw [ite_eq_left (by omega)]
    exact ⟨4, by decide, badChange prog i p c f d h⟩
  have hc : (diff i c).2.c = true := by rw [carry]; simp [Nat.le_of_not_gt h]
  have debitNat : (diff i c).1.toNat = i.toNat - c.toNat := by
    rw [value, BitVec.toNat_sub_of_le (BitVec.le_def.mpr (by omega))]
  split
  · have hp : (diff (diff i c).1 p).2.c = false := by
      rw [carry, decide_eq_false_iff_not]; omega
    refine ⟨6, by decide, ?_⟩
    refine advance (next _ _ _ _ loc0 rfl rfl rfl (by intro h; cases h)) ?_
    refine advance (next _ _ _ _ loc1 rfl rfl rfl (by intro h; cases h)) ?_
    rw [jump (b := true) hc]
    refine advance (next _ _ _ _ loc4 rfl rfl rfl (by intro h; cases h)) ?_
    refine advance (next _ _ _ _ loc5 rfl rfl rfl (by intro h; cases h)) ?_
    rw [jump (b := false) hp]
    refine advance (next _ _ _ _ loc6 rfl rfl rfl (by intro h; cases h)) ?_
    refine advance (next _ _ _ _ loc7 rfl rfl rfl (by intro h; cases h)) ?_
    exact ⟨_, .done _, rfl, rfl, rfl, rfl⟩
  · have hp : (diff (diff i c).1 p).2.c = true := by
      rw [carry, decide_eq_true_eq]; omega
    have feeNat : (diff (diff i c).1 p).1.toNat = i.toNat - (p.toNat + c.toNat) := by
      rw [value, BitVec.toNat_sub_of_le (BitVec.le_def.mpr (by omega))]
      omega
    refine ⟨10, by decide, ?_⟩
    refine advance (next _ _ _ _ loc0 rfl rfl rfl (by intro h; cases h)) ?_
    refine advance (next _ _ _ _ loc1 rfl rfl rfl (by intro h; cases h)) ?_
    rw [jump (b := true) hc]
    refine advance (next _ _ _ _ loc4 rfl rfl rfl (by intro h; cases h)) ?_
    refine advance (next _ _ _ _ loc5 rfl rfl rfl (by intro h; cases h)) ?_
    rw [jump (b := true) hp]
    refine advance (next _ _ _ _ loc8 rfl rfl rfl (by intro h; cases h)) ?_
    refine advance (next _ _ _ _ loc9 rfl rfl rfl (by intro h; cases h)) ?_
    refine advance (next _ _ _ _ loc10 rfl rfl rfl (by intro h; cases h)) ?_
    refine advance (next _ _ _ _ loc11 rfl rfl rfl (by intro h; cases h)) ?_
    refine advance (next _ _ _ _ loc12 rfl rfl rfl (by intro h; cases h)) ?_
    refine advance (next _ _ _ _ loc13 rfl rfl rfl (by intro h; cases h)) ?_
    refine ⟨_, .done _, rfl, rfl, rfl, ?_⟩
    change (flag (diff (diff i c).1 p).1 f ||| (flag (diff i c).1 d <<< 1)).toNat = _
    have hd : (diff i c).1.toNat = p.toNat + (i.toNat - (p.toNat + c.toNat)) := by omega
    rw [packed, feeNat, hd]

#print axioms guarded
end PaymentGuard
