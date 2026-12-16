import Arm64.Trusted.ISA

open Arm64
namespace Aegis

def subChange : Instr := .addSubShift .W64 .SUB (.gpr 0) (.gpr 0) (.gpr 2) .LSL 0
def subPayment : Instr := .addSubShift .W64 .SUB (.gpr 1) (.gpr 0) (.gpr 1) .LSL 0
def returnLR : Instr := .ret (.gpr 30)

theorem bytes :
    decode 0xcb020000#32 = some subChange ∧
    decode 0xcb010001#32 = some subPayment ∧
    decode 0xd65f03c0#32 = some returnLR := by
  exact ⟨rfl, rfl, rfl⟩

theorem sub64 (x y : BitVec 64) :
    (evalAddSub .W64 .SUB x (shiftVal .W64 y .LSL 0) none).1 = x - y := by
  change BitVec.setWidth 64 (1#65 + ((~~~(y <<< 0)).setWidth 65 + x.setWidth 65)) = _
  rw [BitVec.setWidth_add _ _ (by decide), BitVec.setWidth_add _ _ (by decide),
      BitVec.setWidth_setWidth_of_le _ (by decide), BitVec.setWidth_setWidth_of_le _ (by decide)]
  simp only [BitVec.setWidth_eq, BitVec.shiftLeft_zero]
  rw [BitVec.sub_eq_add_neg, BitVec.neg_eq_not_add]
  change 1#64 + (~~~y + x) = _
  ac_rfl

def finish (s : CpuState) := execInstPure returnLR
    (execInstPure subPayment (execInstPure subChange s))

theorem words (s : CpuState) :
    (finish s).regs.read 0 = s.regs.read 0 - s.regs.read 2 ∧
    (finish s).regs.read 1 = s.regs.read 0 - s.regs.read 2 - s.regs.read 1 ∧
    (finish s).pc = s.regs.read 30 ∧ (finish s).mem = s.mem := by
  let sub := fun (x y : BitVec 64) => (evalAddSub .W64 .SUB x (shiftVal .W64 y .LSL 0) none).1
  let a := sub (s.regs.read 0) (s.regs.read 2)
  change a = _ ∧ sub a (s.regs.read 1) = _ ∧ _
  exact ⟨sub64 _ _, by dsimp only [a, sub]; rw [sub64, sub64], rfl, rfl⟩

def loaded (s : CpuState) (pc : BitVec 64) (word : BitVec 32) : Prop :=
  pc.toNat % 4 = 0 ∧ s.mem.canExec pc 4 = true ∧ s.mem.read32 pc = word

theorem fetch (prog : CpuProgram) (s : CpuState) (pc : BitVec 64) (w : BitVec 32)
    (h : loaded s pc w) : prog.fetchMem s.mem pc = decode w := by
  simp [CpuProgram.fetchMem, h.1, h.2.1, h.2.2]

theorem amounts (prog : CpuProgram) (s : CpuState)
    (running : s.status = .Running)
    (h0 : loaded s s.pc 0xcb020000#32)
    (h1 : loaded s (s.pc + 4) 0xcb010001#32)
    (h2 : loaded s (s.pc + 4 + 4) 0xd65f03c0#32)
    (valid : (s.regs.read 1).toNat + (s.regs.read 2).toNat ≤ (s.regs.read 0).toNat) :
    Steps prog s (finish s) ∧ (finish s).pc = s.regs.read 30 ∧
    (finish s).mem = s.mem ∧
    ((finish s).regs.read 0).toNat = (s.regs.read 0).toNat - (s.regs.read 2).toNat ∧
    ((finish s).regs.read 1).toNat =
      (s.regs.read 0).toNat - ((s.regs.read 1).toNat + (s.regs.read 2).toNat) := by
  obtain ⟨a,b,c,d⟩ := words s
  refine ⟨?_,c,d,?_⟩
  · exact .step (.exec (inst := subChange) running ((fetch prog s _ _ h0).trans bytes.1) (by intro h; cases h))
      (.step (.exec (inst := subPayment) running ((fetch prog s _ _ h1).trans bytes.2.1) (by intro h; cases h))
      (.step (.exec (inst := returnLR) running ((fetch prog s _ _ h2).trans bytes.2.2) (by intro h; cases h))
      (.refl _)))
  · rw [a,b]
    have h := BitVec.toNat_sub_of_le (x := s.regs.read 0) (y := s.regs.read 2) (BitVec.le_def.mpr (by omega))
    rw [BitVec.toNat_sub_of_le (x := s.regs.read 0 - s.regs.read 2) (y := s.regs.read 1) (BitVec.le_def.mpr (by omega)), h]
    omega

-- The replay script compares this image directly to the Rust symbol.
def image : List (BitVec 8) := [0, 0, 2, 203, 1, 0, 1, 203, 192, 3, 95, 214]

-- Load any byte image at 4096 as read-execute memory. The lower-bound check must
-- precede natural subtraction, which truncates and would otherwise alias every
-- address below 4096 onto the first image byte.
def load (img : List (BitVec 8)) : Mem :=
  Mem.ofFn (fun a => if 4096 ≤ a.toNat then img[a.toNat - 4096]?.getD 0 else 0)
    (fun a => if 4096 ≤ a.toNat ∧ a.toNat < 4096 + img.length then some Perm.rx else none)

def entry (i p c : BitVec 64) : CpuState :=
  { os := ()
    pc := 4096
    regs := ⟨fun n => if n = 0 then i else if n = 1 then p else if n = 2 then c
                      else if n = 30 then 8192 else 0⟩
    mem := load image }

-- Exhibit an actual loaded starting state for every valid triple.
set_option maxRecDepth 4096 in
theorem runImage (prog : CpuProgram) (i p c : BitVec 64)
    (valid : p.toNat + c.toNat ≤ i.toNat) :
    let s := entry i p c
    Steps prog s (finish s) ∧ (finish s).pc = 8192 ∧ (finish s).mem = s.mem ∧
    ((finish s).regs.read 0).toNat = i.toNat - c.toNat ∧
    ((finish s).regs.read 1).toNat = i.toNat - (p.toNat + c.toNat) := by
  refine amounts prog (entry i p c) rfl ?_ ?_ ?_ valid
  all_goals simp only [loaded, entry]; exact ⟨by decide +kernel, by decide +kernel, by decide +kernel⟩

#print axioms amounts
#print axioms runImage

-- Stated for every image, so dropping the lower-bound check falsifies the statement
-- itself (for example an image starting with byte 8, at address 0), not only the proof.
-- The pilot image starts with byte 0, so a statement about it alone could not tell.
theorem belowImage (img : List (BitVec 8)) (a : BitVec 64) (low : a.toNat < 4096) :
    (load img).read8 a = 0 ∧ (load img).perm a = none := by
  simp [load, Mem.read8, Mem.perm, Mem.ofFn, Nat.not_le.mpr low]

#print axioms belowImage
end Aegis
