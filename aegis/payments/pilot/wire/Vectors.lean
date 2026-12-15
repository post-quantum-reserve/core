import Handoff
namespace Aegis.Wire.Vectors
open Intent
set_option maxRecDepth 8192
set_option maxHeartbeats 4000000

def idWire : Bytes := [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]
def single : Bytes := [2, 0, 0, 0, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 4, 3, 2, 1, 0, 255, 255, 255, 255, 1, 80, 195, 0, 0, 0, 0, 0, 0, 22, 0, 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 0, 0, 0, 0]
def pair : Bytes := [2, 0, 0, 0, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 4, 3, 2, 1, 0, 255, 255, 255, 255, 2, 80, 195, 0, 0, 0, 0, 0, 0, 22, 0, 20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 8, 70, 2, 0, 0, 0, 0, 0, 22, 0, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 0, 0, 0, 0]
def dest : BitVec 176 := 0x00140102030405060708090a0b0c0d0e0f1011121314
def owner : BitVec 176 := 0x001415161718191a1b1c1d1e1f202122232425262728
def recipient : Output := ⟨50000,0x0102030405060708090a0b0c0d0e0f1011121314⟩
def changeOut : Output := ⟨149000,0x15161718191a1b1c1d1e1f202122232425262728⟩
def a : Instruction := ⟨⟨1,dest,50000⟩,1000,51000⟩
def e : Evidence := ⟨1,idWire,16909060,some 200000,
  fun s => if s = owner then some true else none, true⟩
def plan : Plan := ⟨1,idWire,16909060,200000,recipient,some changeOut⟩
def noProof : Evidence := { e with ownership := fun _ => none }
def other : Bytes := pair.set 77 21

theorem examples :
    prepare a e pair = some plan ∧
    prepare a { e with funding := some 51000 } single =
      some { plan with inputSats := 51000, change := none } ∧
    prepare a e other = none ∧
    prepare a noProof pair = none ∧
    prepare a { e with funding := none } pair = none ∧
    prepare a { e with independent := false } pair = none ∧
    prepare a { e with allowedIndex := 1 } pair = none ∧
    prepare { a with feeCap := 999 } e pair = none := by
  decide +kernel

theorem gaps :
    review a noProof pair = .report
      ⟨⟨some 1000, none, false⟩,false,false,false,false,false,false,false,false,true⟩ ∧
    review a noProof other = .report
      ⟨⟨some 1000, none, false⟩,false,true,false,false,false,false,false,false,true⟩ := by
  decide +kernel

theorem malformed :
    decode (pair.set 0 1) = none ∧
    decode (pair.set 4 0) = none ∧
    decode (pair.set 41 1) = none ∧
    decode (pair.set 42 254) = none ∧
    decode (pair.set 46 3) = none ∧
    decode (pair.take 46 ++ [253,2,0] ++ pair.drop 47) = none ∧
    decode (pair.set 55 21) = none ∧
    decode (pair.set 56 1) = none ∧
    decode (pair.set 57 19) = none ∧
    decode (pair.set 109 1) = none ∧
    decode (pair.take 89 ++ (pair.drop 58).take 20 ++ pair.drop 109) = none ∧
    decode (pair.set 54 128) = none ∧
    decode (pair.take 47 ++ List.replicate 8 0 ++ pair.drop 55) = none := by
  decide +kernel

#print axioms examples
#print axioms gaps
#print axioms malformed
end Aegis.Wire.Vectors
