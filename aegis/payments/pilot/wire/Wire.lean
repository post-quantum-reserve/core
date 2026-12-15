import Std

namespace Aegis.Wire
abbrev Bytes := List UInt8

def le : Nat → Nat → Bytes
  | 0, _ => []
  | n+1, x => UInt8.ofNat x :: le n (x / 256)

def readLE : Bytes → Nat
  | [] => 0
  | b :: bs => b.toNat + 256 * readLE bs

theorem width (n x : Nat) : (le n x).length = n := by
  induction n generalizing x <;> simp_all [le]

theorem number (n x : Nat) (h : x < 256^n) : readLE (le n x) = x := by
  induction n generalizing x with
  | zero => simp at h; simp [le, readLE]; omega
  | succ n ih =>
    rw [le, readLE, ih _ (by rw [Nat.div_lt_iff_lt_mul (by decide)]; simpa [Nat.pow_succ] using h)]
    exact Nat.mod_add_div x 256

structure Output where
  sats : Nat
  keyHash : Nat
  deriving DecidableEq, Repr

structure Tx where
  txidWire : Bytes
  index : Nat
  first : Output
  second : Option Output
  deriving DecidableEq, Repr

def limit : Nat := 2100000000000000

def Output.valid (o : Output) : Bool :=
  decide (0 < o.sats ∧ o.sats ≤ limit ∧ o.keyHash < 256^20)

def valid (t : Tx) : Bool :=
  decide (t.txidWire.length = 32 ∧ t.index < 256^4) && t.first.valid &&
  match t.second with
  | none => true
  | some q => q.valid && decide (q.keyHash ≠ t.first.keyHash ∧ t.first.sats + q.sats ≤ limit)

-- Keep the 20 script payload bytes in display order. Only numeric fields use LE.
def put (o : Output) (rest : Bytes) : Bytes :=
  le 8 o.sats ++ ([22, 0, 20] ++ ((le 20 o.keyHash).reverse ++ rest))

def lock : Bytes := [0, 0, 0, 0]
def outputs (p : Output) : Option Output → Bytes
  | none => 1 :: put p lock
  | some q => 2 :: put p (put q lock)

def encode (t : Tx) : Bytes :=
  [2, 0, 0, 0, 1] ++ (t.txidWire ++ (le 4 t.index ++
    ([0, 255, 255, 255, 255] ++ outputs t.first t.second)))

def getOutput (bs : Bytes) : Output × Bytes :=
  let body := (bs.drop 8).drop 3
  (⟨readLE (bs.take 8), readLE (body.take 20).reverse⟩, body.drop 20)

def fields (bs : Bytes) : Tx :=
  let point := bs.drop 5
  let idx := point.drop 32
  let outs := (idx.drop 4).drop 5
  let (first, rest) := getOutput outs.tail
  ⟨point.take 32, readLE (idx.take 4), first,
    if outs.head? = some 2 then some (getOutput rest).1 else none⟩

-- Slices are provisional. Exact reserialization checks every tag and the entire suffix.
def decode (bs : Bytes) : Option Tx :=
  let t := fields bs
  if valid t = true ∧ encode t = bs then some t else none

theorem get_put (o : Output) (r : Bytes) (ok : o.valid = true) :
    getOutput (put o r) = (o, r) := by
  unfold Output.valid at ok
  have ok := of_decide_eq_true ok
  unfold limit at ok
  have h : (le 20 o.keyHash).reverse.length = 20 := by rw [List.length_reverse, width]
  simp only [getOutput, put, List.take_left' (width 8 o.sats), List.drop_left' (width 8 o.sats)]
  change (⟨readLE (le 8 o.sats), readLE (((le 20 o.keyHash).reverse ++ r).take 20).reverse⟩,
    ((le 20 o.keyHash).reverse ++ r).drop 20) = (o,r)
  rw [List.take_left' h, List.drop_left' h, List.reverse_reverse, number _ _ ok.2.2,
    number 8 _ (by omega)]

theorem recover (t : Tx) (ok : valid t = true) : fields (encode t) = t := by
  rcases t with ⟨id,i,p,q⟩
  simp only [valid, Bool.and_eq_true, decide_eq_true_eq] at ok
  obtain ⟨⟨⟨hi,hn⟩,hp⟩,hq⟩ := ok
  let tail := outputs p q
  let suffix := le 4 i ++ ([0, 255, 255, 255, 255] ++ tail)
  have hd : (encode ⟨id,i,p,q⟩).drop 5 = id ++ suffix := rfl
  simp only [fields, hd, List.take_left' hi, List.drop_left' hi, suffix,
    List.take_left' (width 4 i), List.drop_left' (width 4 i), number 4 i hn]
  cases q with
  | none =>
    simp [tail, outputs, get_put p _ hp]
  | some o =>
    simp only [Bool.and_eq_true] at hq
    simp [tail, outputs, get_put p _ hp, get_put o _ hq.1]

theorem exact_bytes (bs : Bytes) (t : Tx) :
    decode bs = some t ↔ valid t = true ∧ encode t = bs := by
  constructor
  · simp only [decode]
    split
    · intro h; cases h; assumption
    · simp
  · rintro ⟨ok,rfl⟩
    simp [decode, recover t ok, ok]

theorem canonical (t u : Tx) (ht : valid t = true) (hu : valid u = true)
    (eq : encode t = encode u) : t = u := by
  rw [← recover t ht, eq, recover u hu]

theorem layout (bs : Bytes) (t : Tx) (ok : decode bs = some t) :
    (bs.length = 82 ∧ bs[46]? = some 1 ∧ t.second = none) ∨
    (bs.length = 113 ∧ bs[46]? = some 2 ∧ t.second.isSome = true) := by
  obtain ⟨v,rfl⟩ := (exact_bytes bs t).mp ok
  have len : t.txidWire.length = 32 := (of_decide_eq_true (Bool.and_eq_true_iff.mp
    (Bool.and_eq_true_iff.mp v).1).1).1
  have tag : (encode t).drop 46 = outputs t.first t.second := by
    rw [show 46 = 5 + 32 + 4 + 5 by rfl, ← List.drop_drop, ← List.drop_drop, ← List.drop_drop]
    change (((t.txidWire ++ (le 4 t.index ++ ([0,255,255,255,255] ++
      outputs t.first t.second))).drop 32).drop 4).drop 5 = _
    rw [List.drop_left' len, List.drop_left' (width 4 t.index)]
    rfl
  have count : (encode t)[46]? = (outputs t.first t.second).head? := by
    rw [← tag, List.head?_drop]
  rw [count]
  cases h : t.second <;> simp [encode, outputs, put, lock, width, h, len]

theorem no_suffix (a extra : Bytes) (t : Tx) (h : decode a = some t) (ne : extra ≠ []) :
    decode (a ++ extra) = none := by
  cases h2 : decode (a ++ extra) with
  | none => rfl
  | some u =>
    have hh := layout a t h
    have hj := layout _ u h2
    have lt : 46 < a.length := by rcases hh with h | h <;> omega
    rw [List.getElem?_append_left lt, List.length_append] at hj
    have pos : 0 < extra.length := List.length_pos_iff.mpr ne
    grind

theorem no_truncation (a extra : Bytes) (t : Tx) (h : decode (a ++ extra) = some t)
    (ne : extra ≠ []) : decode a = none := by
  cases ha : decode a with
  | none => rfl
  | some u => rw [no_suffix a extra u ha ne] at h; contradiction

theorem positions (bs : Bytes) (t : Tx) (h : decode bs = some t) :
    t.txidWire = (bs.drop 5).take 32 ∧
    t.index = readLE ((bs.drop 37).take 4) ∧
    t.first.sats = readLE ((bs.drop 47).take 8) ∧
    t.first.keyHash = readLE ((bs.drop 58).take 20).reverse := by
  have e : fields bs = t := by
    obtain ⟨v,rfl⟩ := (exact_bytes bs t).mp h
    exact recover t v
  rw [← e]
  simp [fields, getOutput, List.drop_drop]

#print axioms exact_bytes
#print axioms canonical
#print axioms layout
#print axioms no_suffix
#print axioms no_truncation
#print axioms positions

theorem second_positions (bs : Bytes) (t : Tx) (q : Output) (h : decode bs = some t)
    (hq : t.second = some q) :
    q.sats = readLE ((bs.drop 78).take 8) ∧
    q.keyHash = readLE ((bs.drop 89).take 20).reverse := by
  have e : fields bs = t := by
    obtain ⟨v,rfl⟩ := (exact_bytes bs t).mp h
    exact recover t v
  rw [← e] at hq
  simp [fields, getOutput, List.drop_drop] at hq
  grind

theorem read_append (a b : Bytes) :
    readLE (a ++ b) = readLE a + 256^a.length * readLE b := by
  induction a with
  | nil => simp [readLE]
  | cons x xs ih =>
    simp only [List.cons_append, readLE, ih, List.length_cons, Nat.pow_succ]
    simp [Nat.mul_add, Nat.mul_assoc, Nat.mul_comm, Nat.add_assoc]

def script (o : Output) : BitVec 176 := BitVec.ofNat 176 (20 * 256^20 + o.keyHash)

theorem script_bytes (bs : Bytes) (t : Tx) (ok : decode bs = some t) :
    (script t.first).toNat = readLE ((bs.drop 56).take 22).reverse := by
  obtain ⟨v,rfl⟩ := (exact_bytes bs t).mp ok
  have len : t.txidWire.length = 32 := (of_decide_eq_true (Bool.and_eq_true_iff.mp
    (Bool.and_eq_true_iff.mp v).1).1).1
  have k := (of_decide_eq_true (Bool.and_eq_true_iff.mp (Bool.and_eq_true_iff.mp v).1).2).2.2
  have ht : ∃ b r, outputs t.first t.second = b :: put t.first r := by
    cases t.second with
    | none => exact ⟨1,lock,rfl⟩
    | some q => exact ⟨2,put q lock,rfl⟩
  obtain ⟨b,r,hb⟩ := ht
  rw [show 56 = 5 + 32 + 4 + 6 + 8 + 1 by rfl, ← List.drop_drop, ← List.drop_drop,
    ← List.drop_drop, ← List.drop_drop, ← List.drop_drop]
  have start : (encode t).drop 5 = t.txidWire ++ (le 4 t.index ++
      ([0,255,255,255,255] ++ outputs t.first t.second)) := rfl
  rw [start, List.drop_left' len, List.drop_left' (width 4 t.index), hb]
  change _ = readLE ((((put t.first r).drop 8).drop 1).take 22).reverse
  rw [put, List.drop_left' (width 8 t.first.sats)]
  have l : (le 20 t.first.keyHash).reverse.length = 20 := by rw [List.length_reverse, width]
  change _ = readLE (0 :: 20 :: (((le 20 t.first.keyHash).reverse ++ r).take 20)).reverse
  rw [List.take_left' l, List.reverse_cons, List.reverse_cons, List.reverse_reverse,
    List.append_assoc, read_append, width, number _ _ k, script, BitVec.toNat_ofNat]
  change (20 * 256^20 + t.first.keyHash) % 2^176 = t.first.keyHash + 256^20 * 20
  rw [Nat.mod_eq_of_lt (by omega)]
  omega

#print axioms second_positions
#print axioms script_bytes
end Aegis.Wire
