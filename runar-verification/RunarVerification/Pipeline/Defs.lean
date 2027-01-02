import RunarVerification.ANF.Syntax
import RunarVerification.Stack.Lower
import RunarVerification.Stack.Peephole.Defs
import RunarVerification.Script.Emit.Defs
import RunarVerification.Script.Syntax

/-!
# End-to-end Compiler Pipeline Definitions (Executable Core)

Pure executable compiler definitions (`peepholeProgram`, `compile`, `hoistStack`,
`compileWithR010Prologue`, `compileHex`, `validateStackProgram`, `compileSafe`,
`compileSafeWithCodeSepPatches`, `compileHexSafe`, `compileHexSafeWithCodeSepPatches`).

Zero dependency on `Agrees*`, `Peephole` proofs, `EmitCorrect`, `Script.Parse`,
or soundness modules — allowing test binaries (`pipelineGolden`, etc.) to build
in seconds and keeping the `PipelineGolden` model fingerprint strictly scoped
to executable compiler code.
-/

namespace RunarVerification
namespace Pipeline

open RunarVerification.ANF
open RunarVerification.Stack
open RunarVerification.Script

/-- Apply the full 19-rule peephole pass to every method's ops,
followed by the Phase 7.1 post-fold consolidation
(`[push N, OP_1ADD] → [push (N+1)]` and similar for OP_1SUB) that
catches patterns left over by the streaming driver, the Phase 7.9.b
chain-fold pass (`[push a, OP_ADD, push b, OP_ADD] → [push (a+b),
OP_ADD]` and similar for OP_SUB) that mirrors the TS reference's 4-op
`chainAdd` / `chainSub` rules, and the Phase 7.9.d roll/pick fold pass
(`[push 0, .roll 0] → []`, `[push 1, .roll 1] → [.swap]`, `[push 2,
.roll 2] → [.rot]`, `[push 0, .pick 0] → [.dup]`, `[push 1, .pick 1] →
[.over]`).

The chain-fold pass is the byte-exact fix for the EC scalar-mul `k + n
+ n + n` rebasing pattern in secp256k1 / P-256 / P-384 codegen — without
it, the Lean port emits one push per addend instead of one push of the
sum, producing 654-byte divergences vs the TS reference on
`p256-primitives`, `p256-wallet`, `p384-primitives`, `p384-wallet` (and
the analogous Phase 7.9.a secp256k1 fixtures).

The roll/pick fold pass is the byte-exact fix for the SLH-DSA / WOTS+
chain unroll, where the stack lowerer emits `[push N, .roll N]` /
`[push N, .pick N]` pairs that TS folds to `OP_SWAP` / `OP_ROT` /
`OP_DUP` / `OP_OVER`. Without it, sphincs-wallet and post-quantum-slhdsa
diverge at byte ~44858. -/
def peepholeProgram (p : StackProgram) : StackProgram :=
  { p with
    methods := p.methods.map (fun m =>
      { m with ops := Peephole.peepholeRollPickFold
                        (Peephole.peepholeChainFold
                          (Peephole.peepholePostFold
                            (Peephole.peepholePassAll m.ops))) }) }

/-- The full ANF → bytes pipeline. Uses `Emit.emitFast` (builder-style,
amortised O(total bytes)) instead of the structural `Emit.emit` so EC /
SLH-DSA fixtures with ~10⁵+ opcodes don't hit the O(n²) `++` wall. The
two emit paths produce byte-identical output (used `emitFast` only
where definitional `rfl` proofs aren't needed; `emit` / `emitOps`
remain for proofs). -/
def compile (p : ANFProgram) : ByteArray :=
  Emit.emitFast (peepholeProgram (Lower.lower p))

/-- R-010: when any public method authenticates `_codePart`, TS `emit`
prepends `OP_NOP OP_CODESEPARATOR` (bytes `0x61 0xab`) at offsets 0–1 of
the locking script. Kept off `Emit.emitFast` so the existing
`unfold emitFast` proof surface stays on the pre-R-010 single-method
shape; Gate 2 (`compileHex` / `compileHexSafe`) is the path that must
match `expected-script.hex`. -/
def r010CodeSeparatorPrologue (stack : StackProgram) : ByteArray :=
  if stack.methods.any (·.needsCodeSeparator) then
    ByteArray.mk #[0x61, 0xab]
  else
    ByteArray.empty

/-- Push-header length `encodePushData` puts in front of an N-byte
payload. Mirrors TS `pushHeaderLen` (`05-stack-lower.ts`). -/
def pushHeaderLen (valueBytes : Nat) : Nat :=
  if valueBytes ≤ 75 then 1
  else if valueBytes ≤ 255 then 2
  else if valueBytes ≤ 65535 then 3
  else 5

/-- Deploy-time byte growth of one OP_0 constructor slot, or `none` when
the type has no compile-time width. Mirrors TS `constructorSlotGrowth`. -/
def constructorSlotGrowth : ANFType → Option Nat
  | .bool => some 0
  | .pubKey => some (pushHeaderLen 33 + 33 - 1)
  | .sha256 => some (pushHeaderLen 32 + 32 - 1)
  | .addr => some (pushHeaderLen 20 + 20 - 1)
  | .ripemd160 => some (pushHeaderLen 20 + 20 - 1)
  | .point => some (pushHeaderLen 64 + 64 - 1)
  | .p256Point => some (pushHeaderLen 64 + 64 - 1)
  | .p384Point => some (pushHeaderLen 96 + 96 - 1)
  | _ => none

def collectPlaceholderIndices : List StackOp → List Nat
  | [] => []
  | .placeholder i _ :: rest => i :: collectPlaceholderIndices rest
  | .ifOp thn none :: rest =>
      collectPlaceholderIndices thn ++ collectPlaceholderIndices rest
  | .ifOp thn (some els) :: rest =>
      collectPlaceholderIndices thn
        ++ collectPlaceholderIndices els
        ++ collectPlaceholderIndices rest
  | _ :: rest => collectPlaceholderIndices rest

private def collectPlaceholderIndices.go (acc : Array Nat) : List StackOp → Array Nat
  | [] => acc
  | .placeholder i _ :: rest => collectPlaceholderIndices.go (acc.push i) rest
  | .ifOp thn none :: rest =>
      let acc1 := collectPlaceholderIndices.go acc thn
      collectPlaceholderIndices.go acc1 rest
  | .ifOp thn (some els) :: rest =>
      let acc1 := collectPlaceholderIndices.go acc thn
      let acc2 := collectPlaceholderIndices.go acc1 els
      collectPlaceholderIndices.go acc2 rest
  | _ :: rest => collectPlaceholderIndices.go acc rest

def collectPlaceholderIndices.fast (ops : List StackOp) : List Nat :=
  (collectPlaceholderIndices.go #[] ops).toList

private theorem collectPlaceholderIndices_go_eq (acc : Array Nat) (ops : List StackOp) :
    (collectPlaceholderIndices.go acc ops).toList = acc.toList ++ collectPlaceholderIndices ops := by
  fun_induction collectPlaceholderIndices.go acc ops <;>
    simp_all +zetaDelta [collectPlaceholderIndices, List.append_assoc]

@[csimp] theorem collectPlaceholderIndices_eq_fast :
    @collectPlaceholderIndices = @collectPlaceholderIndices.fast := by
  funext ops
  simpa [collectPlaceholderIndices.fast] using (collectPlaceholderIndices_go_eq #[] ops).symm

/-- R-095 `pinCodePartLength`: `(exact, delta)` from the placeholders
that public methods actually emit. Unknown-width slots demote `exact`. -/
def pinCodePartLength (stack : StackProgram) (props : List ANFProperty) :
    Bool × Nat :=
  let ctorProps := props.filter (fun p => p.initialValue.isNone)
  let idxs := stack.methods.foldl (init := ([] : List Nat)) fun acc m =>
    if m.name == "constructor" then acc
    else acc ++ collectPlaceholderIndices m.ops
  idxs.foldl (init := (true, 0)) fun (exact, delta) i =>
    match ctorProps[i]? with
    | none => (false, delta)
    | some prop =>
        match constructorSlotGrowth prop.type with
        | none => (false, delta)
        | some g => (exact, delta + g)

/-- R-095: overwrite the 4-byte zero field in every
`OP_DUP <04 00 00 00 00> OP_BIN2NUM (OP_NUMEQUAL|OP_GREATERTHANOREQUAL)
OP_VERIFY` pin with `scriptLen + delta`, and rewrite the comparison to
NUMEQUAL. In-place overwrite keeps the length stable.

N-051: the comparison is NUMEQUAL whether or not the length is exact at
compile time. A lower bound (GREATERTHANOREQUAL) accepted a truncated
`_codePart` ending at a 0x6a inside a baked readonly value. When the
length is not exact, `scriptLen + delta` is a placeholder the deploying
SDK overwrites (artifact `codePartLenSlots`); the script bytes the
compilers emit, which is what this model reproduces, are unchanged by
that. -/
def patchCodePartLenPins (bs : ByteArray) (delta : Nat) (_exact : Bool) :
    ByteArray :=
  let len := bs.size + delta
  let b0 : UInt8 := UInt8.ofNat (len &&& 0xff)
  let b1 : UInt8 := UInt8.ofNat ((len >>> 8) &&& 0xff)
  let b2 : UInt8 := UInt8.ofNat ((len >>> 16) &&& 0xff)
  let b3 : UInt8 := UInt8.ofNat ((len >>> 24) &&& 0xff)
  let cmp : UInt8 := 0x9c
  -- Accumulator form so a 10 KB WOTS script does not blow the 8 MB stack.
  let rec go (acc : List UInt8) : List UInt8 → List UInt8
    | 0x76 :: 0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: c :: 0x69 :: rest =>
        if c == 0x9c || c == 0xa2 then
          go (0x69 :: cmp :: 0x81 :: b3 :: b2 :: b1 :: b0 :: 0x04 :: 0x76 :: acc) rest
        else
          go (0x76 :: acc) (0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: c :: 0x69 :: rest)
    | x :: rest => go (x :: acc) rest
    | [] => acc.reverse
  ByteArray.mk (go [] bs.toList).toArray

/-- Zero-list O(n) runtime implementation of `patchCodePartLenPins`: scans `bs`
directly by index into a pre-allocated output `ByteArray` without allocating a
`List UInt8`, attached via a kernel-proved `@[csimp]` theorem. -/
private def patchPinMatchAt (bs : ByteArray) (i : Nat) : Bool :=
  i + 9 ≤ bs.size &&
  bs.get! i == 0x76 && bs.get! (i + 1) == 0x04 &&
  bs.get! (i + 2) == 0x00 && bs.get! (i + 3) == 0x00 &&
  bs.get! (i + 4) == 0x00 && bs.get! (i + 5) == 0x00 &&
  bs.get! (i + 6) == 0x81 &&
  (bs.get! (i + 7) == 0x9c || bs.get! (i + 7) == 0xa2) &&
  bs.get! (i + 8) == 0x69

private def patchCodePartLenPins.goIdx (bs : ByteArray) (b0 b1 b2 b3 : UInt8)
    (i : Nat) (acc : ByteArray) : ByteArray :=
  if h : i < bs.size then
    if patchPinMatchAt bs i then
      let acc' :=
        ((((((((acc.push 0x76).push 0x04).push b0).push b1).push b2).push b3).push 0x81).push 0x9c).push 0x69
      patchCodePartLenPins.goIdx bs b0 b1 b2 b3 (i + 9) acc'
    else
      patchCodePartLenPins.goIdx bs b0 b1 b2 b3 (i + 1) (acc.push (bs.get! i))
  else acc
termination_by bs.size - i

def patchCodePartLenPins.fast (bs : ByteArray) (delta : Nat) (_exact : Bool) :
    ByteArray :=
  let len := bs.size + delta
  let b0 : UInt8 := UInt8.ofNat (len &&& 0xff)
  let b1 : UInt8 := UInt8.ofNat ((len >>> 8) &&& 0xff)
  let b2 : UInt8 := UInt8.ofNat ((len >>> 16) &&& 0xff)
  let b3 : UInt8 := UInt8.ofNat ((len >>> 24) &&& 0xff)
  patchCodePartLenPins.goIdx bs b0 b1 b2 b3 0 (ByteArray.emptyWithCapacity bs.size)

private theorem pipe_byteArray_get!_eq (bs : ByteArray) (k : Nat) (h : k < bs.size) :
    bs.get! k = bs.data[k] := by
  show bs.data[k]! = bs.data[k]
  exact getElem!_pos bs.data k h

private theorem pipe_byteArray_toList_loop_eq (b : ByteArray) (i : Nat) (acc : List UInt8) :
    ByteArray.toList.loop b i acc = acc.reverse ++ b.data.toList.drop i := by
  unfold ByteArray.toList.loop
  split
  · next h =>
    have hSz : i < b.data.toList.length := by rw [Array.length_toList]; exact h
    have hDrop : b.data.toList.drop i = b.data[i] :: b.data.toList.drop (i + 1) := by
      rw [List.drop_eq_getElem_cons hSz]; rfl
    have hGet := pipe_byteArray_get!_eq b i h
    rw [pipe_byteArray_toList_loop_eq b (i + 1) (b.get! i :: acc), hDrop, hGet]
    simp only [List.reverse_cons, List.append_assoc, List.singleton_append]
    rfl
  · next h =>
    have hGe : b.data.toList.length ≤ i := by
      rw [Array.length_toList]; exact Nat.le_of_not_lt h
    rw [List.drop_eq_nil_of_le hGe, List.append_nil]
termination_by b.size - i

private theorem pipe_byteArray_toList_eq (b : ByteArray) : b.toList = b.data.toList := by
  simpa [ByteArray.toList] using pipe_byteArray_toList_loop_eq b 0 []

private theorem pipe_drop_cons (bs : ByteArray) (k : Nat) (h : k < bs.size) :
    bs.data.toList.drop k = bs.data[k] :: bs.data.toList.drop (k + 1) := by
  have hSz : k < bs.data.toList.length := by rw [Array.length_toList]; exact h
  rw [List.drop_eq_getElem_cons hSz]; rfl

private theorem patchCodePartLenPins_go_step_noMatch
    (b0 b1 b2 b3 : UInt8) (acc : List UInt8) (x : UInt8) (rest : List UInt8)
    (hNo : ∀ c rest',
      x :: rest = 0x76 :: 0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: c :: 0x69 :: rest' →
      (c == 0x9c || c == 0xa2) = false) :
    patchCodePartLenPins.go b0 b1 b2 b3 0x9c acc (x :: rest) =
      patchCodePartLenPins.go b0 b1 b2 b3 0x9c (x :: acc) rest := by
  conv => lhs; unfold patchCodePartLenPins.go
  split
  · next c rest' hEq =>
    have hF := hNo c rest' hEq
    simp only [hF, Bool.false_eq_true, ↓reduceIte]
    injection hEq with hx hr
    subst hx; rw [hr]
  · next x' rest' hEq =>
    injection hEq with hx hr
    subst hx; subst hr; rfl
  · next hEq => cases hEq

private theorem patchCodePartLenPins_goIdx_eq
    (bs : ByteArray) (b0 b1 b2 b3 : UInt8) (i : Nat) (acc : ByteArray) :
    (patchCodePartLenPins.goIdx bs b0 b1 b2 b3 i acc).data.toList =
      patchCodePartLenPins.go b0 b1 b2 b3 0x9c acc.data.toList.reverse (bs.data.toList.drop i) := by
  unfold patchCodePartLenPins.goIdx
  split
  · next h =>
    cases hM : patchPinMatchAt bs i with
    | true =>
      simp only [↓reduceIte]
      have hM' := hM
      unfold patchPinMatchAt at hM'
      simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hM'
      obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨h9, hb0⟩, hb1⟩, hb2⟩, hb3⟩, hb4⟩, hb5⟩, hb6⟩, hb7⟩, hb8⟩ := hM'
      have h9d : i + 9 ≤ bs.data.size := h9
      have hg0 := pipe_byteArray_get!_eq bs i (by omega)
      have hg1 := pipe_byteArray_get!_eq bs (i + 1) (by omega)
      have hg2 := pipe_byteArray_get!_eq bs (i + 2) (by omega)
      have hg3 := pipe_byteArray_get!_eq bs (i + 3) (by omega)
      have hg4 := pipe_byteArray_get!_eq bs (i + 4) (by omega)
      have hg5 := pipe_byteArray_get!_eq bs (i + 5) (by omega)
      have hg6 := pipe_byteArray_get!_eq bs (i + 6) (by omega)
      have hg7 := pipe_byteArray_get!_eq bs (i + 7) (by omega)
      have hg8 := pipe_byteArray_get!_eq bs (i + 8) (by omega)
      have hDrop9 : bs.data.toList.drop i =
          0x76 :: 0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: bs.data[i + 7]'(by omega) :: 0x69 ::
            bs.data.toList.drop (i + 9) := by
        rw [pipe_drop_cons bs i (by omega), pipe_drop_cons bs (i + 1) (by omega),
            pipe_drop_cons bs (i + 2) (by omega), pipe_drop_cons bs (i + 3) (by omega),
            pipe_drop_cons bs (i + 4) (by omega), pipe_drop_cons bs (i + 5) (by omega),
            pipe_drop_cons bs (i + 6) (by omega), pipe_drop_cons bs (i + 7) (by omega),
            pipe_drop_cons bs (i + 8) (by omega)]
        rw [← hg0, hb0, ← hg1, hb1, ← hg2, hb2, ← hg3, hb3, ← hg4, hb4,
            ← hg5, hb5, ← hg6, hb6, ← hg8, hb8]
        rfl
      have hcOk : (bs.data[i + 7]'(by omega) == 0x9c || bs.data[i + 7]'(by omega) == 0xa2) = true := by
        simpa only [hg7] using hb7
      rw [hDrop9, patchCodePartLenPins.go]
      simp only [hcOk, ↓reduceIte]
      rw [patchCodePartLenPins_goIdx_eq bs b0 b1 b2 b3 (i + 9)]
      simp [ByteArray.push]
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      rw [pipe_drop_cons bs i h, patchCodePartLenPins_go_step_noMatch]
      · rw [patchCodePartLenPins_goIdx_eq bs b0 b1 b2 b3 (i + 1), pipe_byteArray_get!_eq bs i h]
        simp [ByteArray.push]
      · intro c rest' hEq
        cases hC : (c == 0x9c || c == 0xa2) with
        | false => rfl
        | true =>
          exfalso
          have hLen : (bs.data.toList.drop i).length =
              (0x76 :: 0x04 :: 0x00 :: 0x00 :: 0x00 :: 0x00 :: 0x81 :: c :: 0x69 :: rest').length := by
            rw [pipe_drop_cons bs i h, hEq]
          simp only [List.length_drop, Array.length_toList, List.length_cons] at hLen
          have h9d : i + 9 ≤ bs.data.size := by omega
          have h9 : i + 9 ≤ bs.size := h9d
          have hDrop9 : bs.data.toList.drop i =
              bs.data[i]'(by omega) :: bs.data[i + 1]'(by omega) :: bs.data[i + 2]'(by omega) ::
              bs.data[i + 3]'(by omega) :: bs.data[i + 4]'(by omega) :: bs.data[i + 5]'(by omega) ::
              bs.data[i + 6]'(by omega) :: bs.data[i + 7]'(by omega) :: bs.data[i + 8]'(by omega) ::
              bs.data.toList.drop (i + 9) := by
            rw [pipe_drop_cons bs i (by omega), pipe_drop_cons bs (i + 1) (by omega),
                pipe_drop_cons bs (i + 2) (by omega), pipe_drop_cons bs (i + 3) (by omega),
                pipe_drop_cons bs (i + 4) (by omega), pipe_drop_cons bs (i + 5) (by omega),
                pipe_drop_cons bs (i + 6) (by omega), pipe_drop_cons bs (i + 7) (by omega),
                pipe_drop_cons bs (i + 8) (by omega)]
            rfl
          rw [pipe_drop_cons bs i h] at hDrop9
          rw [hEq] at hDrop9
          injection hDrop9 with he0 hDrop8
          injection hDrop8 with he1 hDrop7
          injection hDrop7 with he2 hDrop6
          injection hDrop6 with he3 hDrop5
          injection hDrop5 with he4 hDrop4
          injection hDrop4 with he5 hDrop3
          injection hDrop3 with he6 hDrop2
          injection hDrop2 with he7 hDrop1
          injection hDrop1 with he8 _
          have hMTrue : patchPinMatchAt bs i = true := by
            unfold patchPinMatchAt
            rw [pipe_byteArray_get!_eq bs i (by omega),
                pipe_byteArray_get!_eq bs (i + 1) (by omega),
                pipe_byteArray_get!_eq bs (i + 2) (by omega),
                pipe_byteArray_get!_eq bs (i + 3) (by omega),
                pipe_byteArray_get!_eq bs (i + 4) (by omega),
                pipe_byteArray_get!_eq bs (i + 5) (by omega),
                pipe_byteArray_get!_eq bs (i + 6) (by omega),
                pipe_byteArray_get!_eq bs (i + 7) (by omega),
                pipe_byteArray_get!_eq bs (i + 8) (by omega)]
            have hC' : c = 0x9c ∨ c = 0xa2 := by
              simpa only [Bool.or_eq_true, beq_iff_eq] using hC
            simp only [Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq, beq_iff_eq]
            exact ⟨⟨⟨⟨⟨⟨⟨⟨⟨h9, he0.symm⟩, he1.symm⟩, he2.symm⟩, he3.symm⟩, he4.symm⟩,
                he5.symm⟩, he6.symm⟩, he7 ▸ hC'⟩, he8.symm⟩
          rw [hMTrue] at hM; cases hM
  · next h =>
    have hGe : bs.data.toList.length ≤ i := by
      rw [Array.length_toList]; exact Nat.le_of_not_lt h
    rw [List.drop_eq_nil_of_le hGe, patchCodePartLenPins.go, List.reverse_reverse]
termination_by bs.size - i

@[csimp] theorem patchCodePartLenPins_eq_fast :
    @patchCodePartLenPins = @patchCodePartLenPins.fast := by
  funext bs delta exact
  apply ByteArray.ext
  apply Array.ext'
  simp only [patchCodePartLenPins, patchCodePartLenPins.fast, List.toList_toArray,
             pipe_byteArray_toList_eq]
  have h := patchCodePartLenPins_goIdx_eq bs
    (UInt8.ofNat ((bs.size + delta) &&& 0xff))
    (UInt8.ofNat (((bs.size + delta) >>> 8) &&& 0xff))
    (UInt8.ofNat (((bs.size + delta) >>> 16) &&& 0xff))
    (UInt8.ofNat (((bs.size + delta) >>> 24) &&& 0xff))
    0 (ByteArray.emptyWithCapacity bs.size)
  have hEmp : (ByteArray.emptyWithCapacity bs.size).data.toList = [] := rfl
  rw [hEmp, List.reverse_nil, List.drop_zero] at h
  exact h.symm

/-- Copy-to-top at depth `d`. Mirrors `Tracker.pick` / TS `bringToTop(_, false)`. -/
def copyAtDepth : Nat → StackOp
  | 0 => .dup
  | 1 => .over
  | n + 2 => .pickStruct (n + 2)

/-- W3 / BoolBamboozle: 9-byte ABI domain pin `{empty, 0x01}` on one
boolean witness. Net stack 0. Mirrors `emitBooleanParamGate`. -/
def booleanParamGateOps (depth : Nat) : List StackOp :=
  copyAtDepth depth ::
    [ .dup
    , .push (.bigint 0), .opcode "OP_EQUAL"
    , .swap
    , .push (.bigint 1), .opcode "OP_EQUAL"
    , .opcode "OP_BOOLOR"
    , .opcode "OP_VERIFY" ]

/-- #180 / #213: declared byte width of a fixed-width param type, or
`none`. Mirrors `fixedWidthBytes` (05-stack-lower.ts) and runar-ir-schema's
`STATE_FIELD_WIDTHS`. -/
def fixedWidthBytes? : ANFType → Option Nat
  | .pubKey    => some 33
  | .addr      => some 20
  | .ripemd160 => some 20
  | .sha256    => some 32
  | .point     => some 64
  | .p256Point => some 64
  | .p384Point => some 96
  | _          => none

/-- #180 / #213: width pin on one fixed-width witness. Net stack 0.
Mirrors `emitFixedWidthParamGate`:
`<copy> OP_SIZE <w> OP_NUMEQUALVERIFY OP_DROP`. -/
def widthParamGateOps (depth w : Nat) : List StackOp :=
  copyAtDepth depth ::
    [ .opcode "OP_SIZE"
    , .push (.bigint (Int.ofNat w))
    , .opcode "OP_NUMEQUALVERIFY"
    , .drop ]

mutual

/-- Every binding reachable from `bs`, nested `if` arms and loop bodies
included, outer binding before its nested ones. -/
def flattenBindings : List ANFBinding → List ANFBinding
  | [] => []
  | (.mk n v l) :: rest => (.mk n v l) :: (flattenValue v ++ flattenBindings rest)

def flattenValue : ANFValue → List ANFBinding
  | .ifVal _ thn els _ => flattenBindings thn ++ flattenBindings els
  | .loop _ body _ _ _ => flattenBindings body
  | _ => []

end

/-- Name of the last binding of a body, if any. -/
def lastBindingName (bs : List ANFBinding) : List String :=
  (bs.getLast?.map (·.name)).toList

mutual

/-- Value tails of every `if` arm and loop body nested in `bs`. -/
def nestedValueTails : List ANFBinding → List String
  | [] => []
  | (.mk _ v _) :: rest => nestedValueTailsOf v ++ nestedValueTails rest

def nestedValueTailsOf : ANFValue → List String
  | .ifVal _ thn els _ =>
      lastBindingName thn ++ nestedValueTails thn ++
        lastBindingName els ++ nestedValueTails els
  | .loop _ body _ _ _ => lastBindingName body ++ nestedValueTails body
  | _ => []

end

/-- Names of the bindings whose value leaves its body unreferenced: the last
binding of the body (a helper's return value) and of every nested `if` arm
and loop body (an arm's value). Such a temp counts as an "other use" (fail
closed). Mirrors `collectValueTails` in 05-stack-lower.ts. -/
def collectValueTails (bs : List ANFBinding) : List String :=
  lastBindingName bs ++ nestedValueTails bs

/-- The temps a value reads DIRECTLY (nested arms are visited as their own
bindings by `flattenBindings`). Mirrors `directRefs` in 05-stack-lower.ts. -/
def directRefs : ANFValue → List String
  | .loadConst (.refAlias n) => [n]
  | .binOp _ l r _           => [l, r]
  | .unaryOp _ operand _     => [operand]
  | .call _ args             => args
  | .methodCall obj _ args   => obj :: args
  | .ifVal cond _ _ _        => [cond]
  | .assert ref              => [ref]
  | .updateProp _ ref        => [ref]
  | .checkPreimage pre _ _   => [pre]
  | .deserializeState pre    => [pre]
  | .arrayLiteral elems      => elems
  | .addRawOutput sat scr    => [sat, scr]
  | .addDataOutput sat scr   => [sat, scr]
  | .addOutput sat vals pre  => (sat :: vals) ++ [pre]
  | _                        => []

/-- D13: built-ins that consume a PubKey's bytes without copying them
anywhere (signature check, or a fixed-width digest). -/
def pubKeyVerifyFuncs : List String := ["checkSig", "checkMultiSig", "hash160"]

mutual

/-- Does the temp `name`, defined in a method whose flattened body is
`body`, only ever reach `pubKeyVerifyFuncs` — directly, through an
`@ref:` alias, an array literal, or a private helper's parameter — and is it
not in `tails` (an arm's or a helper's value)? `fuel`
bounds the (acyclic) chain; running out answers `false`, i.e. gate. -/
def onlyVerifiedTemp (privs : List ANFMethod) (body : List ANFBinding)
    (tails : List String) : Nat → String → Bool
  | 0, _ => false
  | fuel + 1, name =>
      !tails.contains name &&
      body.all fun b =>
        let v := b.value
        if !(directRefs v).contains name then true
        else match v with
          | .call f _ => pubKeyVerifyFuncs.contains f
          | .loadConst (.refAlias _) => onlyVerifiedTemp privs body tails fuel b.name
          | .arrayLiteral _ => onlyVerifiedTemp privs body tails fuel b.name
          | .methodCall obj m args =>
              obj != name &&
              (match privs.find? (fun pm => pm.name == m) with
               | none => false
               | some pm =>
                   (List.range args.length).all fun i =>
                     if args[i]? == some name then
                       match pm.params[i]? with
                       | none => false
                       | some p => onlyVerifiedParam privs pm fuel p.name
                     else true)
          | _ => false

/-- Every `load_param pname` in `m`'s body satisfies `onlyVerifiedTemp`. -/
def onlyVerifiedParam (privs : List ANFMethod) (m : ANFMethod) :
    Nat → String → Bool
  | 0, _ => false
  | fuel + 1, pname =>
      let body := flattenBindings m.body
      let tails := collectValueTails m.body
      body.all fun b =>
        match b.value with
        | .loadParam n => n != pname || onlyVerifiedTemp privs body tails fuel b.name
        | _ => true

end

/-- D13 / #180 / #213: does public method `m`'s param `p` get a width gate?
Every fixed-width type does, except a PubKey whose value only reaches
checkSig / checkMultiSig / hash160 (so P2PKH keeps its standard template).
Mirrors `paramNeedsWidthGate` in 05-stack-lower.ts. -/
def paramWidthGate? (p : ANFProgram) (m : ANFMethod) (param : ANFParam) :
    Option Nat :=
  match fixedWidthBytes? param.type with
  | none => none
  | some w =>
      if param.type == .pubKey then
        let privs := p.methods.filter (fun pm => !pm.isPublic && pm.name != "constructor")
        let fuel := (p.methods.map (fun pm => (flattenBindings pm.body).length)).foldl (· + ·) 0 + 2
        if onlyVerifiedParam privs m fuel param.name then none else some w
      else some w

/-- Entry gates in declaration order: W3's boolean domain pin, or the
#180/#213 width pin. Depth of param `i` of `n` is `n-1-i` (last param is
TOS); `_codePart` sits under the user params, so user depths are
unchanged. -/
def paramGatesForMethod (p : ANFProgram) (m : ANFMethod) : List StackOp :=
  if !m.isPublic then []
  else
    let n := m.params.length
    (List.range n).foldl (init := ([] : List StackOp)) fun acc i =>
      match m.params[i]? with
      | some param =>
          if param.type == .bool then
            acc ++ booleanParamGateOps (n - 1 - i)
          else match paramWidthGate? p m param with
            | some w => acc ++ widthParamGateOps (n - 1 - i) w
            | none => acc
      | none => acc

def applyParamGates (p : ANFProgram) (stack : StackProgram) :
    StackProgram :=
  { stack with methods := stack.methods.map (fun sm =>
      match p.methods.find? (fun m => m.name == sm.name) with
      | none => sm
      | some m => { sm with ops := paramGatesForMethod p m ++ sm.ops }) }

/-- TS threads `scriptLevelCodeSeparator` through every method so a
checkPreimage-only sibling of an `addOutput` method does not emit its
own `OP_CODESEPARATOR`. Applied after `lower` (whose Agrees proofs
keep the per-method shape) and before peephole/emit. The entry
parameter gates (W3 boolean, #180/#213 width) are prepended on the same
path. -/
def hoistStack (p : ANFProgram) : StackProgram :=
  let lowered := applyParamGates p (Lower.lower p)
  peepholeProgram
    { lowered with methods := Lower.applyHoistedCodeSeparator lowered.methods }

def compileWithR010Prologue (p : ANFProgram) : ByteArray :=
  let stack := hoistStack p
  let (exact, delta) := pinCodePartLength stack p.properties
  let bytes := Emit.appendBA (r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
  patchCodePartLenPins bytes delta exact

/-- Hex-encoded form, matching the `expected-script.hex` format. -/
def compileHex (p : ANFProgram) : String :=
  Emit.bytesToHex (compileWithR010Prologue p)

/-! ## Fail-closed compiler entrypoint -/

/-- Errors surfaced by `compileSafe`.

The legacy `compile` path is intentionally total because older golden
tests and proof scaffolding use `ANFProgram → ByteArray`. `compileSafe`
is the proof-facing and CI-facing entrypoint: it rejects sentinel
`OP_RUNAR_*` opcodes and opcodes unknown to the emitter before any bytes
are produced. `compileSafeWithCodeSepPatches` uses the same validation
gate, then emits the slot-aware deployment shape that patches
`pushCodesepIndex` from actual emitted `OP_CODESEPARATOR` byte offsets. -/
inductive CompileError where
  | runarSentinelOpcode (methodName : String) (opcode : String)
  | unknownOpcode (methodName : String) (opcode : String)
  | codeSepPatchError (error : Emit.CodeSepPatchError)
  deriving Repr, BEq, DecidableEq

mutual

def validateStackOp (methodName : String) : StackOp → Except CompileError Unit
  | .push _ => .ok ()
  | .dup => .ok ()
  | .swap => .ok ()
  | .roll _ => .ok ()
  | .pick _ => .ok ()
  | .pickStruct _ => .ok ()
  | .drop => .ok ()
  | .nip => .ok ()
  | .over => .ok ()
  | .rot => .ok ()
  | .tuck => .ok ()
  | .placeholder _ _ => .ok ()
  | .pushCodesepIndex => .ok ()
  -- A14 follow-up: `rawBytes` is always accepted — the bytes are
  -- spliced verbatim by the emitter. Sentinel-opcode rejection only
  -- applies to named opcodes, not to raw byte payloads.
  | .rawBytes _ => .ok ()
  | .opcode name =>
      if name.startsWith "OP_RUNAR_" then
        .error (.runarSentinelOpcode methodName name)
      else
        match opcodeByName? name with
        | some _ => .ok ()
        | none => .error (.unknownOpcode methodName name)
  | .ifOp thn els => do
      validateStackOps methodName thn
      match els with
      | none => .ok ()
      | some ops => validateStackOps methodName ops

def validateStackOps (methodName : String) : List StackOp → Except CompileError Unit
  | [] => .ok ()
  | op :: rest => do
      validateStackOp methodName op
      validateStackOps methodName rest

end

/-- Tail-recursive stack-safe runtime twin of `validateStackOps`: handles
500K-op SLH-DSA method bodies without overflowing the default 8 MB C stack. -/
private def validateStackOpFlat (methodName : String) : StackOp → Except CompileError Unit
  | .opcode name =>
      if name.startsWith "OP_RUNAR_" then
        .error (.runarSentinelOpcode methodName name)
      else
        match opcodeByName? name with
        | some _ => .ok ()
        | none => .error (.unknownOpcode methodName name)
  | _ => .ok ()

def validateStackOps.fast (methodName : String) :
    List StackOp → Except CompileError Unit
  | [] => .ok ()
  | .ifOp thn els :: rest =>
      match validateStackOps.fast methodName thn with
      | .error e => .error e
      | .ok () =>
          match els with
          | none => validateStackOps.fast methodName rest
          | some eops =>
              match validateStackOps.fast methodName eops with
              | .error e => .error e
              | .ok () => validateStackOps.fast methodName rest
  | op :: rest =>
      match validateStackOpFlat methodName op with
      | .error e => .error e
      | .ok () => validateStackOps.fast methodName rest

private theorem validateStackOpFlat_eq (methodName : String) (op : StackOp)
    (hNoIf : ∀ thn els, op ≠ .ifOp thn els) :
    validateStackOpFlat methodName op = validateStackOp methodName op := by
  cases op with
  | ifOp thn els => exact absurd rfl (hNoIf thn els)
  | opcode name => simp [validateStackOpFlat, validateStackOp]
  | push _ | dup | swap | nip | over | rot | tuck | drop | roll _ | pick _
  | pickStruct _ | placeholder _ _ | pushCodesepIndex | rawBytes _ =>
      simp [validateStackOpFlat, validateStackOp]

private theorem validateStackOps_fast_eq (methodName : String) (ops : List StackOp) :
    validateStackOps.fast methodName ops = validateStackOps methodName ops := by
  fun_induction validateStackOps.fast methodName ops with
  | case1 => rw [validateStackOps]
  | case2 thn els rest e hThn ihThn =>
      rw [validateStackOps]; unfold validateStackOp
      simp only [Bind.bind, Except.bind, ← ihThn, hThn]
  | case3 thn rest hThn ihThn ihRest =>
      rw [validateStackOps]; unfold validateStackOp
      simp only [Bind.bind, Except.bind, ← ihThn, hThn, ihRest]
  | case4 thn rest hThn eops e hEls ihThn ihEls =>
      rw [validateStackOps]; unfold validateStackOp
      simp only [Bind.bind, Except.bind, ← ihThn, hThn, ← ihEls, hEls]
  | case5 thn rest hThn eops hEls ihThn ihEls ihRest =>
      rw [validateStackOps]; unfold validateStackOp
      simp only [Bind.bind, Except.bind, ← ihThn, hThn, ← ihEls, hEls, ihRest]
  | case6 op rest hNotIf e hOp =>
      rw [validateStackOps]
      have hFlat := validateStackOpFlat_eq methodName op (fun t el h => hNotIf t el (by rw [h]))
      simp only [Bind.bind, Except.bind, ← hFlat, hOp]
  | case7 op rest hNotIf hOp ihRest =>
      rw [validateStackOps]
      have hFlat := validateStackOpFlat_eq methodName op (fun t el h => hNotIf t el (by rw [h]))
      simp only [Bind.bind, Except.bind, ← hFlat, hOp, ihRest]

@[csimp] theorem validateStackOps_eq_fast : @validateStackOps = @validateStackOps.fast := by
  funext methodName ops
  exact (validateStackOps_fast_eq methodName ops).symm

def validateStackMethod (m : StackMethod) : Except CompileError Unit :=
  validateStackOps m.name m.ops

def validateStackProgram (p : StackProgram) : Except CompileError Unit := do
  for m in p.methods do
    validateStackMethod m

/-- Fail-closed ANF → bytes pipeline.

This is the entrypoint future formal-soundness theorems and CI gates
should use. It preserves the existing lowering/peephole/emit pipeline but
rejects any sentinel or unknown opcode before `Emit.emitFast`, avoiding
the legacy emitter's empty-byte fallback for unknown opcode names. -/
def compileSafe (p : ANFProgram) : Except CompileError ByteArray := do
  let stack := peepholeProgram (Lower.lower p)
  validateStackProgram stack
  .ok (Emit.emitFast stack)

/--
Fail-closed ANF → slot-aware bytes pipeline.

This is the deployment/proof-facing companion to `compileSafe`: it
shares the exact lowering, peephole, and validation path, then calls
`Emit.emitWithCodeSepPatches` so constructor slots and deterministic
`pushCodesepIndex` patches are computed from the final emitted byte
layout. Branch-ambiguous code-separator joins are rejected.
-/
def compileSafeWithCodeSepPatches
    (p : ANFProgram) : Except CompileError Emit.EmitResult := do
  let stack := peepholeProgram (Lower.lower p)
  validateStackProgram stack
  match Emit.emitWithCodeSepPatches stack with
  | .ok r => .ok r
  | .error e => .error (.codeSepPatchError e)

def compileHexSafe (p : ANFProgram) : Except CompileError String := do
  -- Single-pass fail-closed compile: run `Lower.lower` ONCE, validate on the
  -- unstripped lowered+peepholed stack, and reuse the peepholed stack when
  -- param-gates are all empty and no method triggers hoisted codeSeparator.
  let lowered := Lower.lower p
  let stackUnstripped := peepholeProgram lowered
  validateStackProgram stackUnstripped
  let hasGates := p.methods.any fun m => !(paramGatesForMethod p m).isEmpty
  let hasHoist := lowered.methods.any (·.needsCodeSeparator)
  let stack :=
    if !hasGates && !hasHoist then
      stackUnstripped
    else
      let gated := applyParamGates p lowered
      peepholeProgram
        { gated with methods := Lower.applyHoistedCodeSeparator gated.methods }
  let (exact, delta) := pinCodePartLength stack p.properties
  let bytes := Emit.appendBA (r010CodeSeparatorPrologue stack) (Emit.emitFast stack)
  .ok (Emit.bytesToHex (patchCodePartLenPins bytes delta exact))

/-- Wave 94 (F1): Collect all `verify_code_part_len` 4-byte length field offsets (`i + 2`)
matching `patchPinMatchAt` in `bs` (when `exact = false`, these are the exact deploy-time
`codePartLenSlots` that every SDK patches). -/
def findCodePartLenPinOffsets (bs : ByteArray) : List Nat := Id.run do
  let mut out : List Nat := []
  let mut i : Nat := 0
  while i < bs.size do
    if patchPinMatchAt bs i then
      out := out ++ [i + 2]
      i := i + 9
    else
      i := i + 1
  return out

/-- Wave 94 (F1): Slot-aware full-wrapper compiler matching `compileHexSafe` byte-for-byte
(including param gates, hoisted `OP_CODESEPARATOR`, R-010 prologue, and `pinCodePartLength`),
returning the exact emitted template bytes plus the IR-derived `constructorSlots`,
`codeSepIndexSlots`, and deploy-time `codePartLenSlots` offsets. -/
structure CompileHexSafeSlotsResult where
  bytes : ByteArray
  constructorSlots : List Emit.ConstructorSlot
  codeSepIndexSlots : List Emit.CodeSepIndexSlot
  codePartLenSlots : List Nat
  /-- Wave 105 (F2): Compile-time baked `_codePart` length pins `(byteOffset, expectedCodePartLen)`
  when `exact = true` (empty when `exact = false`, where `codePartLenSlots` carries deploy-time
  patch offsets). Used by `--verify-deployed` to reject incompatible inscriptions that lengthen
  the code part past a baked pin. -/
  bakedCodePartLenPins : List (Nat × Nat) := []
  deriving BEq, DecidableEq, Inhabited

def compileHexSafeWithSlots (p : ANFProgram) : Except CompileError CompileHexSafeSlotsResult := do
  let lowered := Lower.lower p
  let stackUnstripped := peepholeProgram lowered
  validateStackProgram stackUnstripped
  let hasGates := p.methods.any fun m => !(paramGatesForMethod p m).isEmpty
  let hasHoist := lowered.methods.any (·.needsCodeSeparator)
  let stack :=
    if !hasGates && !hasHoist then
      stackUnstripped
    else
      let gated := applyParamGates p lowered
      peepholeProgram
        { gated with methods := Lower.applyHoistedCodeSeparator gated.methods }
  let er ← match Emit.emitWithCodeSepPatches stack with
    | .ok r => .ok r
    | .error e => .error (.codeSepPatchError e)
  let prologue := r010CodeSeparatorPrologue stack
  let pLen := prologue.size
  let (exact, delta) := pinCodePartLength stack p.properties
  let rawBytes := Emit.appendBA prologue er.bytes
  let allPinOffsets := findCodePartLenPinOffsets rawBytes
  let pinSlots := if exact then [] else allPinOffsets
  let bakedPins := if exact then allPinOffsets.map (fun off => (off, rawBytes.size + delta)) else []
  let finalBytes := patchCodePartLenPins rawBytes delta exact
  let ctorSlots := er.constructorSlots.map fun s =>
    { s with offset := s.offset + pLen }
  let csSlots := er.codeSepIndexSlots.map fun s =>
    { s with offset := s.offset + pLen, codeSeparatorOffset := s.codeSeparatorOffset + pLen }
  .ok {
    bytes := finalBytes
    constructorSlots := ctorSlots
    codeSepIndexSlots := csSlots
    codePartLenSlots := pinSlots
    bakedCodePartLenPins := bakedPins
  }

def compileHexSafeWithCodeSepPatches (p : ANFProgram) :
    Except CompileError String :=
  match compileSafeWithCodeSepPatches p with
  | .ok r => .ok (Emit.bytesToHex r.bytes)
  | .error e => .error e

private def isRunarSentinelFixtureError : Except CompileError Unit → Bool
  | .error (.runarSentinelOpcode "m" "OP_RUNAR_UNSUPPORTED") => true
  | _ => false

private def isUnknownOpcodeFixtureError : Except CompileError Unit → Bool
  | .error (.unknownOpcode "m" "OP_NOT_A_REAL_OPCODE") => true
  | _ => false

#guard isRunarSentinelFixtureError
  (validateStackOp "m" (.opcode "OP_RUNAR_UNSUPPORTED"))

#guard isUnknownOpcodeFixtureError
  (validateStackOp "m" (.opcode "OP_NOT_A_REAL_OPCODE"))

/-- N-457: hex of one method body after the EXECUTED peephole chain
(`peepholeProgram`, the one `hoistStack` / `compileSafe` /
`compileHexSafe` run) and `Emit.emitFast`. -/
private def peepholeEmitHexForGuard (ops : List StackOp) : String :=
  Emit.bytesToHex (Emit.emitFast (peepholeProgram
    { contractName := "T", methods := [{ name := "m", ops := ops }] }))

/- N-457: the executed peephole pass fuses `[OP_CHECKMULTISIG, OP_VERIFY]`
into `OP_CHECKMULTISIGVERIFY` (0xaf), as `peephole.ts` and all seven
compiler tiers do. The op list is the tail of the `multisig-verify-fused`
conformance fixture (`assert(checkMultiSig(..)); return x > 0`), whose
golden ends `…53af00a0`; before the fix Lean emitted `…53ae6900a0`.
Proves: the rule is wired into the pass `compileHexSafe` executes, and a
bare `OP_CHECKMULTISIG` with no `OP_VERIFY` after it is left alone.
Does not prove: soundness (that is `checkMultiSigVerifyFuse_pass_sound`,
now composed into `passAllInner15_sound`), nor byte equality on any
whole fixture (that is `pipelineGolden`). -/
#guard peepholeEmitHexForGuard
  [.opcode "OP_CHECKMULTISIG", .opcode "OP_VERIFY",
   .push (.bigint 0), .opcode "OP_GREATERTHAN"] == "af00a0"

#guard peepholeEmitHexForGuard [.opcode "OP_CHECKMULTISIG"] == "ae"


end Pipeline
end RunarVerification
