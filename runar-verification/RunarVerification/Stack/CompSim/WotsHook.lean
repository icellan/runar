import RunarVerification.Stack.CompSim.ControlFlow
import RunarVerification.Stack.CompSim.PeepholeIf
import RunarVerification.Stack.CompSim.EmitParseExt
import RunarVerification.Stack.WotsPlusCompile
import RunarVerification.Stack.WotsPlusEndToEnd
import RunarVerification.Pipeline.Defs
import RunarVerification.Pipeline.Foundation
import RunarVerification.Pipeline.ConsumeArithUpdate
import RunarVerification.ANF.WF

/-!
# Compositional Axiom-Free `verifyWOTSPlus` Crypto Hook (`CompSim.WotsHook`)

Connects arbitrary Wave 1b single-public-method contracts whose body runs any
`ControlFlow`-verifiable prefix followed by a terminal
`w = verifyWOTSPlus(msg, sig, pubkey); assert(w)` (including
`conformance/tests/post-quantum-wots-plus` and any custom WOTS+ wallet) to the
full production compiler (`Pipeline.compileSafe`) in **O(1)** proof and runtime
complexity — never unfolding the 30,258 opcodes of `WotsPlus.wotsPlusBodyOps`
and reusing `WotsPlusProof`, `WotsPlusEndToEnd`, and `WotsPlusCompile`
verbatim with zero edits to those files.

## Architecture (4 O(1) Compositional Layers)
1. **Metadata invariance (`wotsPlusBodyOps_scriptAccepts_eq_anyMeta`):**
   Proves structurally on `WotsPlus.wotsPlusBodyOps` that `outputs`, `props`,
   and `preimage` are untouched, lifting `WotsPlusProof.wotsPlusBodyOps_scriptAccepts_eq`
   to arbitrary `StackState` metadata.
2. **Peephole split (`peepholeMethodOps_append_wotsPlusBodyOpsTail`):**
   Because `wotsPlusBodyOpsTail` starts with `.opcode "OP_SIZE"` (which never
   matches any peephole rule) and satisfies `WotsPeepholeSafe`, all 4 production
   peephole passes satisfy
   `Pipeline.peepholeMethodOps (pre ++ wotsPlusBodyOpsTail) = Pipeline.peepholeMethodOps pre ++ wotsPlusBodyOpsTail`
   unconditionally for EVERY `pre : List StackOp`.
3. **Emit/Parse split (`runParsedBytes_emitOpsFast_append_wotsPlusBodyOpsTail`):**
   Uses `EmitParseExt.parseScript_emitOpsFast_append_of_compEmittableExt` on the
   small prefix `preFinal` together with `WotsPlusEndToEnd.parseScript_emitOpsFast_wotsPlusBodyOpsTail`
   and `WotsPlusEndToEnd.oe_wotsPlusBodyOpsTail` on the 30,257-op tail.
4. **Lowering + Decidable Gate (`compSimWotsTailVerifiedB`, `compileSafe_compSim_wotsTail_acceptAgrees`):**
   Zero `sorry`, zero `native_decide`, zero codegen axioms; takes only the
   explicit FIPS 180-4 digest-length hypothesis `hSha32 : ∀ b, (sha256 b).size = 32`.
-/

namespace RunarVerification.Stack
namespace CompSim

open Lower (StackMap)

open RunarVerification.ANF
open RunarVerification.ANF.Eval (Value EvalError EvalResult)
open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps stepNonIf scriptAccepts acceptAgrees)
open RunarVerification.Stack.Peephole
open RunarVerification.Stack.WotsPlus
open RunarVerification.Stack.WotsPlusProof
open RunarVerification.Stack.WotsPlusEndToEnd
open RunarVerification.Stack.WotsPlusCompile
open RunarVerification.Script

/-! ## Section 1: Metadata Invariance for `WotsPlus.wotsPlusBodyOps` -/

private def setMeta (s base : StackState) : StackState :=
  { s with outputs := base.outputs, props := base.props, preimage := base.preimage }

private def WotsMetaIndep (ops : List StackOp) : Prop :=
  ∀ s base : StackState,
    runOps ops (setMeta s base) = (runOps ops s).map (setMeta · base)

private theorem wotsMetaIndep_nil : WotsMetaIndep [] := by
  intro s base; rw [Stack.Eval.runOps.eq_1, Stack.Eval.runOps.eq_1]; rfl

private theorem wotsMetaIndep_append {xs ys : List StackOp}
    (hx : WotsMetaIndep xs) (hy : WotsMetaIndep ys) :
    WotsMetaIndep (xs ++ ys) := by
  intro s base
  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hx s base]
  cases h : runOps xs s with
  | error e => rfl
  | ok s1 => exact hy s1 base

private theorem wotsMetaIndep_flatMap {α : Type} (xs : List α) (f : α → List StackOp)
    (hf : ∀ x ∈ xs, WotsMetaIndep (f x)) : WotsMetaIndep (xs.flatMap f) := by
  induction xs with
  | nil => exact wotsMetaIndep_nil
  | cons x rest ih =>
      simp only [List.flatMap_cons]
      exact wotsMetaIndep_append (hf x (by simp)) (ih fun y hy => hf y (by simp [hy]))

private theorem wotsMetaIndep_ifNone {thn : List StackOp} (h : WotsMetaIndep thn) :
    WotsMetaIndep [.ifOp thn none] := by
  intro s base
  rw [Stack.Eval.runOps.eq_2, Stack.Eval.runOps.eq_2]
  cases s with
  | mk stk alt outs prs pre =>
      cases stk with
      | nil => rfl
      | cons v vs =>
          dsimp only [setMeta, StackState.pop?]
          cases Stack.Eval.asBool? v with
          | none => rfl
          | some b =>
              cases b with
              | false => simp only [Stack.Eval.runOps.eq_1]; rfl
              | true =>
                  dsimp only
                  have h' := h { stack := vs, altstack := alt, outputs := outs, props := prs, preimage := pre } base
                  simp only [setMeta] at h'
                  rw [h']
                  cases runOps thn { stack := vs, altstack := alt, outputs := outs, props := prs, preimage := pre } with
                  | error e => rfl
                  | ok s1 => simp only [Except.map, Stack.Eval.runOps.eq_1]

private theorem wotsMetaIndep_nonIf (op : StackOp)
    (hNotIf : ∀ t e, op ≠ .ifOp t e)
    (hStep : ∀ s base, stepNonIf op (setMeta s base) = Except.map (setMeta · base) (stepNonIf op s)) :
    WotsMetaIndep [op] := by
  intro s base
  rw [Stack.Eval.runOps_cons_nonIf_eq op [] (setMeta s base) hNotIf,
      Stack.Eval.runOps_cons_nonIf_eq op [] s hNotIf, hStep s base]
  cases stepNonIf op s with
  | error e => rfl
  | ok s' => simp only [Except.map, Stack.Eval.runOps.eq_1]

private theorem wotsMetaIndep_push (pv : PushVal) : WotsMetaIndep [.push pv] :=
  wotsMetaIndep_nonIf (.push pv) (by intro _ _ h; cases h) (fun s base => by cases pv <;> rfl)

private theorem wotsMetaIndep_rot : WotsMetaIndep [.rot] :=
  wotsMetaIndep_nonIf .rot (by intro _ _ h; cases h) (fun s base => by
    cases s with | mk stk alt outs prs pre =>
      cases stk with | nil => rfl | cons a r1 => cases r1 with | nil => rfl | cons b r2 => cases r2 <;> rfl)

private theorem wotsMetaIndep_swap : WotsMetaIndep [.swap] :=
  wotsMetaIndep_nonIf .swap (by intro _ _ h; cases h) (fun s base => by
    cases s with | mk stk alt outs prs pre =>
      cases stk with | nil => rfl | cons a r1 => cases r1 <;> rfl)

private theorem wotsMetaIndep_drop : WotsMetaIndep [.drop] :=
  wotsMetaIndep_nonIf .drop (by intro _ _ h; cases h) (fun s base => by
    cases s with | mk stk alt outs prs pre => cases stk <;> rfl)

private theorem liftIntBin_meta (f : Int → Int → Value) (s base : StackState) :
    Stack.Eval.liftIntBin (setMeta s base) f = Except.map (setMeta · base) (Stack.Eval.liftIntBin s f) := by
  cases s with | mk stk alt outs prs pre =>
    unfold Stack.Eval.liftIntBin
    cases stk with | nil => rfl | cons b r1 => cases r1 with | nil => rfl | cons a r2 =>
      simp only [Stack.Eval.popN, setMeta, StackState.pop?]
      cases Stack.Eval.asInt? a <;> cases Stack.Eval.asInt? b <;> rfl

private theorem liftIntBinNum_meta (f : Int → Int → Value) (s base : StackState) :
    Stack.Eval.liftIntBinNum (setMeta s base) f = Except.map (setMeta · base) (Stack.Eval.liftIntBinNum s f) := by
  cases s with | mk stk alt outs prs pre =>
    unfold Stack.Eval.liftIntBinNum
    cases stk with | nil => rfl | cons b r1 => cases r1 with | nil => rfl | cons a r2 =>
      simp only [Stack.Eval.popN, setMeta, StackState.pop?]
      cases Stack.Eval.asNum? a <;> cases Stack.Eval.asNum? b <;> rfl

private theorem liftBytesBin_meta (f : ByteArray → ByteArray → Value) (s base : StackState) :
    Stack.Eval.liftBytesBin (setMeta s base) f = Except.map (setMeta · base) (Stack.Eval.liftBytesBin s f) := by
  cases s with | mk stk alt outs prs pre =>
    unfold Stack.Eval.liftBytesBin
    cases stk with | nil => rfl | cons b r1 => cases r1 with | nil => rfl | cons a r2 =>
      simp only [Stack.Eval.popN, setMeta, StackState.pop?]
      cases Stack.Eval.asBytesNum? a <;> cases Stack.Eval.asBytesNum? b <;> rfl

private theorem liftBytesNumBinChecked_meta (f : ByteArray → ByteArray → EvalResult Value) (s base : StackState) :
    Stack.Eval.liftBytesNumBinChecked (setMeta s base) f = Except.map (setMeta · base) (Stack.Eval.liftBytesNumBinChecked s f) := by
  cases s with | mk stk alt outs prs pre =>
    unfold Stack.Eval.liftBytesNumBinChecked
    cases stk with | nil => rfl | cons b r1 => cases r1 with | nil => rfl | cons a r2 =>
      simp only [Stack.Eval.popN, setMeta, StackState.pop?]
      cases Stack.Eval.asBytesNum? a with
      | none => rfl
      | some ab =>
          cases Stack.Eval.asBytesNum? b with
          | none => rfl
          | some bb => cases hF : f ab bb <;> simp [hF, StackState.push, Except.map]

private theorem liftBytesUnary_meta (f : ByteArray → Value) (s base : StackState) :
    Stack.Eval.liftBytesUnary (setMeta s base) f = Except.map (setMeta · base) (Stack.Eval.liftBytesUnary s f) := by
  cases s with | mk stk alt outs prs pre =>
    unfold Stack.Eval.liftBytesUnary
    cases stk with | nil => rfl | cons v vs =>
      simp only [setMeta, StackState.pop?]
      cases Stack.Eval.asBytes? v <;> rfl

private theorem wotsMetaIndep_opcode (code : String)
    (hStep : ∀ s base, Stack.Eval.runOpcode code (setMeta s base) =
      Except.map (setMeta · base) (Stack.Eval.runOpcode code s)) :
    WotsMetaIndep [.opcode code] :=
  wotsMetaIndep_nonIf (.opcode code) (by intro _ _ h; cases h) hStep

private theorem wotsMeta_op_size : WotsMetaIndep [op "OP_SIZE"] :=
  wotsMetaIndep_opcode "OP_SIZE" (fun s base => by
    cases s with | mk stk alt outs prs pre =>
      cases stk with | nil => rfl | cons v vs =>
        change (match Stack.Eval.asBytesNum? v with | some bs => _ | none => _) =
               Except.map _ (match Stack.Eval.asBytesNum? v with | some bs => _ | none => _)
        cases Stack.Eval.asBytesNum? v <;> rfl)

private theorem wotsMeta_op_equalverify : WotsMetaIndep [op "OP_EQUALVERIFY"] :=
  wotsMetaIndep_opcode "OP_EQUALVERIFY" (fun s base => by
    cases s with | mk stk alt outs prs pre =>
      cases stk with | nil => rfl | cons b r1 => cases r1 with | nil => rfl | cons a r2 =>
        let eq : Bool :=
          match Stack.Eval.asBytes? a, Stack.Eval.asBytes? b with
          | some ab, some bb => decide (ab.toList = bb.toList)
          | _, _ =>
              match Stack.Eval.asInt? a, Stack.Eval.asInt? b with
              | some ai, some bi => decide (ai = bi)
              | _, _ =>
                  match Stack.Eval.asInt? a, Stack.Eval.asBytes? b with
                  | some ai, some bb => decide ((Stack.encodeMinimalLE ai).toList = bb.toList)
                  | _, _ =>
                      match Stack.Eval.asBytes? a, Stack.Eval.asInt? b with
                      | some ab, some bi => decide (ab.toList = (Stack.encodeMinimalLE bi).toList)
                      | _, _ => false
        change (if eq then Except.ok ({ stack := r2, altstack := alt, outputs := base.outputs, props := base.props, preimage := base.preimage } : StackState) else Except.error EvalError.assertFailed) =
               Except.map _ (if eq then Except.ok ({ stack := r2, altstack := alt, outputs := outs, props := prs, preimage := pre } : StackState) else Except.error EvalError.assertFailed)
        cases eq <;> rfl)

private theorem wotsMeta_op_equal : WotsMetaIndep [op "OP_EQUAL"] :=
  wotsMetaIndep_opcode "OP_EQUAL" (fun s base => by
    cases s with | mk stk alt outs prs pre =>
      cases stk with | nil => rfl | cons b r1 => cases r1 <;> rfl)

private theorem wotsMeta_op_rot : WotsMetaIndep [op "OP_ROT"] :=
  wotsMetaIndep_opcode "OP_ROT" (fun s base => by
    cases s with | mk stk alt outs prs pre =>
      cases stk with | nil => rfl | cons a r1 => cases r1 with | nil => rfl | cons b r2 => cases r2 <;> rfl)

private theorem wotsMeta_op_over : WotsMetaIndep [op "OP_OVER"] :=
  wotsMetaIndep_opcode "OP_OVER" (fun s base => by
    cases s with | mk stk alt outs prs pre =>
      cases stk with | nil => rfl | cons a r1 => cases r1 <;> rfl)

private theorem wotsMeta_op_dup : WotsMetaIndep [op "OP_DUP"] :=
  wotsMetaIndep_opcode "OP_DUP" (fun s base => by
    cases s with | mk stk alt outs prs pre => cases stk <;> rfl)

private theorem wotsMeta_op_nip : WotsMetaIndep [op "OP_NIP"] :=
  wotsMetaIndep_opcode "OP_NIP" (fun s base => by
    cases s with | mk stk alt outs prs pre =>
      cases stk with | nil => rfl | cons a r1 => cases r1 <;> rfl)

private theorem wotsMeta_op_2drop : WotsMetaIndep [op "OP_2DROP"] :=
  wotsMetaIndep_opcode "OP_2DROP" (fun s base => by
    cases s with | mk stk alt outs prs pre =>
      cases stk with | nil => rfl | cons a r1 => cases r1 <;> rfl)

private theorem wotsMeta_op_2swap : WotsMetaIndep [op "OP_2SWAP"] :=
  wotsMetaIndep_opcode "OP_2SWAP" (fun s base => by
    cases s with | mk stk alt outs prs pre =>
      cases stk with | nil => rfl | cons a r1 => cases r1 with | nil => rfl | cons b r2 =>
        cases r2 with | nil => rfl | cons c r3 => cases r3 <;> rfl)

private theorem wotsMeta_op_toalt : WotsMetaIndep [op "OP_TOALTSTACK"] :=
  wotsMetaIndep_opcode "OP_TOALTSTACK" (fun s base => by
    cases s with | mk stk alt outs prs pre => cases stk <;> rfl)

private theorem wotsMeta_op_fromalt : WotsMetaIndep [op "OP_FROMALTSTACK"] :=
  wotsMetaIndep_opcode "OP_FROMALTSTACK" (fun s base => by
    cases s with | mk stk alt outs prs pre => cases alt <;> rfl)

private theorem wotsMeta_op_0 : WotsMetaIndep [op "OP_0"] :=
  wotsMetaIndep_opcode "OP_0" (fun _ _ => rfl)

private theorem wotsMeta_op_not : WotsMetaIndep [op "OP_NOT"] :=
  wotsMetaIndep_opcode "OP_NOT" (fun s base => by
    cases s with | mk stk alt outs prs pre =>
      cases stk with | nil => rfl | cons v vs =>
        change (match Stack.Eval.asBool? v with | some b => _ | none => _) =
               Except.map _ (match Stack.Eval.asBool? v with | some b => _ | none => _)
        cases Stack.Eval.asBool? v <;> rfl)

private theorem wotsMeta_op_split : WotsMetaIndep [op "OP_SPLIT"] :=
  wotsMetaIndep_opcode "OP_SPLIT" (fun s base => by
    cases s with | mk stk alt outs prs pre =>
      cases stk with | nil => rfl | cons iv r1 => cases r1 with | nil => rfl | cons bv r2 =>
        change (match Stack.Eval.asBytesNum? bv, Stack.Eval.asNonNegativeNatNum? iv with | some bs, some i => _ | _, _ => _) =
               Except.map _ (match Stack.Eval.asBytesNum? bv, Stack.Eval.asNonNegativeNatNum? iv with | some bs, some i => _ | _, _ => _)
        cases Stack.Eval.asBytesNum? bv with
        | none => rfl
        | some bs =>
            cases Stack.Eval.asNonNegativeNatNum? iv with
            | none => rfl
            | some i => by_cases h : i > bs.size <;> simp [h, StackState.push, setMeta, Except.map])

private theorem wotsMeta_op_num2bin : WotsMetaIndep [op "OP_NUM2BIN"] :=
  wotsMetaIndep_opcode "OP_NUM2BIN" (fun s base => by
    cases s with | mk stk alt outs prs pre =>
      cases stk with | nil => rfl | cons sv r1 => cases r1 with | nil => rfl | cons nv r2 =>
        change (match Stack.Eval.asNum? nv, Stack.Eval.asNum? sv with | some n, some target => _ | _, _ => _) =
               Except.map _ (match Stack.Eval.asNum? nv, Stack.Eval.asNum? sv with | some n, some target => _ | _, _ => _)
        cases Stack.Eval.asNum? nv with
        | none => rfl
        | some n =>
            cases Stack.Eval.asNum? sv with
            | none => rfl
            | some target =>
                by_cases hNeg : target < 0
                · simp [hNeg, Except.map]
                · simp only [hNeg, ↓reduceIte]
                  cases Stack.num2binEncode? n target.toNat <;> simp [StackState.push, setMeta, Except.map])

private theorem wotsMeta_op_bin2num : WotsMetaIndep [op "OP_BIN2NUM"] :=
  wotsMetaIndep_opcode "OP_BIN2NUM" (fun s base => by
    cases s with | mk stk alt outs prs pre =>
      cases stk with | nil => rfl | cons v vs =>
        change (match Stack.Eval.asBytes? v with | some bs => _ | none => match v with | .vBigint i => _ | _ => _) =
               Except.map _ (match Stack.Eval.asBytes? v with | some bs => _ | none => match v with | .vBigint i => _ | _ => _)
        cases Stack.Eval.asBytes? v with
        | some bs => rfl
        | none => cases v <;> rfl)

private theorem wotsMeta_op_roll : WotsMetaIndep [op "OP_ROLL"] :=
  wotsMetaIndep_opcode "OP_ROLL" (fun s base => by
    cases s with | mk stk alt outs prs pre =>
      cases stk with | nil => rfl | cons dv vs =>
        change (match Stack.Eval.asNonNegativeNat? dv with | some d => _ | none => _) =
               Except.map _ (match Stack.Eval.asNonNegativeNat? dv with | some d => _ | none => _)
        cases Stack.Eval.asNonNegativeNat? dv with
        | none => rfl
        | some d =>
            unfold Stack.Eval.applyRoll
            by_cases h : d ≥ vs.length <;> simp [h, StackState.push, setMeta, Except.map])

private theorem wotsMeta_op_pick : WotsMetaIndep [op "OP_PICK"] :=
  wotsMetaIndep_opcode "OP_PICK" (fun s base => by
    cases s with | mk stk alt outs prs pre =>
      cases stk with | nil => rfl | cons dv vs =>
        change (match Stack.Eval.asNonNegativeNat? dv with | some d => _ | none => _) =
               Except.map _ (match Stack.Eval.asNonNegativeNat? dv with | some d => _ | none => _)
        cases Stack.Eval.asNonNegativeNat? dv with
        | none => rfl
        | some d =>
            unfold Stack.Eval.applyPick
            by_cases h : d ≥ vs.length <;> simp [h, StackState.push, setMeta, Except.map])

private theorem wotsMeta_op_cat : WotsMetaIndep [op "OP_CAT"] :=
  wotsMetaIndep_opcode "OP_CAT" (fun s base => liftBytesBin_meta (fun a b => .vBytes (a ++ b)) s base)

private theorem wotsMeta_op_xor : WotsMetaIndep [op "OP_XOR"] :=
  wotsMetaIndep_opcode "OP_XOR" (fun s base => liftBytesNumBinChecked_meta (Stack.Eval.bitwiseBytes "OP_XOR" (· ^^^ ·)) s base)

private theorem wotsMeta_op_sha256 : WotsMetaIndep [op "OP_SHA256"] :=
  wotsMetaIndep_opcode "OP_SHA256" (fun s base => liftBytesUnary_meta (fun b => .vBytes (ANF.Eval.Crypto.sha256 b)) s base)

private theorem wotsMeta_op_add : WotsMetaIndep [op "OP_ADD"] :=
  wotsMetaIndep_opcode "OP_ADD" (fun s base => liftIntBinNum_meta (fun a b => .vBigint (a + b)) s base)

private theorem wotsMeta_op_sub : WotsMetaIndep [op "OP_SUB"] :=
  wotsMetaIndep_opcode "OP_SUB" (fun s base => liftIntBinNum_meta (fun a b => .vBigint (a - b)) s base)

private theorem wotsMeta_op_div : WotsMetaIndep [op "OP_DIV"] :=
  wotsMetaIndep_opcode "OP_DIV" (fun s base => by
    cases s with | mk stk alt outs prs pre =>
      cases stk with | nil => rfl | cons b r1 => cases r1 with | nil => rfl | cons a r2 =>
        change (match Stack.Eval.asNum? a, Stack.Eval.asNum? b with | some ai, some bi => _ | _, _ => _) =
               Except.map _ (match Stack.Eval.asNum? a, Stack.Eval.asNum? b with | some ai, some bi => _ | _, _ => _)
        cases Stack.Eval.asNum? a with | none => rfl | some ai =>
          cases Stack.Eval.asNum? b with | none => rfl | some bi =>
            by_cases h : bi == 0 <;> simp [h, StackState.push, setMeta, Except.map])

private theorem wotsMeta_op_mod : WotsMetaIndep [op "OP_MOD"] :=
  wotsMetaIndep_opcode "OP_MOD" (fun s base => by
    cases s with | mk stk alt outs prs pre =>
      cases stk with | nil => rfl | cons b r1 => cases r1 with | nil => rfl | cons a r2 =>
        change (match Stack.Eval.asNum? a, Stack.Eval.asNum? b with | some ai, some bi => _ | _, _ => _) =
               Except.map _ (match Stack.Eval.asNum? a, Stack.Eval.asNum? b with | some ai, some bi => _ | _, _ => _)
        cases Stack.Eval.asNum? a with | none => rfl | some ai =>
          cases Stack.Eval.asNum? b with | none => rfl | some bi =>
            by_cases h : bi == 0 <;> simp [h, StackState.push, setMeta, Except.map])

private theorem wotsMeta_op_lte : WotsMetaIndep [op "OP_LESSTHANOREQUAL"] :=
  wotsMetaIndep_opcode "OP_LESSTHANOREQUAL" (fun s base => liftIntBinNum_meta (fun a b => .vBool (decide (a ≤ b))) s base)

private theorem wotsMeta_cons {a : StackOp} {xs : List StackOp}
    (ha : WotsMetaIndep [a]) (hxs : WotsMetaIndep xs) : WotsMetaIndep (a :: xs) :=
  wotsMetaIndep_append ha hxs

private theorem wotsMeta_chainStep (step : Nat) : WotsMetaIndep (WotsPlus.chainStep step) := by
  unfold WotsPlus.chainStep
  refine wotsMetaIndep_append (wotsMetaIndep_append ?_ ?_) ?_
  · exact wotsMeta_cons (wotsMetaIndep_push _) (wotsMeta_cons wotsMeta_op_pick wotsMetaIndep_nil)
  · split
    · exact wotsMeta_cons wotsMeta_op_not wotsMetaIndep_nil
    · exact wotsMeta_cons (wotsMetaIndep_push _) (wotsMeta_cons wotsMeta_op_lte wotsMetaIndep_nil)
  · apply wotsMetaIndep_ifNone
    exact wotsMeta_cons wotsMeta_op_over <| wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_cat <|
      wotsMeta_cons wotsMeta_op_dup <| wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_cat <|
      wotsMeta_cons wotsMeta_op_sha256 <| wotsMeta_cons wotsMetaIndep_swap <| wotsMeta_cons (wotsMetaIndep_push _) <|
      wotsMeta_cons wotsMeta_op_cat <| wotsMeta_cons wotsMeta_op_sha256 <| wotsMeta_cons wotsMeta_op_rot <|
      wotsMeta_cons wotsMeta_op_xor <| wotsMeta_cons wotsMeta_op_cat <| wotsMeta_cons (wotsMetaIndep_push _) <|
      wotsMeta_cons wotsMeta_op_pick <| wotsMeta_cons wotsMetaIndep_swap <| wotsMeta_cons wotsMeta_op_cat <|
      wotsMeta_cons wotsMeta_op_sha256 wotsMetaIndep_nil

private theorem wotsMeta_chain (idx : Nat) : WotsMetaIndep (WotsPlus.chain idx) := by
  unfold WotsPlus.chain
  refine wotsMetaIndep_append (wotsMetaIndep_append ?_ (wotsMetaIndep_flatMap _ _ fun s _ => wotsMeta_chainStep s)) ?_
  · exact wotsMeta_cons wotsMeta_op_dup <| wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMetaIndep_swap <|
      wotsMeta_cons wotsMeta_op_sub <| wotsMeta_cons wotsMeta_op_toalt <| wotsMeta_cons wotsMetaIndep_swap <|
      wotsMeta_cons wotsMeta_op_toalt <| wotsMeta_cons wotsMetaIndep_swap <| wotsMeta_cons wotsMeta_op_toalt <|
      wotsMeta_cons wotsMetaIndep_swap <| wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_split <|
      wotsMeta_cons wotsMeta_op_toalt <| wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_pick <|
      wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_cat <| wotsMeta_cons wotsMetaIndep_swap wotsMetaIndep_nil
  · exact wotsMeta_cons wotsMeta_op_nip <| wotsMeta_cons wotsMeta_op_nip <| wotsMeta_cons wotsMeta_op_fromalt <|
      wotsMeta_cons wotsMeta_op_fromalt <| wotsMeta_cons wotsMeta_op_fromalt <| wotsMeta_cons wotsMeta_op_fromalt <|
      wotsMeta_cons wotsMeta_op_rot <| wotsMeta_cons wotsMeta_op_add <| wotsMeta_cons wotsMetaIndep_swap <|
      wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_roll <| wotsMeta_cons wotsMeta_op_cat wotsMetaIndep_nil

private theorem wotsMeta_ltreeNode (h idx : Nat) : WotsMetaIndep (WotsPlus.ltreeNode h idx) := by
  unfold WotsPlus.ltreeNode
  exact wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_split <| wotsMeta_cons wotsMeta_op_toalt <|
    wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_pick <| wotsMeta_cons (wotsMetaIndep_push _) <|
    wotsMeta_cons wotsMeta_op_cat <| wotsMeta_cons wotsMeta_op_dup <| wotsMeta_cons (wotsMetaIndep_push _) <|
    wotsMeta_cons wotsMeta_op_cat <| wotsMeta_cons wotsMeta_op_sha256 <| wotsMeta_cons wotsMetaIndep_swap <|
    wotsMeta_cons wotsMeta_op_dup <| wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_cat <|
    wotsMeta_cons wotsMeta_op_sha256 <| wotsMeta_cons wotsMetaIndep_swap <| wotsMeta_cons (wotsMetaIndep_push _) <|
    wotsMeta_cons wotsMeta_op_cat <| wotsMeta_cons wotsMeta_op_sha256 <| wotsMeta_cons wotsMeta_op_toalt <|
    wotsMeta_cons wotsMeta_op_cat <| wotsMeta_cons wotsMeta_op_xor <| wotsMeta_cons wotsMeta_op_fromalt <|
    wotsMeta_cons wotsMetaIndep_swap <| wotsMeta_cons wotsMeta_op_cat <| wotsMeta_cons (wotsMetaIndep_push _) <|
    wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_num2bin <| wotsMeta_cons (wotsMetaIndep_push _) <|
    wotsMeta_cons wotsMeta_op_cat <| wotsMeta_cons wotsMetaIndep_swap <| wotsMeta_cons wotsMeta_op_cat <|
    wotsMeta_cons wotsMeta_op_sha256 <| wotsMeta_cons wotsMeta_op_cat <| wotsMeta_cons wotsMeta_op_fromalt wotsMetaIndep_nil

private theorem wotsMeta_ltreeLevel (h len : Nat) : WotsMetaIndep (WotsPlus.ltreeLevel h len) := by
  unfold WotsPlus.ltreeLevel
  refine wotsMetaIndep_append (wotsMetaIndep_append (wotsMetaIndep_flatMap _ _ fun i _ => wotsMeta_ltreeNode h i) ?_) ?_
  · split
    · exact wotsMeta_cons wotsMeta_op_cat wotsMetaIndep_nil
    · exact wotsMeta_cons wotsMetaIndep_drop wotsMetaIndep_nil
  · exact wotsMeta_cons wotsMeta_op_0 (wotsMeta_cons wotsMetaIndep_swap wotsMetaIndep_nil)

private theorem wotsMeta_ltree : WotsMetaIndep WotsPlus.ltree := by
  have hGo : ∀ fuel h len, WotsMetaIndep (WotsPlus.ltree.go h len fuel) := by
    intro fuel
    induction fuel with
    | zero => intro _ _; exact wotsMetaIndep_nil
    | succ f ih =>
        intro h len
        unfold WotsPlus.ltree.go
        split
        · exact wotsMetaIndep_nil
        · exact wotsMetaIndep_append (wotsMeta_ltreeLevel h len) (ih _ _)
  exact hGo 8 0 WotsPlus.LEN

private theorem wotsMeta_msgByte (b : Nat) : WotsMetaIndep (WotsPlus.msgByte b) := by
  unfold WotsPlus.msgByte
  refine wotsMetaIndep_append (wotsMetaIndep_append (wotsMetaIndep_append (wotsMetaIndep_append
    (wotsMetaIndep_append (wotsMetaIndep_append ?_ ?_) ?_) (wotsMeta_chain _)) ?_) (wotsMeta_chain _)) ?_
  · split
    · exact wotsMetaIndep_nil
    · exact wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_split <| wotsMeta_cons wotsMetaIndep_swap wotsMetaIndep_nil
  · exact wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_num2bin <|
      wotsMeta_cons wotsMeta_op_cat <| wotsMeta_cons wotsMeta_op_bin2num <| wotsMeta_cons wotsMeta_op_dup <|
      wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_div <| wotsMeta_cons wotsMetaIndep_swap <|
      wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_mod wotsMetaIndep_nil
  · split
    · exact wotsMeta_cons wotsMeta_op_toalt wotsMetaIndep_nil
    · exact wotsMeta_cons wotsMeta_op_toalt <| wotsMeta_cons wotsMetaIndep_swap <| wotsMeta_cons wotsMeta_op_toalt wotsMetaIndep_nil
  · split
    · exact wotsMeta_cons wotsMeta_op_fromalt wotsMetaIndep_nil
    · exact wotsMeta_cons wotsMeta_op_fromalt <| wotsMeta_cons wotsMeta_op_fromalt <| wotsMeta_cons wotsMetaIndep_swap <|
        wotsMeta_cons wotsMeta_op_toalt wotsMetaIndep_nil
  · split
    · exact wotsMetaIndep_nil
    · exact wotsMeta_cons wotsMeta_op_fromalt wotsMetaIndep_nil

private theorem wotsMeta_checksumChain (c : Nat) : WotsMetaIndep (WotsPlus.checksumChain c) := by
  unfold WotsPlus.checksumChain
  refine wotsMetaIndep_append (wotsMetaIndep_append ?_ (wotsMeta_chain _)) ?_
  · exact wotsMeta_cons wotsMeta_op_toalt <| wotsMeta_cons (wotsMetaIndep_push _) <|
      wotsMeta_cons wotsMeta_op_fromalt <| wotsMeta_cons wotsMeta_op_fromalt wotsMetaIndep_nil
  · exact wotsMeta_cons wotsMetaIndep_swap <| wotsMeta_cons wotsMetaIndep_drop wotsMetaIndep_nil

private theorem wotsMeta_wotsPlusBodyOps : WotsMetaIndep WotsPlus.wotsPlusBodyOps := by
  unfold WotsPlus.wotsPlusBodyOps
  refine wotsMetaIndep_append (wotsMetaIndep_append (wotsMetaIndep_append (wotsMetaIndep_append
    (wotsMetaIndep_append (wotsMetaIndep_append ?_ (wotsMetaIndep_flatMap _ _ fun b _ => wotsMeta_msgByte b)) ?_)
    (wotsMetaIndep_flatMap _ _ fun c _ => wotsMeta_checksumChain c)) ?_) wotsMeta_ltree) ?_
  · exact wotsMeta_cons wotsMetaIndep_rot <| wotsMeta_cons wotsMeta_op_size <| wotsMeta_cons (wotsMetaIndep_push _) <|
      wotsMeta_cons wotsMeta_op_equalverify <| wotsMeta_cons wotsMeta_op_rot <| wotsMeta_cons wotsMeta_op_rot <|
      wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_split <| wotsMeta_cons (wotsMetaIndep_push _) <|
      wotsMeta_cons wotsMeta_op_split <| wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_split <|
      wotsMeta_cons wotsMeta_op_toalt <| wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons (wotsMetaIndep_push _) <|
      wotsMeta_cons wotsMeta_op_num2bin <| wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_roll <|
      wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_num2bin <|
      wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_cat <| wotsMeta_cons wotsMetaIndep_swap <|
      wotsMeta_cons wotsMeta_op_cat <| wotsMeta_cons wotsMeta_op_rot <| wotsMeta_cons wotsMeta_op_over <|
      wotsMeta_cons wotsMetaIndep_swap <| wotsMeta_cons wotsMeta_op_cat <| wotsMeta_cons wotsMeta_op_toalt <|
      wotsMeta_cons wotsMeta_op_rot <| wotsMeta_cons wotsMeta_op_cat <| wotsMeta_cons wotsMeta_op_2swap <|
      wotsMeta_cons wotsMeta_op_size <| wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_equalverify <|
      wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_0 <| wotsMeta_cons (wotsMetaIndep_push _) <|
      wotsMeta_cons wotsMeta_op_roll wotsMetaIndep_nil
  · exact wotsMeta_cons wotsMetaIndep_swap <| wotsMeta_cons wotsMeta_op_dup <| wotsMeta_cons (wotsMetaIndep_push _) <|
      wotsMeta_cons wotsMeta_op_mod <| wotsMeta_cons wotsMeta_op_toalt <| wotsMeta_cons wotsMeta_op_dup <|
      wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_div <| wotsMeta_cons (wotsMetaIndep_push _) <|
      wotsMeta_cons wotsMeta_op_mod <| wotsMeta_cons wotsMeta_op_toalt <| wotsMeta_cons (wotsMetaIndep_push _) <|
      wotsMeta_cons wotsMeta_op_div <| wotsMeta_cons (wotsMetaIndep_push _) <| wotsMeta_cons wotsMeta_op_mod <|
      wotsMeta_cons wotsMeta_op_toalt wotsMetaIndep_nil
  · exact wotsMeta_cons wotsMetaIndep_swap <| wotsMeta_cons wotsMetaIndep_drop <| wotsMeta_cons wotsMeta_op_rot <|
      wotsMeta_cons wotsMeta_op_rot <| wotsMeta_cons wotsMeta_op_2drop <| wotsMeta_cons wotsMeta_op_fromalt <|
      wotsMeta_cons wotsMetaIndep_swap <| wotsMeta_cons wotsMeta_op_0 <| wotsMeta_cons wotsMetaIndep_swap wotsMetaIndep_nil
  · exact wotsMeta_cons wotsMeta_op_fromalt <| wotsMeta_cons wotsMeta_op_equal <| wotsMeta_cons wotsMeta_op_nip <|
      wotsMeta_cons wotsMeta_op_nip wotsMetaIndep_nil

/-- Lift `WotsPlusProof.wotsPlusBodyOps_scriptAccepts_eq` to arbitrary `outputs`, `props`, `preimage`. -/
theorem wotsPlusBodyOps_scriptAccepts_eq_anyMeta
    (hSha32 : ∀ b, (ANF.Eval.Crypto.sha256 b).size = 32)
    (msg sig pubkey : ByteArray) (tail alt : List Value)
    (outs : List ANF.Eval.Output) (prs : List (String × Value)) (pre : ByteArray) :
    scriptAccepts
      (runOps WotsPlus.wotsPlusBodyOps
        { stack := .vBytes pubkey :: .vBytes sig :: .vBytes msg :: tail
        , altstack := alt, outputs := outs, props := prs, preimage := pre }) =
      Crypto.WotsPlusSpec.verifyWOTSPlus ANF.Eval.Crypto.sha256 msg sig pubkey := by
  let s0 : StackState := { stack := .vBytes pubkey :: .vBytes sig :: .vBytes msg :: tail, altstack := alt }
  let base : StackState := { stack := [], altstack := [], outputs := outs, props := prs, preimage := pre }
  have hM := wotsMeta_wotsPlusBodyOps s0 base
  change scriptAccepts (runOps WotsPlus.wotsPlusBodyOps (setMeta s0 base)) = _
  rw [hM]
  have hAcc : ∀ r : EvalResult StackState, scriptAccepts (r.map (setMeta · base)) = scriptAccepts r := by
    intro r; cases r <;> rfl
  rw [hAcc]
  exact WotsPlusProof.wotsPlusBodyOps_scriptAccepts_eq hSha32 msg sig pubkey tail alt

/-! ## Section 2: Unconditional O(1) Peephole Split for `pre ++ wotsPlusBodyOpsTail` -/

private theorem wotsSafe_wotsPlusBodyOpsTail : WotsPeepholeSafe wotsPlusBodyOpsTail := by
  have h := WotsPlusCompile.wotsSafe_wotsPlusBodyOps
  rw [wotsPlusBodyOps_eq_rot_cons_tail] at h
  refine ⟨fun x hx => h.allOpsSafe x (List.mem_cons_of_mem _ hx), ?_,
          fun thn els hm => h.ifBranchesSafe thn els (List.mem_cons_of_mem _ hm)⟩
  cases hT : wotsPlusBodyOpsTail with
  | nil => trivial
  | cons a rest =>
      have hadj := h.adjSafe
      rw [hT] at hadj
      exact hadj.2

private theorem wotsPlusBodyOpsTail_head :
    ∃ rest, wotsPlusBodyOpsTail = .opcode "OP_SIZE" :: rest := ⟨_, rfl⟩

-- Generic 2-op / 3-op / 4-op boundary-safe split helpers:
-- Because `wotsPlusBodyOpsTail` begins with `.opcode "OP_SIZE"` (which never appears
-- in any peephole rule) and satisfies `WotsPeepholeSafe`, every `apply*` rule
-- commutes cleanly across `pre ++ wotsPlusBodyOpsTail`.

private theorem applyPairRule_append_size (f : List StackOp → List StackOp)
    (matchPair : StackOp → StackOp → Bool) (out : List StackOp)
    (hNotSize : ∀ a, matchPair a (.opcode "OP_SIZE") = false)
    (hNil : f [] = []) (hSing : ∀ a, f [a] = [a])
    (hCons : ∀ a b ys, f (a :: b :: ys) = if matchPair a b then out ++ f ys else a :: f (b :: ys))
    (pre rest : List StackOp)
    (hId : f (.opcode "OP_SIZE" :: rest) = .opcode "OP_SIZE" :: rest) :
    f (pre ++ .opcode "OP_SIZE" :: rest) = f pre ++ .opcode "OP_SIZE" :: rest := by
  have hAux : ∀ n (xs : List StackOp), xs.length ≤ n →
      f (xs ++ .opcode "OP_SIZE" :: rest) = f xs ++ .opcode "OP_SIZE" :: rest := by
    intro n; induction n with
    | zero => intro xs hLen; cases xs with | nil => simpa [hNil] using hId | cons _ _ => simp at hLen
    | succ k ih =>
        intro xs hLen
        cases xs with
        | nil => simpa [hNil] using hId
        | cons a xs' =>
            cases xs' with
            | nil =>
                simp only [List.singleton_append, hCons, hSing, hNotSize a, Bool.false_eq_true, ↓reduceIte]
                rw [hId]
            | cons b ys =>
                simp only [List.cons_append, hCons]
                by_cases hM : matchPair a b = true
                · simp only [hM, ↓reduceIte, List.append_assoc]
                  rw [ih ys (by simp at hLen; omega)]
                · simp only [hM, ↓reduceIte, List.cons_append]
                  exact congrArg (a :: ·) (by simpa [List.cons_append] using ih (b :: ys) (by simp at hLen ⊢; omega))
  exact hAux pre.length pre (Nat.le_refl _)

private theorem applyDropAfterPush_append_size (pre rest : List StackOp)
    (hId : applyDropAfterPush (.opcode "OP_SIZE" :: rest) = .opcode "OP_SIZE" :: rest) :
    applyDropAfterPush (pre ++ .opcode "OP_SIZE" :: rest) =
      applyDropAfterPush pre ++ .opcode "OP_SIZE" :: rest :=
  applyPairRule_append_size applyDropAfterPush
    (fun a b => match a, b with | .push _, .drop => true | _, _ => false) []
    (fun a => by cases a <;> rfl) rfl (fun a => by cases a <;> rfl)
    (fun a b ys => by cases a <;> cases b <;> simp [applyDropAfterPush]) pre rest hId

private theorem applyDupDrop_append_size (pre rest : List StackOp)
    (hId : applyDupDrop (.opcode "OP_SIZE" :: rest) = .opcode "OP_SIZE" :: rest) :
    applyDupDrop (pre ++ .opcode "OP_SIZE" :: rest) =
      applyDupDrop pre ++ .opcode "OP_SIZE" :: rest :=
  applyPairRule_append_size applyDupDrop
    (fun a b => match a, b with | .dup, .drop => true | _, _ => false) []
    (fun a => by cases a <;> rfl) rfl (fun a => by cases a <;> rfl)
    (fun a b ys => by cases a <;> cases b <;> simp [applyDupDrop]) pre rest hId

private theorem applyDoubleSwap_append_size (pre rest : List StackOp)
    (hId : applyDoubleSwap (.opcode "OP_SIZE" :: rest) = .opcode "OP_SIZE" :: rest) :
    applyDoubleSwap (pre ++ .opcode "OP_SIZE" :: rest) =
      applyDoubleSwap pre ++ .opcode "OP_SIZE" :: rest :=
  applyPairRule_append_size applyDoubleSwap
    (fun a b => match a, b with | .swap, .swap => true | _, _ => false) []
    (fun a => by cases a <;> rfl) rfl (fun a => by cases a <;> rfl)
    (fun a b ys => by cases a <;> cases b <;> simp [applyDoubleSwap]) pre rest hId

private theorem applyDoubleOver_append_size (pre rest : List StackOp)
    (hId : applyDoubleOver (.opcode "OP_SIZE" :: rest) = .opcode "OP_SIZE" :: rest) :
    applyDoubleOver (pre ++ .opcode "OP_SIZE" :: rest) =
      applyDoubleOver pre ++ .opcode "OP_SIZE" :: rest :=
  applyPairRule_append_size applyDoubleOver
    (fun a b => match a, b with | .over, .over => true | _, _ => false) [.opcode "OP_2DUP"]
    (fun a => by cases a <;> rfl) rfl (fun a => by cases a <;> rfl)
    (fun a b ys => by cases a <;> cases b <;> simp [applyDoubleOver]) pre rest hId

private theorem applyDoubleDrop_append_size (pre rest : List StackOp)
    (hId : applyDoubleDrop (.opcode "OP_SIZE" :: rest) = .opcode "OP_SIZE" :: rest) :
    applyDoubleDrop (pre ++ .opcode "OP_SIZE" :: rest) =
      applyDoubleDrop pre ++ .opcode "OP_SIZE" :: rest :=
  applyPairRule_append_size applyDoubleDrop
    (fun a b => match a, b with | .drop, .drop => true | _, _ => false) [.opcode "OP_2DROP"]
    (fun a => by cases a <;> rfl) rfl (fun a => by cases a <;> rfl)
    (fun a b ys => by cases a <;> cases b <;> simp [applyDoubleDrop]) pre rest hId

private theorem applyOpcodePair_append_size (f : List StackOp → List StackOp)
    (c1 c2 : String) (out : List StackOp) (hc2 : c2 ≠ "OP_SIZE")
    (hNil : f [] = [])
    (hCons : ∀ a b ys, f (a :: b :: ys) =
      match a, b with
      | .opcode x1, .opcode x2 => if x1 = c1 ∧ x2 = c2 then out ++ f ys else a :: f (b :: ys)
      | _, _ => a :: f (b :: ys))
    (hSing : ∀ a, f [a] = [a])
    (pre rest : List StackOp)
    (hId : f (.opcode "OP_SIZE" :: rest) = .opcode "OP_SIZE" :: rest) :
    f (pre ++ .opcode "OP_SIZE" :: rest) = f pre ++ .opcode "OP_SIZE" :: rest :=
  applyPairRule_append_size f
    (fun a b => match a, b with | .opcode x1, .opcode x2 => (x1 == c1) && (x2 == c2) | _, _ => false)
    out
    (fun a => by
      cases a with
      | opcode x1 =>
          have hNe : ("OP_SIZE" == c2) = false := beq_false_of_ne hc2.symm
          simp [hNe]
      | _ => rfl)
    hNil hSing
    (fun a b ys => by
      rw [hCons]
      cases a with
      | opcode x1 =>
          cases b with
          | opcode x2 =>
              by_cases hM : x1 = c1 ∧ x2 = c2
              · rcases hM with ⟨rfl, rfl⟩; simp
              · have hF : ((x1 == c1) && (x2 == c2)) = false := by
                  cases h1 : (x1 == c1) <;> cases h2 : (x2 == c2) <;> try rfl
                  exact False.elim (hM ⟨beq_iff_eq.mp h1, beq_iff_eq.mp h2⟩)
                simp [hM, hF]
          | _ => rfl
      | _ => rfl)
    pre rest hId

private theorem applyPushOpcode_append_size (f : List StackOp → List StackOp)
    (code : String) (hCode : code ≠ "OP_SIZE")
    (rew : Int → List StackOp)
    (hNil : f [] = [])
    (hSing : ∀ a, f [a] = [a])
    (hCons : ∀ a b ys, f (a :: b :: ys) =
      match a, b with
      | .push (.bigint i), .opcode c => if c = code then rew i ++ f ys else a :: f (b :: ys)
      | _, _ => a :: f (b :: ys))
    (pre rest : List StackOp)
    (hId : f (.opcode "OP_SIZE" :: rest) = .opcode "OP_SIZE" :: rest) :
    f (pre ++ .opcode "OP_SIZE" :: rest) = f pre ++ .opcode "OP_SIZE" :: rest := by
  have hAux : ∀ n (xs : List StackOp), xs.length ≤ n →
      f (xs ++ .opcode "OP_SIZE" :: rest) = f xs ++ .opcode "OP_SIZE" :: rest := by
    intro n; induction n with
    | zero => intro xs hLen; cases xs with | nil => simpa [hNil] using hId | cons _ _ => simp at hLen
    | succ k ih =>
        intro xs hLen
        cases xs with
        | nil => simpa [hNil] using hId
        | cons a xs' =>
            cases xs' with
            | nil =>
                simp only [List.singleton_append, hCons, hSing]
                cases a with
                | push pv =>
                    cases pv with
                    | bigint i =>
                        have hne : "OP_SIZE" ≠ code := hCode.symm
                        dsimp only; rw [if_neg hne, hId]
                    | bool _ | bytes _ => rw [hId]
                | _ => rw [hId]
            | cons b ys =>
                have hRec := ih (b :: ys) (by simp at hLen ⊢; omega)
                simp only [List.cons_append, hCons]
                cases a with
                | push pv =>
                    cases pv with
                    | bigint i =>
                        cases b with
                        | opcode c =>
                            by_cases hc : c = code
                            · simp only [hc, ↓reduceIte, List.append_assoc]
                              rw [ih ys (by simp at hLen; omega)]
                            · simp only [hc, ↓reduceIte, List.cons_append]
                              exact congrArg (_ :: ·) hRec
                        | _ => simp only [List.cons_append]; exact congrArg (_ :: ·) hRec
                    | bool _ | bytes _ => simp only [List.cons_append]; exact congrArg (_ :: ·) hRec
                | _ => simp only [List.cons_append]; exact congrArg (_ :: ·) hRec
  exact hAux pre.length pre (Nat.le_refl _)

private theorem applyPushIntOpcode_append_size (f : List StackOp → List StackOp)
    (k0 : Int) (code : String) (hCode : code ≠ "OP_SIZE") (out : List StackOp)
    (hNil : f [] = []) (hSing : ∀ a, f [a] = [a])
    (hCons : ∀ a b ys, f (a :: b :: ys) =
      match a, b with
      | .push (.bigint i), .opcode c => if i = k0 ∧ c = code then out ++ f ys else a :: f (b :: ys)
      | _, _ => a :: f (b :: ys))
    (pre rest : List StackOp)
    (hId : f (.opcode "OP_SIZE" :: rest) = .opcode "OP_SIZE" :: rest) :
    f (pre ++ .opcode "OP_SIZE" :: rest) = f pre ++ .opcode "OP_SIZE" :: rest :=
  applyPairRule_append_size f
    (fun a b => match a, b with | .push (.bigint i), .opcode c => (i == k0) && (c == code) | _, _ => false)
    out
    (fun a => by
      cases a with
      | push pv => cases pv with
        | bigint i =>
            have hNe : ("OP_SIZE" == code) = false := beq_false_of_ne hCode.symm
            simp [hNe]
        | _ => rfl
      | _ => rfl)
    hNil hSing
    (fun a b ys => by
      rw [hCons]
      cases a with
      | push pv => cases pv with
        | bigint i => cases b with
          | opcode c =>
              by_cases hM : i = k0 ∧ c = code
              · rcases hM with ⟨rfl, rfl⟩; simp
              · have hF : ((i == k0) && (c == code)) = false := by
                  cases h1 : (i == k0) <;> cases h2 : (c == code) <;> try rfl
                  exact False.elim (hM ⟨beq_iff_eq.mp h1, beq_iff_eq.mp h2⟩)
                simp [hM, hF]
          | _ => rfl
        | _ => rfl
      | _ => rfl)
    pre rest hId

private theorem applyPushPushOp_append_size (f : List StackOp → List StackOp)
    (code : String) (hCode : code ≠ "OP_SIZE") (combine : Int → Int → Int)
    (hNil : f [] = []) (hSing : ∀ a, f [a] = [a]) (hPair : ∀ a b, f [a, b] = [a, b])
    (hCons : ∀ a b c ys, f (a :: b :: c :: ys) =
      match a, b, c with
      | .push (.bigint x), .push (.bigint y), .opcode op =>
          if op = code then .push (.bigint (combine x y)) :: f ys else a :: f (b :: c :: ys)
      | _, _, _ => a :: f (b :: c :: ys))
    (pre rest : List StackOp)
    (hId : f (.opcode "OP_SIZE" :: rest) = .opcode "OP_SIZE" :: rest) :
    f (pre ++ .opcode "OP_SIZE" :: rest) = f pre ++ .opcode "OP_SIZE" :: rest := by
  have hAux : ∀ n (xs : List StackOp), xs.length ≤ n →
      f (xs ++ .opcode "OP_SIZE" :: rest) = f xs ++ .opcode "OP_SIZE" :: rest := by
    intro n; induction n with
    | zero => intro xs hLen; cases xs with | nil => simpa [hNil] using hId | cons _ _ => simp at hLen
    | succ k ih =>
        intro xs hLen
        cases xs with
        | nil => simpa [hNil] using hId
        | cons a xs1 =>
            cases xs1 with
            | nil =>
                cases rest with
                | nil =>
                    have h1 : f [a, .opcode "OP_SIZE"] = [a, .opcode "OP_SIZE"] := hPair a (.opcode "OP_SIZE")
                    simpa [hSing] using h1
                | cons r0 rs =>
                    simp only [List.singleton_append, hCons, hSing]
                    cases a <;> simp [hId]
            | cons b xs2 =>
                cases xs2 with
                | nil =>
                    have hRec := ih [b] (by simp at hLen ⊢; omega)
                    rw [hSing] at hRec
                    simp only [List.cons_append, List.nil_append, hCons, hPair]
                    cases a with
                    | push pa =>
                        cases pa with
                        | bigint x =>
                            cases b with
                            | push pb =>
                                cases pb with
                                | bigint y =>
                                    have hne : "OP_SIZE" ≠ code := hCode.symm
                                    dsimp only; rw [if_neg hne]; exact congrArg (_ :: ·) hRec
                                | bool _ | bytes _ => exact congrArg (_ :: ·) hRec
                            | _ => exact congrArg (_ :: ·) hRec
                        | bool _ | bytes _ => exact congrArg (_ :: ·) hRec
                    | _ => exact congrArg (_ :: ·) hRec
                | cons c ys =>
                    have hRec1 : f (b :: c :: (ys ++ .opcode "OP_SIZE" :: rest)) =
                        f (b :: c :: ys) ++ .opcode "OP_SIZE" :: rest :=
                      ih (b :: c :: ys) (by simp at hLen ⊢; omega)
                    simp only [List.cons_append, hCons]
                    cases a with
                    | push pa =>
                        cases pa with
                        | bigint x =>
                            cases b with
                            | push pb =>
                                cases pb with
                                | bigint y =>
                                    cases c with
                                    | opcode op =>
                                        by_cases hop : op = code
                                        · simp only [hop, ↓reduceIte, List.cons_append]
                                          exact congrArg (_ :: ·) (ih ys (by simp at hLen; omega))
                                        · simp only [hop, ↓reduceIte, List.cons_append]
                                          exact congrArg (_ :: ·) hRec1
                                    | _ => exact congrArg (_ :: ·) hRec1
                                | bool _ | bytes _ => exact congrArg (_ :: ·) hRec1
                            | _ => exact congrArg (_ :: ·) hRec1
                        | bool _ | bytes _ => exact congrArg (_ :: ·) hRec1
                    | _ => exact congrArg (_ :: ·) hRec1
  exact hAux pre.length pre (Nat.le_refl _)

private theorem applyZeroNumEqual_sing (a : StackOp) : applyZeroNumEqual [a] = [a] := by
  cases a with
  | push pv =>
      cases pv with
      | bigint i => by_cases hi : i = 0 <;> simp [applyZeroNumEqual, hi]
      | _ => rfl
  | _ => rfl

private theorem applyZeroNumEqual_step_cons_size (a : StackOp) (rest : List StackOp) :
    applyZeroNumEqual (a :: .opcode "OP_SIZE" :: rest) =
      a :: applyZeroNumEqual (.opcode "OP_SIZE" :: rest) := by
  cases a with
  | push pv =>
      cases pv with
      | bigint i =>
          by_cases hi : i = 0
          · subst hi; cases rest <;> rfl
          · cases rest <;> simp [applyZeroNumEqual, hi]
      | _ => rfl
  | _ => rfl

private theorem applyZeroNumEqual_pair_nonmatch (a b : StackOp) (rest : List StackOp)
    (hNe : ∀ cb, a = .push (.bigint 0) → b = .opcode cb → cb ≠ "OP_NUMEQUAL") :
    applyZeroNumEqual (a :: b :: rest) = a :: applyZeroNumEqual (b :: rest) := by
  cases a with
  | push pv =>
      cases pv with
      | bigint i =>
          by_cases hi : i = 0
          · subst hi
            cases b with
            | opcode cb =>
                have hcb := hNe cb rfl rfl
                cases rest <;> simp [applyZeroNumEqual, hcb]
            | _ => cases rest <;> simp [applyZeroNumEqual]
          · cases rest <;> simp [applyZeroNumEqual, hi]
      | _ => cases rest <;> simp [applyZeroNumEqual]
  | _ => cases rest <;> simp [applyZeroNumEqual]

private theorem applyZeroNumEqual_append_size (pre rest : List StackOp)
    (hId : applyZeroNumEqual (.opcode "OP_SIZE" :: rest) = .opcode "OP_SIZE" :: rest) :
    applyZeroNumEqual (pre ++ .opcode "OP_SIZE" :: rest) =
      applyZeroNumEqual pre ++ .opcode "OP_SIZE" :: rest := by
  have hAux : ∀ n (xs : List StackOp), xs.length ≤ n →
      applyZeroNumEqual (xs ++ .opcode "OP_SIZE" :: rest) =
        applyZeroNumEqual xs ++ .opcode "OP_SIZE" :: rest := by
    intro n; induction n with
    | zero => intro xs hLen; cases xs with | nil => simpa [applyZeroNumEqual] using hId | cons _ _ => simp at hLen
    | succ k ih =>
        intro xs hLen
        cases xs with
        | nil => simpa [applyZeroNumEqual] using hId
        | cons a xs1 =>
            cases xs1 with
            | nil =>
                rw [applyZeroNumEqual_sing, List.singleton_append,
                    applyZeroNumEqual_step_cons_size, hId]
            | cons b xs2 =>
                cases xs2 with
                | nil =>
                    have hRec : applyZeroNumEqual (b :: .opcode "OP_SIZE" :: rest) =
                        b :: .opcode "OP_SIZE" :: rest := by
                      have h1 := ih [b] (by simp at hLen ⊢; omega)
                      simpa [applyZeroNumEqual_sing] using h1
                    have hLHS : ([a, b] ++ .opcode "OP_SIZE" :: rest) = a :: b :: .opcode "OP_SIZE" :: rest := rfl
                    rw [hLHS]
                    by_cases hMatch : a = .push (.bigint 0) ∧ b = .opcode "OP_NUMEQUAL"
                    · rcases hMatch with ⟨rfl, rfl⟩
                      have h1 : applyZeroNumEqual (.push (.bigint 0) :: .opcode "OP_NUMEQUAL" :: .opcode "OP_SIZE" :: rest) =
                          .opcode "OP_NOT" :: applyZeroNumEqual (.opcode "OP_SIZE" :: rest) := rfl
                      have h2 : applyZeroNumEqual [.push (.bigint 0), .opcode "OP_NUMEQUAL"] = [.opcode "OP_NOT"] := rfl
                      rw [h1, h2, hId]; rfl
                    · have hNe : ∀ cb, a = .push (.bigint 0) → b = .opcode cb → cb ≠ "OP_NUMEQUAL" := fun cb ha hb hcb =>
                        hMatch ⟨ha, by rw [hb, hcb]⟩
                      rw [applyZeroNumEqual_pair_nonmatch a b (.opcode "OP_SIZE" :: rest) hNe,
                          applyZeroNumEqual_pair_nonmatch a b [] hNe,
                          applyZeroNumEqual_sing, hRec]; rfl
                | cons c ys =>
                    have hRec1 : applyZeroNumEqual (b :: c :: (ys ++ .opcode "OP_SIZE" :: rest)) =
                        applyZeroNumEqual (b :: c :: ys) ++ .opcode "OP_SIZE" :: rest :=
                      ih (b :: c :: ys) (by simp at hLen ⊢; omega)
                    have hRec2 : applyZeroNumEqual (c :: (ys ++ .opcode "OP_SIZE" :: rest)) =
                        applyZeroNumEqual (c :: ys) ++ .opcode "OP_SIZE" :: rest :=
                      ih (c :: ys) (by simp at hLen ⊢; omega)
                    have hRec3 : applyZeroNumEqual (ys ++ .opcode "OP_SIZE" :: rest) =
                        applyZeroNumEqual ys ++ .opcode "OP_SIZE" :: rest :=
                      ih ys (by simp at hLen ⊢; omega)
                    let isZero : StackOp → Bool | .push (.bigint 0) => true | _ => false
                    let isOp (s : String) : StackOp → Bool | .opcode x => x == s | _ => false
                    have hStep3 : ∀ t, applyZeroNumEqual (a :: b :: c :: t) =
                        if isZero a && isOp "OP_NUMEQUAL" b && isOp "OP_VERIFY" c then
                          .push (.bigint 0) :: .opcode "OP_NUMEQUAL" :: .opcode "OP_VERIFY" :: applyZeroNumEqual t
                        else if isZero a && isOp "OP_NUMEQUAL" b then
                          .opcode "OP_NOT" :: applyZeroNumEqual (c :: t)
                        else a :: applyZeroNumEqual (b :: c :: t) := by
                      intro t
                      cases a with
                      | push pv =>
                          cases pv with
                          | bigint i =>
                              by_cases hi : i = 0
                              · subst hi
                                cases b with
                                | opcode cb =>
                                    by_cases hcb : cb = "OP_NUMEQUAL"
                                    · subst hcb
                                      cases c with
                                      | opcode cc =>
                                          by_cases hcc : cc = "OP_VERIFY"
                                          · subst hcc; rfl
                                          · simp [applyZeroNumEqual, isZero, isOp, hcc]
                                      | _ => simp [applyZeroNumEqual, isZero, isOp]
                                    · simp [applyZeroNumEqual, isZero, isOp, hcb]
                                | _ => simp [applyZeroNumEqual, isZero, isOp]
                              · simp [applyZeroNumEqual, isZero, isOp, hi]
                          | _ => simp [applyZeroNumEqual, isZero, isOp]
                      | _ => simp [applyZeroNumEqual, isZero, isOp]
                    simp only [List.cons_append]
                    rw [hStep3, hStep3]
                    split
                    · simp only [List.cons_append]; exact congrArg (.push (.bigint 0) :: .opcode "OP_NUMEQUAL" :: .opcode "OP_VERIFY" :: ·) hRec3
                    · split
                      · simp only [List.cons_append]; exact congrArg (.opcode "OP_NOT" :: ·) hRec2
                      · simp only [List.cons_append]; exact congrArg (a :: ·) hRec1
  exact hAux pre.length pre (Nat.le_refl _)

private theorem applyChain4_append_size (f : List StackOp → List StackOp)
    (code : String) (hCode : code ≠ "OP_SIZE")
    (hNil : f [] = []) (hSing : ∀ a, f [a] = [a])
    (hPair : ∀ a b, f [a, b] = [a, b]) (hTri : ∀ a b c, f [a, b, c] = [a, b, c])
    (hCons : ∀ a b c d ys, f (a :: b :: c :: d :: ys) =
      match a, b, c, d with
      | .push (.bigint x), .opcode c1, .push (.bigint y), .opcode c2 =>
          if c1 = code ∧ c2 = code then .push (.bigint (x + y)) :: .opcode code :: f ys
          else a :: f (b :: c :: d :: ys)
      | _, _, _, _ => a :: f (b :: c :: d :: ys))
    (pre rest : List StackOp)
    (hId : f (.opcode "OP_SIZE" :: rest) = .opcode "OP_SIZE" :: rest) :
    f (pre ++ .opcode "OP_SIZE" :: rest) = f pre ++ .opcode "OP_SIZE" :: rest := by
  have hAux : ∀ n (xs : List StackOp), xs.length ≤ n →
      f (xs ++ .opcode "OP_SIZE" :: rest) = f xs ++ .opcode "OP_SIZE" :: rest := by
    intro n; induction n with
    | zero => intro xs hLen; cases xs with | nil => simpa [hNil] using hId | cons _ _ => simp at hLen
    | succ k ih =>
        intro xs hLen
        cases xs with
        | nil => simpa [hNil] using hId
        | cons a xs1 =>
            cases xs1 with
            | nil =>
                cases rest with
                | nil => simpa [hSing] using hPair a (.opcode "OP_SIZE")
                | cons r0 rs1 =>
                    cases rs1 with
                    | nil => simpa [hSing] using hTri a (.opcode "OP_SIZE") r0
                    | cons r1 rs2 =>
                        simp only [List.singleton_append, hCons, hSing]
                        cases a with
                        | push pa =>
                            cases pa with
                            | bigint x =>
                                cases r0 with
                                | push pr => cases pr with
                                  | bigint y => cases r1 with
                                    | opcode c2 =>
                                        have hF : ¬("OP_SIZE" = code ∧ c2 = code) := fun h => hCode h.1.symm
                                        dsimp only; rw [if_neg hF, hId]
                                    | _ => rw [hId]
                                  | _ => rw [hId]
                                | _ => rw [hId]
                            | _ => rw [hId]
                        | _ => rw [hId]
            | cons b xs2 =>
                cases xs2 with
                | nil =>
                    cases rest with
                    | nil => simpa [hPair] using hTri a b (.opcode "OP_SIZE")
                    | cons r0 rs1 =>
                        have hRec : f (b :: .opcode "OP_SIZE" :: r0 :: rs1) = b :: .opcode "OP_SIZE" :: r0 :: rs1 := by
                          simpa [hSing] using ih [b] (by simp at hLen ⊢; omega)
                        simp only [List.cons_append, List.nil_append, hCons, hPair]
                        cases a with
                        | push pa => cases pa with
                          | bigint x => cases b with
                            | opcode c1 => exact congrArg (_ :: ·) hRec
                            | _ => exact congrArg (_ :: ·) hRec
                          | _ => exact congrArg (_ :: ·) hRec
                        | _ => exact congrArg (_ :: ·) hRec
                | cons c xs3 =>
                    cases xs3 with
                    | nil =>
                        have hRec : f (b :: c :: .opcode "OP_SIZE" :: rest) = b :: c :: .opcode "OP_SIZE" :: rest := by
                          simpa [hPair] using ih [b, c] (by simp at hLen ⊢; omega)
                        simp only [List.cons_append, List.nil_append, hCons, hTri]
                        cases a with
                        | push pa =>
                            cases pa with
                            | bigint x =>
                                cases b with
                                | opcode c1 =>
                                    cases c with
                                    | push pc =>
                                        cases pc with
                                        | bigint y =>
                                            have hF : ¬(c1 = code ∧ "OP_SIZE" = code) := fun h => hCode h.2.symm
                                            dsimp only; rw [if_neg hF]; exact congrArg (_ :: ·) hRec
                                        | _ => exact congrArg (_ :: ·) hRec
                                    | _ => exact congrArg (_ :: ·) hRec
                                | _ => exact congrArg (_ :: ·) hRec
                            | _ => exact congrArg (_ :: ·) hRec
                        | _ => exact congrArg (_ :: ·) hRec
                    | cons d ys =>
                        have hRec1 : f (b :: c :: d :: (ys ++ .opcode "OP_SIZE" :: rest)) =
                            f (b :: c :: d :: ys) ++ .opcode "OP_SIZE" :: rest :=
                          ih (b :: c :: d :: ys) (by simp at hLen ⊢; omega)
                        simp only [List.cons_append, hCons]
                        cases a with
                        | push pa =>
                            cases pa with
                            | bigint x =>
                                cases b with
                                | opcode c1 =>
                                    cases c with
                                    | push pc =>
                                        cases pc with
                                        | bigint y =>
                                            cases d with
                                            | opcode c2 =>
                                                by_cases hm : c1 = code ∧ c2 = code
                                                · simp only [hm, ↓reduceIte, List.cons_append]
                                                  exact congrArg (.push (.bigint (x + y)) :: .opcode code :: ·) (ih ys (by simp at hLen; omega))
                                                · simp only [hm, ↓reduceIte, List.cons_append]
                                                  exact congrArg (_ :: ·) hRec1
                                            | _ => exact congrArg (_ :: ·) hRec1
                                        | _ => exact congrArg (_ :: ·) hRec1
                                    | _ => exact congrArg (_ :: ·) hRec1
                                | _ => exact congrArg (_ :: ·) hRec1
                            | _ => exact congrArg (_ :: ·) hRec1
                        | _ => exact congrArg (_ :: ·) hRec1
  exact hAux pre.length pre (Nat.le_refl _)

private theorem applyRot3Elim_sing (a : StackOp) : applyRot3Elim [a] = [a] := by
  cases a <;> rfl

private theorem applyRot3Elim_pair (a b : StackOp) : applyRot3Elim [a, b] = [a, b] := by
  cases a with | rot => cases b <;> rfl | _ => simp [applyRot3Elim, applyRot3Elim_sing]

private theorem applyRot3Elim_step3 (a b c : StackOp) (t : List StackOp) :
    applyRot3Elim (a :: b :: c :: t) =
      match a, b, c with
      | .rot, .rot, .rot => applyRot3Elim t
      | _, _, _ => a :: applyRot3Elim (b :: c :: t) := by
  cases a with
  | rot => cases b with | rot => cases c <;> rfl | _ => rfl
  | _ => rfl

private theorem applyRot3Elim_append_size (pre rest : List StackOp)
    (hId : applyRot3Elim (.opcode "OP_SIZE" :: rest) = .opcode "OP_SIZE" :: rest) :
    applyRot3Elim (pre ++ .opcode "OP_SIZE" :: rest) =
      applyRot3Elim pre ++ .opcode "OP_SIZE" :: rest := by
  have hAux : ∀ n (xs : List StackOp), xs.length ≤ n →
      applyRot3Elim (xs ++ .opcode "OP_SIZE" :: rest) =
        applyRot3Elim xs ++ .opcode "OP_SIZE" :: rest := by
    intro n; induction n with
    | zero => intro xs hLen; cases xs with | nil => simpa [applyRot3Elim] using hId | cons _ _ => simp at hLen
    | succ k ih =>
        intro xs hLen
        cases xs with
        | nil => simpa [applyRot3Elim] using hId
        | cons a xs1 =>
            cases xs1 with
            | nil =>
                rw [applyRot3Elim_sing, List.singleton_append]
                have hStep : applyRot3Elim (a :: .opcode "OP_SIZE" :: rest) =
                    a :: applyRot3Elim (.opcode "OP_SIZE" :: rest) := by
                  cases a with | rot => cases rest <;> rfl | _ => rfl
                rw [hStep, hId]
            | cons b xs2 =>
                cases xs2 with
                | nil =>
                    have hRec : applyRot3Elim (b :: .opcode "OP_SIZE" :: rest) = b :: .opcode "OP_SIZE" :: rest := by
                      simpa [applyRot3Elim_sing] using ih [b] (by simp at hLen ⊢; omega)
                    rw [applyRot3Elim_pair, List.cons_append, List.cons_append, List.nil_append,
                        applyRot3Elim_step3]
                    cases a with
                    | rot => cases b with
                      | rot => exact congrArg (.rot :: ·) hRec
                      | _ => exact congrArg (.rot :: ·) hRec
                    | _ => exact congrArg (_ :: ·) hRec
                | cons c ys =>
                    have hRec1 : applyRot3Elim (b :: c :: (ys ++ .opcode "OP_SIZE" :: rest)) =
                        applyRot3Elim (b :: c :: ys) ++ .opcode "OP_SIZE" :: rest :=
                      ih (b :: c :: ys) (by simp at hLen ⊢; omega)
                    simp only [List.cons_append]
                    rw [applyRot3Elim_step3, applyRot3Elim_step3]
                    cases a with
                    | rot => cases b with
                      | rot => cases c with
                        | rot => exact ih ys (by simp at hLen; omega)
                        | _ => exact congrArg (.rot :: ·) hRec1
                      | _ => exact congrArg (.rot :: ·) hRec1
                    | _ => exact congrArg (_ :: ·) hRec1
  exact hAux pre.length pre (Nat.le_refl _)

private theorem applyRollPickFold_append (xs ys : List StackOp) :
    applyRollPickFold (xs ++ ys) = applyRollPickFold xs ++ applyRollPickFold ys := by
  induction xs with
  | nil => rfl
  | cons a rest ih => simp [applyRollPickFold, ih, List.append_assoc]

private theorem preprocessOpListReversedAux_eq (xs acc : List StackOp) :
    preprocessOpListReversedAux xs acc = (xs.map preprocessOp).reverse ++ acc := by
  induction xs generalizing acc with
  | nil => simp [preprocessOpListReversedAux]
  | cons x rest ih => simp [preprocessOpListReversedAux, ih, List.append_assoc]

private theorem preprocessIfOps_eq_map (xs : List StackOp) :
    preprocessIfOps xs = xs.map preprocessOp := by
  unfold preprocessIfOps
  rw [preprocessOpListReversedAux_eq, List.append_nil, List.reverse_reverse]

private theorem postFoldList_eq_map (xs : List StackOp) :
    postFoldList xs = xs.map postFoldOp := by
  induction xs with
  | nil => rfl
  | cons x rest ih => simp [postFoldList, ih]

private theorem chainFoldListTRgo_eq (xs acc : List StackOp) :
    chainFoldListTRgo xs acc = acc.reverse ++ xs.map chainFoldOp := by
  induction xs generalizing acc with
  | nil => simp [chainFoldListTRgo]
  | cons x rest ih => simp [chainFoldListTRgo, ih, List.append_assoc]

private theorem rollPickListTRgo_eq (xs acc : List StackOp) :
    rollPickListTRgo xs acc = acc.reverse ++ xs.map rollPickOp := by
  induction xs generalizing acc with
  | nil => simp [rollPickListTRgo]
  | cons x rest ih => simp [rollPickListTRgo, ih, List.append_assoc]

-- O(1) small-list unfolding helpers for 3- and 4-element peephole rules (avoiding 17² / 17³ case splits).

private theorem applyPushPushAdd_sing (a : StackOp) : applyPushPushAdd [a] = [a] := by
  simp [applyPushPushAdd]

private theorem applyPushPushAdd_pair (a b : StackOp) : applyPushPushAdd [a, b] = [a, b] := by
  simp [applyPushPushAdd]

private theorem applyPushPushSub_sing (a : StackOp) : applyPushPushSub [a] = [a] := by
  simp [applyPushPushSub]

private theorem applyPushPushSub_pair (a b : StackOp) : applyPushPushSub [a, b] = [a, b] := by
  simp [applyPushPushSub]

private theorem applyPushPushMul_sing (a : StackOp) : applyPushPushMul [a] = [a] := by
  simp [applyPushPushMul]

private theorem applyPushPushMul_pair (a b : StackOp) : applyPushPushMul [a, b] = [a, b] := by
  simp [applyPushPushMul]

private theorem applyPushAddPushAdd_sing (a : StackOp) : applyPushAddPushAdd [a] = [a] := by
  simp [applyPushAddPushAdd]

private theorem applyPushAddPushAdd_pair (a b : StackOp) : applyPushAddPushAdd [a, b] = [a, b] := by
  simp [applyPushAddPushAdd]

private theorem applyPushAddPushAdd_tri (a b c : StackOp) : applyPushAddPushAdd [a, b, c] = [a, b, c] := by
  simp [applyPushAddPushAdd]

private theorem applyPushAddPushSub_sing (a : StackOp) : applyPushAddPushSub [a] = [a] := by
  simp [applyPushAddPushSub]

private theorem applyPushAddPushSub_pair (a b : StackOp) : applyPushAddPushSub [a, b] = [a, b] := by
  simp [applyPushAddPushSub]

private theorem applyPushAddPushSub_tri (a b c : StackOp) : applyPushAddPushSub [a, b, c] = [a, b, c] := by
  simp [applyPushAddPushSub]

-- Identity of every individual rule on any `WotsPeepholeSafe` list (and its `.ifOp`-free branches).

private theorem wotsSafe_flat_rules_id {ops : List StackOp}
    (hall : ∀ x, x ∈ ops → isWotsSafeOp x = true)
    (hadj : AdjacentSafe ops) :
    applyDropAfterPush ops = ops ∧
    applyDupDrop ops = ops ∧
    applyDoubleSwap ops = ops ∧
    applyPushPushAdd ops = ops ∧
    applyPushPushSub ops = ops ∧
    applyPushPushMul ops = ops ∧
    applyAddZero ops = ops ∧
    applySubZero ops = ops ∧
    applyOneAdd ops = ops ∧
    applyOneSub ops = ops ∧
    applyDoubleNegate ops = ops ∧
    applyDoubleNot ops = ops ∧
    applyDoubleOver ops = ops ∧
    applyDoubleDrop ops = ops ∧
    applyDoubleSha256 ops = ops ∧
    applyCheckMultiSigVerifyFuse ops = ops ∧
    applyZeroNumEqual ops = ops ∧
    applyNumEqualVerifyFuse ops = ops ∧
    applyCheckSigVerifyFuse ops = ops ∧
    applyEqualVerifyFuse ops = ops ∧
    applyPushOneAdd ops = ops ∧
    applyPushOneSub ops = ops ∧
    applyPushAddPushAdd ops = ops ∧
    applyPushAddPushSub ops = ops ∧
    applyRollPickFold ops = ops ∧
    applyRot3Elim ops = ops := by
  -- Helper: split allOpsSafe and AdjacentSafe on tails.
  have hTail : ∀ (a : StackOp) (xs : List StackOp),
      (∀ x, x ∈ a :: xs → isWotsSafeOp x = true) → AdjacentSafe (a :: xs) →
      (∀ x, x ∈ xs → isWotsSafeOp x = true) ∧ AdjacentSafe xs := by
    intro a xs h1 h2
    refine ⟨fun x hx => h1 x (List.mem_cons_of_mem _ hx), ?_⟩
    cases xs with | nil => trivial | cons _ _ => exact h2.2
  have hDropAfterPush : ∀ xs, AdjacentSafe xs → applyDropAfterPush xs = xs := by
    intro xs; induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro had; cases rest with
        | nil => cases a <;> rfl
        | cons b ys =>
            rcases had with ⟨hab, hrest⟩
            have hrec := ih hrest
            cases a with
            | push _ =>
                cases b with
                | drop => simp [isWotsSafePair] at hab
                | _ => exact congrArg (_ :: ·) hrec
            | _ => exact congrArg (_ :: ·) hrec
  have hDupDrop : ∀ xs, (∀ x, x ∈ xs → isWotsSafeOp x = true) → applyDupDrop xs = xs := by
    intro xs; induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro ha; have ha0 := ha a (by simp)
        cases a with
        | dup => simp [isWotsSafeOp] at ha0
        | _ =>
            have h1 := ih (fun x hx => ha x (List.mem_cons_of_mem _ hx))
            cases rest <;> exact congrArg (_ :: ·) h1
  have hDoubleSwap : ∀ xs, AdjacentSafe xs → applyDoubleSwap xs = xs := by
    intro xs; induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro had; cases rest with
        | nil => cases a <;> rfl
        | cons b ys =>
            rcases had with ⟨hab, hrest⟩
            have hrec := ih hrest
            cases a with
            | swap =>
                cases b with
                | swap => simp [isWotsSafePair] at hab
                | _ => exact congrArg (_ :: ·) hrec
            | _ => exact congrArg (_ :: ·) hrec
  have hPushPushAdd : ∀ xs, AdjacentSafe xs → applyPushPushAdd xs = xs := by
    intro xs; induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro had; cases rest with
        | nil => exact applyPushPushAdd_sing a
        | cons b ys =>
            rcases had with ⟨_, hrest⟩
            cases ys with
            | nil => exact applyPushPushAdd_pair a b
            | cons c zs =>
                rcases hrest with ⟨hbc, hzs⟩
                have hrec := ih ⟨hbc, hzs⟩
                cases a with
                | push pa =>
                    cases pa with
                    | bigint x =>
                        cases b with
                        | push pb =>
                            cases pb with
                            | bigint y =>
                                cases c with
                                | opcode code =>
                                    by_cases hc : code = "OP_ADD"
                                    · subst hc; simp [isWotsSafePair] at hbc
                                    · rw [show applyPushPushAdd (.push (.bigint x) :: .push (.bigint y) :: .opcode code :: zs) =
                                          .push (.bigint x) :: applyPushPushAdd (.push (.bigint y) :: .opcode code :: zs) by
                                          simp [applyPushPushAdd, hc], hrec]
                                | _ => exact congrArg (_ :: ·) hrec
                            | _ => exact congrArg (_ :: ·) hrec
                        | _ => exact congrArg (_ :: ·) hrec
                    | _ => exact congrArg (_ :: ·) hrec
                | _ => exact congrArg (_ :: ·) hrec
  have hPushPushSub : ∀ xs, AdjacentSafe xs → applyPushPushSub xs = xs := by
    intro xs; induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro had; cases rest with
        | nil => exact applyPushPushSub_sing a
        | cons b ys =>
            rcases had with ⟨_, hrest⟩
            cases ys with
            | nil => exact applyPushPushSub_pair a b
            | cons c zs =>
                rcases hrest with ⟨hbc, hzs⟩
                have hrec := ih ⟨hbc, hzs⟩
                cases a with
                | push pa =>
                    cases pa with
                    | bigint x =>
                        cases b with
                        | push pb =>
                            cases pb with
                            | bigint y =>
                                cases c with
                                | opcode code =>
                                    by_cases hc : code = "OP_SUB"
                                    · subst hc; simp [isWotsSafePair] at hbc
                                    · rw [show applyPushPushSub (.push (.bigint x) :: .push (.bigint y) :: .opcode code :: zs) =
                                          .push (.bigint x) :: applyPushPushSub (.push (.bigint y) :: .opcode code :: zs) by
                                          simp [applyPushPushSub, hc], hrec]
                                | _ => exact congrArg (_ :: ·) hrec
                            | _ => exact congrArg (_ :: ·) hrec
                        | _ => exact congrArg (_ :: ·) hrec
                    | _ => exact congrArg (_ :: ·) hrec
                | _ => exact congrArg (_ :: ·) hrec
  have hPushPushMul : ∀ xs, (∀ x, x ∈ xs → isWotsSafeOp x = true) → applyPushPushMul xs = xs := by
    intro xs; induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro ha; have hrec := ih (fun x hx => ha x (List.mem_cons_of_mem _ hx))
        cases rest with
        | nil => exact applyPushPushMul_sing a
        | cons b ys =>
            cases ys with
            | nil => exact applyPushPushMul_pair a b
            | cons c zs =>
                have hc0 := ha c (by simp)
                cases a with
                | push pa =>
                    cases pa with
                    | bigint x =>
                        cases b with
                        | push pb =>
                            cases pb with
                            | bigint y =>
                                cases c with
                                | opcode code =>
                                    by_cases hc : code = "OP_MUL"
                                    · subst hc; simp [isWotsSafeOp] at hc0
                                    · rw [show applyPushPushMul (.push (.bigint x) :: .push (.bigint y) :: .opcode code :: zs) =
                                          .push (.bigint x) :: applyPushPushMul (.push (.bigint y) :: .opcode code :: zs) by
                                          simp [applyPushPushMul, hc], hrec]
                                | _ => exact congrArg (_ :: ·) hrec
                            | _ => exact congrArg (_ :: ·) hrec
                        | _ => exact congrArg (_ :: ·) hrec
                    | _ => exact congrArg (_ :: ·) hrec
                | _ => exact congrArg (_ :: ·) hrec
  have hAddZero : ∀ xs, AdjacentSafe xs → applyAddZero xs = xs := by
    intro xs; induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro had; cases rest with
        | nil => simp [applyAddZero]
        | cons b ys =>
            rcases had with ⟨hab, hrest⟩
            have hrec := ih hrest
            have hStep : applyAddZero (a :: b :: ys) = a :: applyAddZero (b :: ys) := by
              cases a with
              | push pa => cases pa with
                | bigint x => cases b with
                  | opcode code =>
                      by_cases hc : x = 0 ∧ code = "OP_ADD"
                      · rcases hc with ⟨rfl, rfl⟩; simp [isWotsSafePair] at hab
                      · by_cases hx : x = 0
                        · subst hx; have hne : code ≠ "OP_ADD" := fun h => hc ⟨rfl, h⟩; simp [applyAddZero, hne]
                        · simp [applyAddZero, hx]
                  | _ => simp [applyAddZero]
                | _ => simp [applyAddZero]
              | _ => simp [applyAddZero]
            rw [hStep, hrec]
  have hSubZero : ∀ xs, AdjacentSafe xs → applySubZero xs = xs := by
    intro xs; induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro had; cases rest with
        | nil => simp [applySubZero]
        | cons b ys =>
            rcases had with ⟨hab, hrest⟩
            have hrec := ih hrest
            have hStep : applySubZero (a :: b :: ys) = a :: applySubZero (b :: ys) := by
              cases a with
              | push pa => cases pa with
                | bigint x => cases b with
                  | opcode code =>
                      by_cases hc : x = 0 ∧ code = "OP_SUB"
                      · rcases hc with ⟨rfl, rfl⟩; simp [isWotsSafePair] at hab
                      · by_cases hx : x = 0
                        · subst hx; have hne : code ≠ "OP_SUB" := fun h => hc ⟨rfl, h⟩; simp [applySubZero, hne]
                        · simp [applySubZero, hx]
                  | _ => simp [applySubZero]
                | _ => simp [applySubZero]
              | _ => simp [applySubZero]
            rw [hStep, hrec]
  have hOneAdd : ∀ xs, AdjacentSafe xs → applyOneAdd xs = xs := by
    intro xs; induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro had; cases rest with
        | nil => simp [applyOneAdd]
        | cons b ys =>
            rcases had with ⟨hab, hrest⟩
            have hrec := ih hrest
            have hStep : applyOneAdd (a :: b :: ys) = a :: applyOneAdd (b :: ys) := by
              cases a with
              | push pa => cases pa with
                | bigint x => cases b with
                  | opcode code =>
                      by_cases hc : x = 1 ∧ code = "OP_ADD"
                      · rcases hc with ⟨rfl, rfl⟩; simp [isWotsSafePair] at hab
                      · by_cases hx : x = 1
                        · subst hx; have hne : code ≠ "OP_ADD" := fun h => hc ⟨rfl, h⟩; simp [applyOneAdd, hne]
                        · simp [applyOneAdd, hx]
                  | _ => simp [applyOneAdd]
                | _ => simp [applyOneAdd]
              | _ => simp [applyOneAdd]
            rw [hStep, hrec]
  have hOneSub : ∀ xs, AdjacentSafe xs → applyOneSub xs = xs := by
    intro xs; induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro had; cases rest with
        | nil => simp [applyOneSub]
        | cons b ys =>
            rcases had with ⟨hab, hrest⟩
            have hrec := ih hrest
            have hStep : applyOneSub (a :: b :: ys) = a :: applyOneSub (b :: ys) := by
              cases a with
              | push pa => cases pa with
                | bigint x => cases b with
                  | opcode code =>
                      by_cases hc : x = 1 ∧ code = "OP_SUB"
                      · rcases hc with ⟨rfl, rfl⟩; simp [isWotsSafePair] at hab
                      · by_cases hx : x = 1
                        · subst hx; have hne : code ≠ "OP_SUB" := fun h => hc ⟨rfl, h⟩; simp [applyOneSub, hne]
                        · simp [applyOneSub, hx]
                  | _ => simp [applyOneSub]
                | _ => simp [applyOneSub]
              | _ => simp [applyOneSub]
            rw [hStep, hrec]
  have hNoOp : ∀ (f : List StackOp → List StackOp) (bad : StackOp),
      (∀ xs, (∀ x, x ∈ xs → x ≠ bad) → f xs = xs) →
      isWotsSafeOp bad = false →
      f ops = ops := by
    intro f bad hf hbad
    exact hf ops (fun x hx heq => by subst heq; have := hall x hx; rw [hbad] at this; cases this)
  have hDoubleNegate : applyDoubleNegate ops = ops := by
    refine hNoOp applyDoubleNegate (.opcode "OP_NEGATE") (fun xs => ?_) rfl
    induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro hne; have ha := hne a (by simp)
        have hrec := ih (fun x hx => hne x (List.mem_cons_of_mem _ hx))
        cases rest with
        | nil => simp [applyDoubleNegate]
        | cons b ys =>
            have hStep : applyDoubleNegate (a :: b :: ys) = a :: applyDoubleNegate (b :: ys) := by
              cases a with
              | opcode ca =>
                  have hca : ca ≠ "OP_NEGATE" := fun h => ha (congrArg StackOp.opcode h)
                  simp [applyDoubleNegate, hca]
              | _ => simp [applyDoubleNegate]
            rw [hStep, hrec]
  have hDoubleNot : ∀ xs, AdjacentSafe xs → applyDoubleNot xs = xs := by
    intro xs; induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro had; cases rest with
        | nil => simp [applyDoubleNot]
        | cons b ys =>
            rcases had with ⟨hab, hrest⟩
            have hrec := ih hrest
            have hStep : applyDoubleNot (a :: b :: ys) = a :: applyDoubleNot (b :: ys) := by
              cases a with
              | opcode ca => cases b with
                | opcode cb =>
                    by_cases hm : ca = "OP_NOT" ∧ cb = "OP_NOT"
                    · rcases hm with ⟨rfl, rfl⟩; simp [isWotsSafePair] at hab
                    · by_cases h1 : ca = "OP_NOT"
                      · subst h1; have h2 : cb ≠ "OP_NOT" := fun h => hm ⟨rfl, h⟩; simp [applyDoubleNot, h2]
                      · simp [applyDoubleNot, h1]
                | _ => simp [applyDoubleNot]
              | _ => simp [applyDoubleNot]
            rw [hStep, hrec]
  have hDoubleOver : applyDoubleOver ops = ops := by
    refine hNoOp applyDoubleOver .over (fun xs => ?_) rfl
    induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro hne; have ha := hne a (by simp)
        have hrec := ih (fun x hx => hne x (List.mem_cons_of_mem _ hx))
        cases a with
        | over => exact absurd rfl ha
        | _ => cases rest <;> exact congrArg (_ :: ·) hrec
  have hDoubleDrop : ∀ xs, AdjacentSafe xs → applyDoubleDrop xs = xs := by
    intro xs; induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro had; cases rest with
        | nil => simp [applyDoubleDrop]
        | cons b ys =>
            rcases had with ⟨hab, hrest⟩
            have hrec := ih hrest
            cases a with
            | drop =>
                cases b with
                | drop => simp [isWotsSafePair] at hab
                | _ => exact congrArg (_ :: ·) hrec
            | _ => exact congrArg (_ :: ·) hrec
  have hDoubleSha256 : ∀ xs, AdjacentSafe xs → applyDoubleSha256 xs = xs := by
    intro xs; induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro had; cases rest with
        | nil => simp [applyDoubleSha256]
        | cons b ys =>
            rcases had with ⟨hab, hrest⟩
            have hrec := ih hrest
            have hStep : applyDoubleSha256 (a :: b :: ys) = a :: applyDoubleSha256 (b :: ys) := by
              cases a with
              | opcode ca => cases b with
                | opcode cb =>
                    by_cases hm : ca = "OP_SHA256" ∧ cb = "OP_SHA256"
                    · rcases hm with ⟨rfl, rfl⟩; simp [isWotsSafePair] at hab
                    · by_cases h1 : ca = "OP_SHA256"
                      · subst h1; have h2 : cb ≠ "OP_SHA256" := fun h => hm ⟨rfl, h⟩; simp [applyDoubleSha256, h2]
                      · simp [applyDoubleSha256, h1]
                | _ => simp [applyDoubleSha256]
              | _ => simp [applyDoubleSha256]
            rw [hStep, hrec]
  have hVerifyFuse : ∀ (f : List StackOp → List StackOp) (c1 : String),
      (∀ a b ys, f (a :: b :: ys) =
        match a, b with
        | .opcode ca, .opcode cb => if ca = c1 ∧ cb = "OP_VERIFY" then .opcode (c1 ++ "VERIFY") :: f ys else a :: f (b :: ys)
        | _, _ => a :: f (b :: ys)) →
      (f [] = []) → (∀ a, f [a] = [a]) → f ops = ops := by
    intro f c1 hC hN hS
    refine hNoOp f (.opcode "OP_VERIFY") (fun xs => ?_) rfl
    induction xs with
    | nil => intro _; exact hN
    | cons a rest ih =>
        intro hne; cases rest with
        | nil => exact hS a
        | cons b ys =>
            have hb : b ≠ .opcode "OP_VERIFY" := hne b (by simp)
            have hrec := ih (fun x hx => hne x (List.mem_cons_of_mem _ hx))
            rw [hC]
            cases a with
            | opcode ca =>
                cases b with
                | opcode cb =>
                    have hcb : cb ≠ "OP_VERIFY" := fun h => hb (congrArg StackOp.opcode h)
                    simp [hcb, hrec]
                | _ => exact congrArg (_ :: ·) hrec
            | _ => exact congrArg (_ :: ·) hrec
  have hZeroNumEq : applyZeroNumEqual ops = ops := by
    refine hNoOp applyZeroNumEqual (.opcode "OP_NUMEQUAL") (fun xs => ?_) rfl
    induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro hne; have hrec := ih (fun x hx => hne x (List.mem_cons_of_mem _ hx))
        cases rest with
        | nil => exact applyZeroNumEqual_sing a
        | cons b ys =>
            have hb : b ≠ .opcode "OP_NUMEQUAL" := hne b (by simp)
            have hStep : applyZeroNumEqual (a :: b :: ys) = a :: applyZeroNumEqual (b :: ys) := by
              cases a with
              | push pa => cases pa with
                | bigint x => cases b with
                  | opcode cb =>
                      have hcb : cb ≠ "OP_NUMEQUAL" := fun h => hb (congrArg StackOp.opcode h)
                      cases ys <;> simp [applyZeroNumEqual, hcb]
                  | _ => cases ys <;> simp [applyZeroNumEqual]
                | _ => cases ys <;> simp [applyZeroNumEqual]
              | _ => cases ys <;> simp [applyZeroNumEqual]
            rw [hStep, hrec]
  have hPushOneAdd : applyPushOneAdd ops = ops := by
    refine hNoOp applyPushOneAdd (.opcode "OP_1ADD") (fun xs => ?_) rfl
    induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro hne; have hrec := ih (fun x hx => hne x (List.mem_cons_of_mem _ hx))
        cases rest with
        | nil => simp [applyPushOneAdd]
        | cons b ys =>
            have hb : b ≠ .opcode "OP_1ADD" := hne b (by simp)
            have hStep : applyPushOneAdd (a :: b :: ys) = a :: applyPushOneAdd (b :: ys) := by
              cases a with
              | push pa => cases pa with
                | bigint x => cases b with
                  | opcode cb =>
                      have hcb : cb ≠ "OP_1ADD" := fun h => hb (congrArg StackOp.opcode h)
                      simp [applyPushOneAdd, hcb]
                  | _ => simp [applyPushOneAdd]
                | _ => simp [applyPushOneAdd]
              | _ => simp [applyPushOneAdd]
            rw [hStep, hrec]
  have hPushOneSub : applyPushOneSub ops = ops := by
    refine hNoOp applyPushOneSub (.opcode "OP_1SUB") (fun xs => ?_) rfl
    induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro hne; have hrec := ih (fun x hx => hne x (List.mem_cons_of_mem _ hx))
        cases rest with
        | nil => simp [applyPushOneSub]
        | cons b ys =>
            have hb : b ≠ .opcode "OP_1SUB" := hne b (by simp)
            have hStep : applyPushOneSub (a :: b :: ys) = a :: applyPushOneSub (b :: ys) := by
              cases a with
              | push pa => cases pa with
                | bigint x => cases b with
                  | opcode cb =>
                      have hcb : cb ≠ "OP_1SUB" := fun h => hb (congrArg StackOp.opcode h)
                      simp [applyPushOneSub, hcb]
                  | _ => simp [applyPushOneSub]
                | _ => simp [applyPushOneSub]
              | _ => simp [applyPushOneSub]
            rw [hStep, hrec]
  have hPushAddPushAdd : ∀ xs, AdjacentSafe xs → applyPushAddPushAdd xs = xs := by
    intro xs; induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro had; cases rest with
        | nil => exact applyPushAddPushAdd_sing a
        | cons b ys =>
            rcases had with ⟨hab, hrest⟩
            have hrec := ih hrest
            cases ys with
            | nil => exact applyPushAddPushAdd_pair a b
            | cons c zs =>
                cases zs with
                | nil => exact applyPushAddPushAdd_tri a b c
                | cons d ws =>
                    have hStep : applyPushAddPushAdd (a :: b :: c :: d :: ws) = a :: applyPushAddPushAdd (b :: c :: d :: ws) := by
                      cases a with
                      | push pa => cases pa with
                        | bigint x => cases b with
                          | opcode cb =>
                              by_cases hcb : cb = "OP_ADD"
                              · subst hcb; simp [isWotsSafePair] at hab
                              · simp [applyPushAddPushAdd, hcb]
                          | _ => simp [applyPushAddPushAdd]
                        | _ => simp [applyPushAddPushAdd]
                      | _ => simp [applyPushAddPushAdd]
                    rw [hStep, hrec]
  have hPushAddPushSub : ∀ xs, AdjacentSafe xs → applyPushAddPushSub xs = xs := by
    intro xs; induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro had; cases rest with
        | nil => exact applyPushAddPushSub_sing a
        | cons b ys =>
            rcases had with ⟨hab, hrest⟩
            have hrec := ih hrest
            cases ys with
            | nil => exact applyPushAddPushSub_pair a b
            | cons c zs =>
                cases zs with
                | nil => exact applyPushAddPushSub_tri a b c
                | cons d ws =>
                    have hStep : applyPushAddPushSub (a :: b :: c :: d :: ws) = a :: applyPushAddPushSub (b :: c :: d :: ws) := by
                      cases a with
                      | push pa => cases pa with
                        | bigint x => cases b with
                          | opcode cb =>
                              by_cases hcb : cb = "OP_SUB"
                              · subst hcb; simp [isWotsSafePair] at hab
                              · simp [applyPushAddPushSub, hcb]
                          | _ => simp [applyPushAddPushSub]
                        | _ => simp [applyPushAddPushSub]
                      | _ => simp [applyPushAddPushSub]
                    rw [hStep, hrec]
  have hRollPick : ∀ xs, (∀ x, x ∈ xs → isWotsSafeOp x = true) → applyRollPickFold xs = xs := by
    intro xs; induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro ha; have ha0 := ha a (by simp)
        have hrec := ih (fun x hx => ha x (List.mem_cons_of_mem _ hx))
        have hOne : rollPickRewriteOne a = [a] := by
          cases a with
          | roll d =>
              match d with
              | 0 | 1 | 2 => simp [isWotsSafeOp] at ha0
              | _ + 3 => rfl
          | pick d =>
              match d with
              | 0 | 1 => simp [isWotsSafeOp] at ha0
              | _ + 2 => rfl
          | _ => rfl
        simp [applyRollPickFold, hOne, hrec]
  have hRot3 : ∀ xs, AdjacentSafe xs → applyRot3Elim xs = xs := by
    intro xs; induction xs with
    | nil => intro _; rfl
    | cons a rest ih =>
        intro had; cases rest with
        | nil => exact applyRot3Elim_sing a
        | cons b ys =>
            rcases had with ⟨hab, hrest⟩
            have hrec := ih hrest
            cases ys with
            | nil => exact applyRot3Elim_pair a b
            | cons c zs =>
                rw [applyRot3Elim_step3]
                cases a with
                | rot =>
                    cases b with
                    | rot => simp [isWotsSafePair] at hab
                    | _ => exact congrArg (_ :: ·) hrec
                | _ => exact congrArg (_ :: ·) hrec
  refine ⟨hDropAfterPush ops hadj, hDupDrop ops hall, hDoubleSwap ops hadj,
    hPushPushAdd ops hadj, hPushPushSub ops hadj, hPushPushMul ops hall,
    hAddZero ops hadj, hSubZero ops hadj, hOneAdd ops hadj, hOneSub ops hadj,
    hDoubleNegate, hDoubleNot ops hadj, hDoubleOver, hDoubleDrop ops hadj,
    hDoubleSha256 ops hadj,
    hVerifyFuse applyCheckMultiSigVerifyFuse "OP_CHECKMULTISIG" (fun a b ys => by
      cases a with
      | opcode ca =>
          cases b with
          | opcode cb =>
              by_cases h1 : ca = "OP_CHECKMULTISIG"
              · subst h1; by_cases h2 : cb = "OP_VERIFY" <;> simp [applyCheckMultiSigVerifyFuse, h2]
              · simp [applyCheckMultiSigVerifyFuse, h1]
          | _ => simp [applyCheckMultiSigVerifyFuse]
      | _ => simp [applyCheckMultiSigVerifyFuse]) rfl (fun a => by simp [applyCheckMultiSigVerifyFuse]),
    hZeroNumEq,
    hVerifyFuse applyNumEqualVerifyFuse "OP_NUMEQUAL" (fun a b ys => by
      cases a with
      | opcode ca =>
          cases b with
          | opcode cb =>
              by_cases h1 : ca = "OP_NUMEQUAL"
              · subst h1; by_cases h2 : cb = "OP_VERIFY" <;> simp [applyNumEqualVerifyFuse, h2]
              · simp [applyNumEqualVerifyFuse, h1]
          | _ => simp [applyNumEqualVerifyFuse]
      | _ => simp [applyNumEqualVerifyFuse]) rfl (fun a => by simp [applyNumEqualVerifyFuse]),
    hVerifyFuse applyCheckSigVerifyFuse "OP_CHECKSIG" (fun a b ys => by
      cases a with
      | opcode ca =>
          cases b with
          | opcode cb =>
              by_cases h1 : ca = "OP_CHECKSIG"
              · subst h1; by_cases h2 : cb = "OP_VERIFY" <;> simp [applyCheckSigVerifyFuse, h2]
              · simp [applyCheckSigVerifyFuse, h1]
          | _ => simp [applyCheckSigVerifyFuse]
      | _ => simp [applyCheckSigVerifyFuse]) rfl (fun a => by simp [applyCheckSigVerifyFuse]),
    hVerifyFuse applyEqualVerifyFuse "OP_EQUAL" (fun a b ys => by
      cases a with
      | opcode ca =>
          cases b with
          | opcode cb =>
              by_cases h1 : ca = "OP_EQUAL"
              · subst h1; by_cases h2 : cb = "OP_VERIFY" <;> simp [applyEqualVerifyFuse, h2]
              · simp [applyEqualVerifyFuse, h1]
          | _ => simp [applyEqualVerifyFuse]
      | _ => simp [applyEqualVerifyFuse]) rfl (fun a => by simp [applyEqualVerifyFuse]),
    hPushOneAdd, hPushOneSub, hPushAddPushAdd ops hadj, hPushAddPushSub ops hadj,
    hRollPick ops hall, hRot3 ops hadj⟩

private theorem list_map_id_of_mem {α : Type _} {f : α → α} :
    ∀ {xs : List α}, (∀ x ∈ xs, f x = x) → xs.map f = xs
  | [], _ => rfl
  | x :: xs, h => by
      simp only [List.map_cons, h x (List.mem_cons_self ..),
        list_map_id_of_mem (fun y hy => h y (List.mem_cons_of_mem _ hy))]

private theorem map_preprocessOp_id_of_wotsSafe {ops : List StackOp} (h : WotsPeepholeSafe ops) :
    ops.map preprocessOp = ops := by
  apply list_map_id_of_mem
  intro op hmem
  cases op with
  | ifOp thn els =>
      rcases h.ifBranchesSafe thn els hmem with ⟨rfl, hAllT, hAdjT, hNoIfT⟩
      have hMapT : thn.map preprocessOp = thn := by
        apply list_map_id_of_mem
        intro x hx; cases x with
        | ifOp t e => exact False.elim (hNoIfT t e hx)
        | _ => rfl
      have hRules := wotsSafe_flat_rules_id hAllT hAdjT
      unfold preprocessOp
      rw [preprocessOpListReversedAux_eq, List.append_nil, List.reverse_reverse, hMapT,
          peepholePassAllFlat_eq_outer_inner, passAllInner15_def,
          passStage1_def, passStage2_def, passStage3_def, passStage4_def]
      rw [hRules.1, hRules.2.1, hRules.2.2.1,
          hRules.2.2.2.1, hRules.2.2.2.2.1, hRules.2.2.2.2.2.1,
          hRules.2.2.2.2.2.2.1, hRules.2.2.2.2.2.2.2.1,
          hRules.2.2.2.2.2.2.2.2.1, hRules.2.2.2.2.2.2.2.2.2.1,
          hRules.2.2.2.2.2.2.2.2.2.2.1, hRules.2.2.2.2.2.2.2.2.2.2.2.1,
          hRules.2.2.2.2.2.2.2.2.2.2.2.2.1, hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.1,
          hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1, hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1,
          hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1, hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1,
          hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1, hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1]
  | _ => rfl

private theorem map_postFoldOp_id_of_wotsSafe {ops : List StackOp} (h : WotsPeepholeSafe ops) :
    ops.map postFoldOp = ops := by
  apply list_map_id_of_mem
  intro op hmem
  cases op with
  | ifOp thn els =>
      rcases h.ifBranchesSafe thn els hmem with ⟨rfl, hAllT, hAdjT, hNoIfT⟩
      have hMapT : postFoldList thn = thn := by
        rw [postFoldList_eq_map]; apply list_map_id_of_mem
        intro x hx; cases x with | ifOp t e => exact False.elim (hNoIfT t e hx) | _ => rfl
      have hRules := wotsSafe_flat_rules_id hAllT hAdjT
      unfold postFoldOp
      rw [hMapT, hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1,
          hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1]
  | _ => rfl

private theorem map_chainFoldOp_id_of_wotsSafe {ops : List StackOp} (h : WotsPeepholeSafe ops) :
    ops.map chainFoldOp = ops := by
  apply list_map_id_of_mem
  intro op hmem
  cases op with
  | ifOp thn els =>
      rcases h.ifBranchesSafe thn els hmem with ⟨rfl, hAllT, hAdjT, hNoIfT⟩
      have hMapT : chainFoldListTRgo thn [] = thn := by
        rw [chainFoldListTRgo_eq, List.reverse_nil, List.nil_append]; apply list_map_id_of_mem
        intro x hx; cases x with | ifOp t e => exact False.elim (hNoIfT t e hx) | _ => simp [chainFoldOp]
      have hRules := wotsSafe_flat_rules_id hAllT hAdjT
      unfold chainFoldOp
      rw [hMapT]
      unfold chainFoldFixpointFlat
      rw [hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1,
          hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1]
      simp
  | _ => simp [chainFoldOp]

private theorem map_rollPickOp_id_of_wotsSafe {ops : List StackOp} (h : WotsPeepholeSafe ops) :
    ops.map rollPickOp = ops := by
  apply list_map_id_of_mem
  intro op hmem
  cases op with
  | ifOp thn els =>
      rcases h.ifBranchesSafe thn els hmem with ⟨rfl, hAllT, hAdjT, hNoIfT⟩
      have hMapT : rollPickListTRgo thn [] = thn := by
        rw [rollPickListTRgo_eq, List.reverse_nil, List.nil_append]; apply list_map_id_of_mem
        intro x hx; cases x with | ifOp t e => exact False.elim (hNoIfT t e hx) | _ => rfl
      have hRules := wotsSafe_flat_rules_id hAllT hAdjT
      unfold rollPickOp
      rw [hMapT]
      unfold rollPickFixpointFlat
      rw [hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1,
          hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2]
  | _ => rfl

/-- **Unconditional O(1) Peephole Split for `pre ++ wotsPlusBodyOpsTail`:**
For EVERY `pre : List StackOp`, all 4 production peephole passes commute cleanly
across `pre ++ wotsPlusBodyOpsTail` and leave the 30,257-op tail unchanged. -/
theorem peepholeMethodOps_append_wotsPlusBodyOpsTail (pre : List StackOp) :
    Pipeline.peepholeMethodOps (pre ++ wotsPlusBodyOpsTail) =
      Pipeline.peepholeMethodOps pre ++ wotsPlusBodyOpsTail := by
  obtain ⟨tailRest, hTailEq⟩ := wotsPlusBodyOpsTail_head
  have hSafe := wotsSafe_wotsPlusBodyOpsTail
  have hRules := wotsSafe_flat_rules_id hSafe.allOpsSafe hSafe.adjSafe
  rw [hTailEq] at hRules
  have hPassAll : ∀ xs, peepholePassAll (xs ++ wotsPlusBodyOpsTail) =
      peepholePassAll xs ++ wotsPlusBodyOpsTail := by
    intro xs
    unfold peepholePassAll
    rw [preprocessIfOps_eq_map, preprocessIfOps_eq_map, List.map_append,
        map_preprocessOp_id_of_wotsSafe hSafe, hTailEq,
        peepholePassAllFlat_eq_outer_inner, peepholePassAllFlat_eq_outer_inner,
        passAllInner15_def, passAllInner15_def,
        passStage1_def, passStage1_def, passStage2_def, passStage2_def,
        passStage3_def, passStage3_def, passStage4_def, passStage4_def]
    rw [applyDropAfterPush_append_size _ _ hRules.1,
        applyDupDrop_append_size _ _ hRules.2.1,
        applyDoubleSwap_append_size _ _ hRules.2.2.1,
        applyPushPushOp_append_size applyPushPushAdd "OP_ADD" (by decide) (· + ·) rfl applyPushPushAdd_sing applyPushPushAdd_pair (fun a b c ys => by
          cases a with
          | push pa => cases pa with
            | bigint x => cases b with
              | push pb => cases pb with
                | bigint y => cases c with
                  | opcode op => by_cases h : op = "OP_ADD" <;> simp [applyPushPushAdd, h]
                  | _ => simp [applyPushPushAdd]
                | _ => simp [applyPushPushAdd]
              | _ => simp [applyPushPushAdd]
            | _ => simp [applyPushPushAdd]
          | _ => simp [applyPushPushAdd]) _ _ hRules.2.2.2.1,
        applyPushPushOp_append_size applyPushPushSub "OP_SUB" (by decide) (· - ·) rfl applyPushPushSub_sing applyPushPushSub_pair (fun a b c ys => by
          cases a with
          | push pa => cases pa with
            | bigint x => cases b with
              | push pb => cases pb with
                | bigint y => cases c with
                  | opcode op => by_cases h : op = "OP_SUB" <;> simp [applyPushPushSub, h]
                  | _ => simp [applyPushPushSub]
                | _ => simp [applyPushPushSub]
              | _ => simp [applyPushPushSub]
            | _ => simp [applyPushPushSub]
          | _ => simp [applyPushPushSub]) _ _ hRules.2.2.2.2.1,
        applyPushPushOp_append_size applyPushPushMul "OP_MUL" (by decide) (· * ·) rfl applyPushPushMul_sing applyPushPushMul_pair (fun a b c ys => by
          cases a with
          | push pa => cases pa with
            | bigint x => cases b with
              | push pb => cases pb with
                | bigint y => cases c with
                  | opcode op => by_cases h : op = "OP_MUL" <;> simp [applyPushPushMul, h]
                  | _ => simp [applyPushPushMul]
                | _ => simp [applyPushPushMul]
              | _ => simp [applyPushPushMul]
            | _ => simp [applyPushPushMul]
          | _ => simp [applyPushPushMul]) _ _ hRules.2.2.2.2.2.1,
        applyPushIntOpcode_append_size applyAddZero 0 "OP_ADD" (by decide) [] rfl (fun a => by simp [applyAddZero]) (fun a b ys => by
          cases a with
          | push pa => cases pa with
            | bigint x =>
                by_cases hx : x = 0
                · subst hx; cases b with
                  | opcode cb => by_cases hc : cb = "OP_ADD" <;> simp [applyAddZero, hc]
                  | _ => simp [applyAddZero]
                · cases b <;> simp [applyAddZero, hx]
            | _ => simp [applyAddZero]
          | _ => simp [applyAddZero]) _ _ hRules.2.2.2.2.2.2.1,
        applyPushIntOpcode_append_size applySubZero 0 "OP_SUB" (by decide) [] rfl (fun a => by simp [applySubZero]) (fun a b ys => by
          cases a with
          | push pa => cases pa with
            | bigint x =>
                by_cases hx : x = 0
                · subst hx; cases b with
                  | opcode cb => by_cases hc : cb = "OP_SUB" <;> simp [applySubZero, hc]
                  | _ => simp [applySubZero]
                · cases b <;> simp [applySubZero, hx]
            | _ => simp [applySubZero]
          | _ => simp [applySubZero]) _ _ hRules.2.2.2.2.2.2.2.1,
        applyPushIntOpcode_append_size applyOneAdd 1 "OP_ADD" (by decide) [.opcode "OP_1ADD"] rfl (fun a => by simp [applyOneAdd]) (fun a b ys => by
          cases a with
          | push pa => cases pa with
            | bigint x =>
                by_cases hx : x = 1
                · subst hx; cases b with
                  | opcode cb => by_cases hc : cb = "OP_ADD" <;> simp [applyOneAdd, hc]
                  | _ => simp [applyOneAdd]
                · cases b <;> simp [applyOneAdd, hx]
            | _ => simp [applyOneAdd]
          | _ => simp [applyOneAdd]) _ _ hRules.2.2.2.2.2.2.2.2.1,
        applyPushIntOpcode_append_size applyOneSub 1 "OP_SUB" (by decide) [.opcode "OP_1SUB"] rfl (fun a => by simp [applyOneSub]) (fun a b ys => by
          cases a with
          | push pa => cases pa with
            | bigint x =>
                by_cases hx : x = 1
                · subst hx; cases b with
                  | opcode cb => by_cases hc : cb = "OP_SUB" <;> simp [applyOneSub, hc]
                  | _ => simp [applyOneSub]
                · cases b <;> simp [applyOneSub, hx]
            | _ => simp [applyOneSub]
          | _ => simp [applyOneSub]) _ _ hRules.2.2.2.2.2.2.2.2.2.1,
        applyOpcodePair_append_size applyDoubleNegate "OP_NEGATE" "OP_NEGATE" [] (by decide) rfl (fun a b ys => by
          cases a with
          | opcode ca =>
              by_cases h1 : ca = "OP_NEGATE"
              · subst h1; cases b with
                | opcode cb => by_cases h2 : cb = "OP_NEGATE" <;> simp [applyDoubleNegate, h2]
                | _ => simp [applyDoubleNegate]
              · cases b <;> simp [applyDoubleNegate, h1]
          | _ => simp [applyDoubleNegate]) (fun a => by simp [applyDoubleNegate]) _ _ hRules.2.2.2.2.2.2.2.2.2.2.1,
        applyOpcodePair_append_size applyDoubleNot "OP_NOT" "OP_NOT" [] (by decide) rfl (fun a b ys => by
          cases a with
          | opcode ca =>
              by_cases h1 : ca = "OP_NOT"
              · subst h1; cases b with
                | opcode cb => by_cases h2 : cb = "OP_NOT" <;> simp [applyDoubleNot, h2]
                | _ => simp [applyDoubleNot]
              · cases b <;> simp [applyDoubleNot, h1]
          | _ => simp [applyDoubleNot]) (fun a => by simp [applyDoubleNot]) _ _ hRules.2.2.2.2.2.2.2.2.2.2.2.1,
        applyDoubleOver_append_size _ _ hRules.2.2.2.2.2.2.2.2.2.2.2.2.1,
        applyDoubleDrop_append_size _ _ hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.1,
        applyOpcodePair_append_size applyDoubleSha256 "OP_SHA256" "OP_SHA256" [.opcode "OP_HASH256"] (by decide) rfl (fun a b ys => by
          cases a with
          | opcode ca =>
              by_cases h1 : ca = "OP_SHA256"
              · subst h1; cases b with
                | opcode cb => by_cases h2 : cb = "OP_SHA256" <;> simp [applyDoubleSha256, h2]
                | _ => simp [applyDoubleSha256]
              · cases b <;> simp [applyDoubleSha256, h1]
          | _ => simp [applyDoubleSha256]) (fun a => by simp [applyDoubleSha256]) _ _ hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1,
        applyOpcodePair_append_size applyCheckMultiSigVerifyFuse "OP_CHECKMULTISIG" "OP_VERIFY" [.opcode "OP_CHECKMULTISIGVERIFY"] (by decide) rfl (fun a b ys => by
          cases a with
          | opcode ca =>
              by_cases h1 : ca = "OP_CHECKMULTISIG"
              · subst h1; cases b with
                | opcode cb => by_cases h2 : cb = "OP_VERIFY" <;> simp [applyCheckMultiSigVerifyFuse, h2]
                | _ => simp [applyCheckMultiSigVerifyFuse]
              · cases b <;> simp [applyCheckMultiSigVerifyFuse, h1]
          | _ => simp [applyCheckMultiSigVerifyFuse]) (fun a => by simp [applyCheckMultiSigVerifyFuse]) _ _ hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1,
        applyZeroNumEqual_append_size _ _ hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1,
        applyOpcodePair_append_size applyNumEqualVerifyFuse "OP_NUMEQUAL" "OP_VERIFY" [.opcode "OP_NUMEQUALVERIFY"] (by decide) rfl (fun a b ys => by
          cases a with
          | opcode ca =>
              by_cases h1 : ca = "OP_NUMEQUAL"
              · subst h1; cases b with
                | opcode cb => by_cases h2 : cb = "OP_VERIFY" <;> simp [applyNumEqualVerifyFuse, h2]
                | _ => simp [applyNumEqualVerifyFuse]
              · cases b <;> simp [applyNumEqualVerifyFuse, h1]
          | _ => simp [applyNumEqualVerifyFuse]) (fun a => by simp [applyNumEqualVerifyFuse]) _ _ hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1,
        applyOpcodePair_append_size applyCheckSigVerifyFuse "OP_CHECKSIG" "OP_VERIFY" [.opcode "OP_CHECKSIGVERIFY"] (by decide) rfl (fun a b ys => by
          cases a with
          | opcode ca =>
              by_cases h1 : ca = "OP_CHECKSIG"
              · subst h1; cases b with
                | opcode cb => by_cases h2 : cb = "OP_VERIFY" <;> simp [applyCheckSigVerifyFuse, h2]
                | _ => simp [applyCheckSigVerifyFuse]
              · cases b <;> simp [applyCheckSigVerifyFuse, h1]
          | _ => simp [applyCheckSigVerifyFuse]) (fun a => by simp [applyCheckSigVerifyFuse]) _ _ hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1,
        applyOpcodePair_append_size applyEqualVerifyFuse "OP_EQUAL" "OP_VERIFY" [.opcode "OP_EQUALVERIFY"] (by decide) rfl (fun a b ys => by
          cases a with
          | opcode ca =>
              by_cases h1 : ca = "OP_EQUAL"
              · subst h1; cases b with
                | opcode cb => by_cases h2 : cb = "OP_VERIFY" <;> simp [applyEqualVerifyFuse, h2]
                | _ => simp [applyEqualVerifyFuse]
              · cases b <;> simp [applyEqualVerifyFuse, h1]
          | _ => simp [applyEqualVerifyFuse]) (fun a => by simp [applyEqualVerifyFuse]) _ _ hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1]
  have hPostFold : ∀ xs, peepholePostFold (xs ++ wotsPlusBodyOpsTail) =
      peepholePostFold xs ++ wotsPlusBodyOpsTail := by
    intro xs
    unfold peepholePostFold
    rw [postFoldList_eq_map, postFoldList_eq_map, List.map_append,
        map_postFoldOp_id_of_wotsSafe hSafe, hTailEq]
    rw [applyPushOpcode_append_size applyPushOneAdd "OP_1ADD" (by decide) (fun i => [.push (.bigint (i + 1))]) rfl (fun a => by simp [applyPushOneAdd]) (fun a b ys => by
          cases a with
          | push pa => cases pa with
            | bigint x => cases b with
              | opcode cb => by_cases h : cb = "OP_1ADD" <;> simp [applyPushOneAdd, h]
              | _ => simp [applyPushOneAdd]
            | _ => simp [applyPushOneAdd]
          | _ => simp [applyPushOneAdd]) _ _ hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1,
        applyPushOpcode_append_size applyPushOneSub "OP_1SUB" (by decide) (fun i => [.push (.bigint (i - 1))]) rfl (fun a => by simp [applyPushOneSub]) (fun a b ys => by
          cases a with
          | push pa => cases pa with
            | bigint x => cases b with
              | opcode cb => by_cases h : cb = "OP_1SUB" <;> simp [applyPushOneSub, h]
              | _ => simp [applyPushOneSub]
            | _ => simp [applyPushOneSub]
          | _ => simp [applyPushOneSub]) _ _ hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1]
  have hChainStep : ∀ xs, applyPushAddPushSub (applyPushAddPushAdd (xs ++ .opcode "OP_SIZE" :: tailRest)) =
      applyPushAddPushSub (applyPushAddPushAdd xs) ++ .opcode "OP_SIZE" :: tailRest := by
    intro xs
    rw [applyChain4_append_size applyPushAddPushAdd "OP_ADD" (by decide) rfl
          applyPushAddPushAdd_sing applyPushAddPushAdd_pair
          applyPushAddPushAdd_tri (fun a b c d ys => by
            cases a with
            | push pa => cases pa with
              | bigint x => cases b with
                | opcode c1 => cases c with
                  | push pc => cases pc with
                    | bigint y => cases d with
                      | opcode c2 =>
                          by_cases h1 : c1 = "OP_ADD"
                          · subst h1; by_cases h2 : c2 = "OP_ADD" <;> simp [applyPushAddPushAdd, h2]
                          · simp [applyPushAddPushAdd, h1]
                      | _ => simp [applyPushAddPushAdd]
                    | _ => simp [applyPushAddPushAdd]
                  | _ => simp [applyPushAddPushAdd]
                | _ => simp [applyPushAddPushAdd]
              | _ => simp [applyPushAddPushAdd]
            | _ => simp [applyPushAddPushAdd]) _ _ hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1,
        applyChain4_append_size applyPushAddPushSub "OP_SUB" (by decide) rfl
          applyPushAddPushSub_sing applyPushAddPushSub_pair
          applyPushAddPushSub_tri (fun a b c d ys => by
            cases a with
            | push pa => cases pa with
              | bigint x => cases b with
                | opcode c1 => cases c with
                  | push pc => cases pc with
                    | bigint y => cases d with
                      | opcode c2 =>
                          by_cases h1 : c1 = "OP_SUB"
                          · subst h1; by_cases h2 : c2 = "OP_SUB" <;> simp [applyPushAddPushSub, h2]
                          · simp [applyPushAddPushSub, h1]
                      | _ => simp [applyPushAddPushSub]
                    | _ => simp [applyPushAddPushSub]
                  | _ => simp [applyPushAddPushSub]
                | _ => simp [applyPushAddPushSub]
              | _ => simp [applyPushAddPushSub]
            | _ => simp [applyPushAddPushSub]) _ _ hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1]
  have hChainFix : ∀ fuel xs, chainFoldFixpointFlat fuel (xs ++ .opcode "OP_SIZE" :: tailRest) =
      chainFoldFixpointFlat fuel xs ++ .opcode "OP_SIZE" :: tailRest := by
    intro fuel; induction fuel with
    | zero => intro _; unfold chainFoldFixpointFlat; rfl
    | succ k ih =>
        intro xs
        unfold chainFoldFixpointFlat
        rw [hChainStep xs]
        have hLenIff : (applyPushAddPushSub (applyPushAddPushAdd xs) ++ .opcode "OP_SIZE" :: tailRest).length =
            (xs ++ .opcode "OP_SIZE" :: tailRest).length ↔
            (applyPushAddPushSub (applyPushAddPushAdd xs)).length = xs.length := by
          simp [List.length_append]
        by_cases hEq : (applyPushAddPushSub (applyPushAddPushAdd xs)).length = xs.length
        · have hEq' := hLenIff.mpr hEq
          simp only [hEq, hEq', ↓reduceIte]
        · have hNe' : ¬((applyPushAddPushSub (applyPushAddPushAdd xs) ++ .opcode "OP_SIZE" :: tailRest).length =
              (xs ++ .opcode "OP_SIZE" :: tailRest).length) := fun h => hEq (hLenIff.mp h)
          simp only [hEq, hNe', ↓reduceIte]
          exact ih _
  have hChainFold : ∀ xs, peepholeChainFold (xs ++ wotsPlusBodyOpsTail) =
      peepholeChainFold xs ++ wotsPlusBodyOpsTail := by
    intro xs
    unfold peepholeChainFold
    rw [chainFoldListTRgo_eq, chainFoldListTRgo_eq, List.reverse_nil, List.nil_append, List.nil_append,
        List.map_append, map_chainFoldOp_id_of_wotsSafe hSafe, hTailEq]
    exact hChainFix 64 _
  have hRollPickFold : ∀ xs, peepholeRollPickFold (xs ++ wotsPlusBodyOpsTail) =
      peepholeRollPickFold xs ++ wotsPlusBodyOpsTail := by
    intro xs
    unfold peepholeRollPickFold rollPickFixpointFlat
    rw [rollPickListTRgo_eq, rollPickListTRgo_eq, List.reverse_nil, List.nil_append, List.nil_append,
        List.map_append, map_rollPickOp_id_of_wotsSafe hSafe, hTailEq,
        applyRollPickFold_append, hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1,
        applyRot3Elim_append_size _ _ hRules.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2]
  unfold Pipeline.peepholeMethodOps
  rw [hPassAll, hPostFold, hChainFold, hRollPickFold]

/-! ## Section 3: O(1) Emit/Parse Split for `preFinal ++ wotsPlusBodyOpsTail` -/

private theorem canonListRel_eq_of_all_exact :
    ∀ {tags : List CanonTag} {vsP vsO : List Value},
      tags.all (· == .exact) = true → CanonListRel tags vsP vsO → vsP = vsO
  | [], [], [], _, _ => rfl
  | [], [], _ :: _, _, h => False.elim h
  | [], _ :: _, [], _, h => False.elim h
  | [], _ :: _, _ :: _, _, h => False.elim h
  | _ :: _, [], _, _, h => False.elim h
  | _ :: _, _ :: _, [], _, h => False.elim h
  | t :: ts, vP :: rP, vO :: rO, hAll, ⟨hV, hR⟩ => by
      simp only [List.all_cons, Bool.and_eq_true, beq_iff_eq] at hAll
      rcases hAll with ⟨rfl, hAllR⟩
      rw [hV, canonListRel_eq_of_all_exact hAllR hR]

private theorem wotsTail_emit_head_notPR :
    ∀ b bs', (Emit.emitOpsFast wotsPlusBodyOpsTail).toList = b :: bs' → b ≠ 0x79 ∧ b ≠ 0x7a := by
  intro b bs' h
  rw [← Emit.EmitFastProof.emitOps_eq_emitOpsFast] at h
  obtain ⟨rest, hTail⟩ := wotsPlusBodyOpsTail_head
  rw [hTail] at h
  have hCons : (Emit.emitOps (.opcode "OP_SIZE" :: rest)).toList =
      (0x82 : UInt8) :: (Emit.emitOps rest).toList := by
    change (Emit.emitStackOp (.opcode "OP_SIZE") ++ Emit.emitOps rest).toList = _
    rw [Script.Parse.ByteArray.toList_append,
        show (Emit.emitStackOp (.opcode "OP_SIZE")).toList = [0x82] by
          have hOp : Script.opcodeByName? "OP_SIZE" = some 0x82 := by decide
          simp only [Emit.emitStackOp, hOp]
          exact Script.Parse.ByteArray.toList_mk_singleton 0x82]
    rfl
  rw [hCons] at h
  cases h
  exact ⟨by decide, by decide⟩

private theorem canonListRel_replicate_exact_wots : ∀ (vs : List Value),
    CanonListRel (List.replicate vs.length .exact) vs vs
  | [] => trivial
  | _ :: rest => ⟨rfl, canonListRel_replicate_exact_wots rest⟩

/-- **O(1) Emit/Parse/Eval round-trip for `preFinal ++ wotsPlusBodyOpsTail`:**
When `preFinal` satisfies `compEmittableOpsExt` and `checkCanonOps` ends in
all-`.exact` tags on both stack and altstack, parsing and running
`Emit.emitOpsFast (preFinal ++ wotsPlusBodyOpsTail)` is unconditionally
`stackResultEquiv` to `runOps (preFinal ++ wotsPlusBodyOpsTail)`. -/
theorem runParsedBytes_emitOpsFast_append_wotsPlusBodyOpsTail
    (preFinal : List StackOp) (nParams : Nat) (tagsMid altMid : List CanonTag)
    (hEmit : compEmittableOpsExt preFinal = true)
    (hCanon : checkCanonOps preFinal (List.replicate nParams .exact) [] = some (tagsMid, altMid))
    (hTagsExact : tagsMid.all (· == .exact) = true)
    (hAltExact : altMid.all (· == .exact) = true)
    (s : StackState) (hLen : s.stack.length = nParams) (hAlt : s.altstack = []) :
    stackResultEquiv
      (Pipeline.Soundness.runParsedBytes (Emit.emitOpsFast (preFinal ++ wotsPlusBodyOpsTail)) s)
      (runOps (preFinal ++ wotsPlusBodyOpsTail) s) := by
  unfold Pipeline.Soundness.runParsedBytes
  rw [parseScript_emitOpsFast_append_of_compEmittableExt preFinal wotsPlusBodyOpsTail wotsPlusBodyOpsTailParsed
        hEmit wotsTail_emit_head_notPR parseScript_emitOpsFast_wotsPlusBodyOpsTail]
  dsimp only
  rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append]
  have hRel0 : CanonStateRel (List.replicate nParams .exact) [] s s := by
    refine ⟨?_, ?_, rfl, rfl, rfl⟩
    · rw [← hLen]; exact canonListRel_replicate_exact_wots s.stack
    · simp [hAlt, CanonListRel]
  have hPre := runOps_canonOpsExt_of_checkCanonOps preFinal (List.replicate nParams .exact) []
    tagsMid altMid s s hCanon hRel0
  cases hP : runOps (canonOpsExt preFinal) s with
  | error e1 =>
      cases hO : runOps preFinal s with
      | error e2 => trivial
      | ok sO => rw [hP, hO] at hPre; exact False.elim hPre
  | ok sP =>
      cases hO : runOps preFinal s with
      | error e2 => rw [hP, hO] at hPre; exact False.elim hPre
      | ok sO =>
          rw [hP, hO] at hPre
          have hStateEq : sP = sO := by
            rcases hPre with ⟨hStk, hAltR, hOut, hPr, hPreI⟩
            have h1 := canonListRel_eq_of_all_exact hTagsExact hStk
            have h2 := canonListRel_eq_of_all_exact hAltExact hAltR
            cases sP; cases sO; simp only at h1 h2 hOut hPr hPreI
            subst h1; subst h2; subst hOut; subst hPr; subst hPreI; rfl
          dsimp only
          rw [hStateEq, oe_wotsPlusBodyOpsTail sO]
          cases runOps wotsPlusBodyOpsTail sO <;> simp [stackResultEquiv]

/-! ## Section 4: Lowering & End-to-End Decidable Gate for WOTS+-Tail Contracts -/

private theorem lowerValueP_call_verifyWOTSPlus
    (progMethods : List ANFMethod) (props : List ANFProperty)
    (budget idx : Nat) (lastUses : List (String × Nat))
    (outerProtected localBindings : List String) (constInts : List (String × Int))
    (sm : StackMap) (bn mRef sRef pkRef : String)
    (rawSlots : List String) (insideBranch : Bool)
    (arrayElems : List (String × List String)) :
    Lower.lowerValueP progMethods props budget idx lastUses outerProtected
      localBindings constInts sm bn (.call "verifyWOTSPlus" [mRef, sRef, pkRef])
      rawSlots insideBranch arrayElems =
    (let (ops, sm') := Lower.lowerVerifyWotsPlusOpsLive sm bn mRef sRef pkRef idx lastUses outerProtected
     (ops, sm', localBindings)) := by
  unfold Lower.lowerValueP Lower.isExtractor
  simp [show "verifyWOTSPlus".startsWith "extract" = false by decide +kernel]

/-- Static checker + O(1) prefix-op extractor for a single-public-method contract
ending in `bnW = verifyWOTSPlus(mRef, sRef, pkRef); bnA = assert(bnW)` with
empty residual stack (`sm3.popN 3 = []`). Returns the small prefix op list
`preLower` such that `(Lower.lowerMethod ...).ops = preLower ++ wotsPlusBodyOpsTail`. -/
def checkWotsTailMethodPre (p : ANFProgram) (m : ANFMethod) : Option (List StackOp) :=
  if !m.isPublic then none
  else if Lower.programNeedsScriptLevelCodeSeparator p.methods p.properties m then none
  else if Lower.bindingsUseCheckPreimage m.body then none
  else if Lower.bodyEndsInIf m.body then none
  else if !(Lower.collectRawSlots m.body).isEmpty then none
  else if m.params.any (fun q => Lower.shadowsMutableProp p.properties q.name) then none
  else if !(ANF.Eval.callDepth1Bindings p.methods m.body) then none
  else
    match initialParamTypes? m.params with
    | none => none
    | some Γ0 =>
        match m.body.reverse with
        | (.mk bnA (.assert refA) _) :: (.mk bnW (.call "verifyWOTSPlus" [mRef, sRef, pkRef]) _) :: revPref =>
            if refA != bnW then none
            else
              let paramNames := m.params.map (·.name)
              if paramNames.contains bnW || paramNames.contains bnA then none
              else
                let prefixBs := revPref.reverse
                let sm0 : StackMap := (m.params.map (fun q => some q.name)).reverse
                let tags0 : List SlotTag := List.replicate sm0.length .ref
                let lastUses := Lower.computeLastUses m.body
                let localBindings := m.body.map (·.name)
                let constInts := Lower.collectConstInts m.body
                let rawSlots := Lower.collectRawSlots m.body
                let arrayElems := Lower.arrayElemsOf m.body
                match checkBindingsCF p.methods p.properties paramNames Lower.defaultInlineBudget 0
                        lastUses [] localBindings constInts rawSlots false arrayElems
                        sm0 tags0 Γ0 Γ0 prefixBs with
                | none => none
                | some stPre =>
                    let idxW := prefixBs.length
                    match stPre.sm.depth? mRef, lookupType stPre.Γ mRef, lookupType stPre.Γ sRef, lookupType stPre.Γ pkRef with
                    | some d0, some .tBytes, some .tBytes, some .tBytes =>
                        if stPre.tags[d0]? != some .ref then none
                        else
                          let allArgs := [mRef, sRef, pkRef]
                          let c0 := Lower.operandConsume lastUses [] mRef allArgs idxW
                          let p0 := Lower.loadRefOperand stPre.sm mRef allArgs idxW lastUses []
                          let t0 := bringToTopTags stPre.tags d0 .ref c0
                          match p0.2.depth? sRef with
                          | none => none
                          | some d1 =>
                              if t0[d1]? != some .ref then none
                              else
                                let c1 := Lower.operandConsume lastUses [] sRef allArgs idxW
                                let p1 := Lower.loadRefOperand p0.2 sRef allArgs idxW lastUses []
                                let t1 := bringToTopTags t0 d1 .ref c1
                                match p1.2.depth? pkRef with
                                | none => none
                                | some d2 =>
                                    if t1[d2]? != some .ref then none
                                    else
                                      let p2 := Lower.loadRefOperand p1.2 pkRef allArgs idxW lastUses []
                                      if !(p2.2.popN 3).isEmpty then none
                                      else
                                        let rPref := Lower.lowerBindingsP p.methods p.properties
                                          Lower.defaultInlineBudget 0 lastUses [] localBindings
                                          constInts sm0 prefixBs rawSlots false arrayElems
                                        some (rPref.1 ++ p0.1 ++ p1.1 ++ p2.1 ++ [.rot])
                    | _, _, _, _ => none
        | _ => none

private theorem initialParamTypes?_mem_wots {params : List ANFParam} {Γ : List (String × ValType)}
    (hΓ : initialParamTypes? params = some Γ) :
    ∀ kv ∈ Γ, kv.1 ∈ params.map (·.name) := by
  induction params generalizing Γ with
  | nil => simp [initialParamTypes?] at hΓ; subst hΓ; intro kv h; cases h
  | cons q qs ih =>
      unfold initialParamTypes? at hΓ
      simp only [List.mapM_cons, Bind.bind, Option.bind] at hΓ
      cases hq : anfTypeToValType q.type with
      | none => simp [hq] at hΓ
      | some tq =>
          simp only [hq, Option.map_some] at hΓ
          cases hqr : qs.mapM (fun p => (anfTypeToValType p.type).map (p.name, ·)) with
          | none => simp [hqr] at hΓ
          | some Γr =>
              simp only [hqr, pure, Option.some.injEq] at hΓ; subst hΓ
              intro kv hkv
              rcases List.mem_cons.mp hkv with rfl | hmem
              · simp
              · exact List.mem_cons_of_mem _ (ih hqr kv hmem)

private theorem lowerMethod_wotsTail_and_acceptAgrees
    (hSha32 : ∀ b, (ANF.Eval.Crypto.sha256 b).size = 32)
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType))
    (preLower : List StackOp)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hChk : checkWotsTailMethodPre p m = some preLower)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    (Lower.lowerMethod p.methods p.properties m).ops = preLower ++ wotsPlusBodyOpsTail ∧
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (runOps (preLower ++ wotsPlusBodyOpsTail) initialStack) := by
  unfold checkWotsTailMethodPre at hChk
  cases hPub : m.isPublic with
  | false => simp [hPub] at hChk
  | true =>
      cases hSL : Lower.programNeedsScriptLevelCodeSeparator p.methods p.properties m with
      | true => simp [hPub, hSL] at hChk
      | false =>
          cases hPre : Lower.bindingsUseCheckPreimage m.body with
          | true => simp [hPub, hSL, hPre] at hChk
          | false =>
              cases hEndIf : Lower.bodyEndsInIf m.body with
              | true => simp [hPub, hSL, hPre, hEndIf] at hChk
              | false =>
                  cases hRaw : (Lower.collectRawSlots m.body).isEmpty with
                  | false => simp only [hPub, hSL, hPre, hEndIf, hRaw, Bool.not_true, Bool.not_false, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
                  | true =>
                      cases hShad : m.params.any (fun q => Lower.shadowsMutableProp p.properties q.name) with
                      | true => simp only [hPub, hSL, hPre, hEndIf, hRaw, hShad, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
                      | false =>
                          have hD1 : ANF.Eval.callDepth1Bindings p.methods m.body = true := by
                            cases h : ANF.Eval.callDepth1Bindings p.methods m.body with
                            | true => rfl
                            | false => simp only [hPub, hSL, hPre, hEndIf, hRaw, hShad, h, Bool.not_true, Bool.not_false, Bool.false_eq_true, ↓reduceIte] at hChk; cases hChk
                          simp only [hPub, hSL, hPre, hEndIf, hRaw, hShad, hD1, hΓ0,
                            Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hChk
                          cases hRev : m.body.reverse with
                          | nil => simp [hRev] at hChk
                          | cons bLast rest1 =>
                              cases bLast with | mk bnA valA locA =>
                              cases valA with
                              | assert refA =>
                                  cases rest1 with
                                  | nil => simp [hRev] at hChk
                                  | cons bWots revPref =>
                                      cases bWots with | mk bnW valW locW =>
                                      cases valW with
                                      | call funcW argsW =>
                                          by_cases hFn : funcW = "verifyWOTSPlus"
                                          · subst hFn
                                            cases argsW with
                                            | nil => simp [hRev] at hChk
                                            | cons mRef r1 => cases r1 with
                                              | nil => simp [hRev] at hChk
                                              | cons sRef r2 => cases r2 with
                                                | nil => simp [hRev] at hChk
                                                | cons pkRef r3 => cases r3 with
                                                  | cons _ _ => simp [hRev] at hChk
                                                  | nil =>
                                                      simp only [hRev] at hChk
                                                      by_cases hRefNe : (refA != bnW) = true
                                                      · simp [hRefNe] at hChk
                                                      · have hRefEq : refA = bnW := by
                                                          simp only [bne_iff_ne, ne_eq, Decidable.not_not] at hRefNe
                                                          exact hRefNe
                                                        subst refA
                                                        simp only [hRefNe, Bool.false_eq_true, ↓reduceIte] at hChk
                                                        let paramNames := m.params.map (·.name)
                                                        by_cases hNP : (paramNames.contains bnW || paramNames.contains bnA) = true
                                                        · simp only [paramNames, hNP, ↓reduceIte] at hChk; cases hChk
                                                        · simp only [paramNames, hNP, Bool.false_eq_true, ↓reduceIte] at hChk
                                                          let prefixBs := revPref.reverse
                                                          have hBodyEq : m.body = prefixBs ++
                                                              [⟨bnW, .call "verifyWOTSPlus" [mRef, sRef, pkRef], locW⟩,
                                                               ⟨bnA, .assert bnW, locA⟩] := by
                                                            have h1 := congrArg List.reverse hRev
                                                            simp only [List.reverse_reverse, List.reverse_cons, List.append_assoc] at h1
                                                            exact h1
                                                          let sm0 : StackMap := (m.params.map (fun q => some q.name)).reverse
                                                          let tags0 : List SlotTag := List.replicate sm0.length .ref
                                                          let lastUses := Lower.computeLastUses m.body
                                                          let localBindings := m.body.map (·.name)
                                                          let constInts := Lower.collectConstInts m.body
                                                          let rawSlots := Lower.collectRawSlots m.body
                                                          let arrayElems := Lower.arrayElemsOf m.body
                                                          cases hPrefChk : checkBindingsCF p.methods p.properties paramNames
                                                                  Lower.defaultInlineBudget 0 lastUses [] localBindings
                                                                  constInts rawSlots false arrayElems sm0 tags0 Γ0 Γ0 prefixBs with
                                                          | none =>
                                                              simp only [prefixBs, paramNames, sm0, tags0, lastUses, localBindings,
                                                                constInts, rawSlots, arrayElems, hPrefChk] at hChk; cases hChk
                                                          | some stPre =>
                                                              simp only [prefixBs, paramNames, sm0, tags0, lastUses, localBindings,
                                                                constInts, rawSlots, arrayElems, hPrefChk] at hChk
                                                              cases hd0 : stPre.sm.depth? mRef with
                                                              | none => simp [hd0] at hChk
                                                              | some d0 =>
                                                                  cases ht0 : lookupType stPre.Γ mRef with
                                                                  | none => simp [hd0, ht0] at hChk
                                                                  | some ty0 => cases ty0 with
                                                                    | tInt | tBool => simp [hd0, ht0] at hChk
                                                                    | tBytes =>
                                                                        cases ht1 : lookupType stPre.Γ sRef with
                                                                        | none => simp [hd0, ht0, ht1] at hChk
                                                                        | some ty1 => cases ty1 with
                                                                          | tInt | tBool => simp [hd0, ht0, ht1] at hChk
                                                                          | tBytes =>
                                                                              cases ht2 : lookupType stPre.Γ pkRef with
                                                                              | none => simp [hd0, ht0, ht1, ht2] at hChk
                                                                              | some ty2 => cases ty2 with
                                                                                | tInt | tBool => simp [hd0, ht0, ht1, ht2] at hChk
                                                                                | tBytes =>
                                                                                    simp only [hd0, ht0, ht1, ht2] at hChk
                                                                                    cases hTag0 : (stPre.tags[d0]? != some .ref) with
                                                                                    | true => simp [hTag0] at hChk
                                                                                    | false =>
                                                                                        have hTag0Eq : stPre.tags[d0]? = some .ref := by
                                                                                          simp only [bne_eq_false_iff_eq] at hTag0; exact hTag0
                                                                                        simp only [hTag0, Bool.false_eq_true, ↓reduceIte] at hChk
                                                                                        let idxW := prefixBs.length
                                                                                        let allArgs := [mRef, sRef, pkRef]
                                                                                        let c0 := Lower.operandConsume lastUses [] mRef allArgs idxW
                                                                                        let p0 := Lower.loadRefOperand stPre.sm mRef allArgs idxW lastUses []
                                                                                        let t0 := bringToTopTags stPre.tags d0 .ref c0
                                                                                        cases hd1 : p0.2.depth? sRef with
                                                                                        | none =>
                                                                                            simp only [idxW, prefixBs, allArgs, c0, p0, lastUses] at hd1
                                                                                            simp only [hd1] at hChk; cases hChk
                                                                                        | some d1 =>
                                                                                            have hd1' : (Lower.loadRefOperand stPre.sm mRef [mRef, sRef, pkRef] revPref.reverse.length (Lower.computeLastUses m.body) []).2.depth? sRef = some d1 := hd1
                                                                                            simp only [hd1'] at hChk
                                                                                            cases hTag1 : (t0[d1]? != some .ref) with
                                                                                            | true =>
                                                                                                simp only [t0, c0, idxW, prefixBs, allArgs, lastUses] at hTag1
                                                                                                simp only [hTag1, ↓reduceIte] at hChk; cases hChk
                                                                                            | false =>
                                                                                                have hTag1Eq : t0[d1]? = some .ref := by
                                                                                                  simp only [bne_eq_false_iff_eq] at hTag1; exact hTag1
                                                                                                have hTag1' : ((bringToTopTags stPre.tags d0 .ref (Lower.operandConsume (Lower.computeLastUses m.body) [] mRef [mRef, sRef, pkRef] revPref.reverse.length))[d1]? != some .ref) = false := hTag1
                                                                                                simp only [hTag1', Bool.false_eq_true, ↓reduceIte] at hChk
                                                                                                let c1 := Lower.operandConsume lastUses [] sRef allArgs idxW
                                                                                                let p1 := Lower.loadRefOperand p0.2 sRef allArgs idxW lastUses []
                                                                                                let t1 := bringToTopTags t0 d1 .ref c1
                                                                                                cases hd2 : p1.2.depth? pkRef with
                                                                                                | none =>
                                                                                                    simp only [p1, p0, idxW, prefixBs, allArgs, lastUses] at hd2
                                                                                                    simp only [hd2] at hChk; cases hChk
                                                                                                | some d2 =>
                                                                                                    have hd2' : (Lower.loadRefOperand (Lower.loadRefOperand stPre.sm mRef [mRef, sRef, pkRef] revPref.reverse.length (Lower.computeLastUses m.body) []).2 sRef [mRef, sRef, pkRef] revPref.reverse.length (Lower.computeLastUses m.body) []).2.depth? pkRef = some d2 := hd2
                                                                                                    simp only [hd2'] at hChk
                                                                                                    cases hTag2 : (t1[d2]? != some .ref) with
                                                                                                    | true =>
                                                                                                        simp only [t1, t0, c1, c0, idxW, prefixBs, allArgs, lastUses] at hTag2
                                                                                                        simp only [hTag2, ↓reduceIte] at hChk; cases hChk
                                                                                                    | false =>
                                                                                                        have hTag2Eq : t1[d2]? = some .ref := by
                                                                                                          simp only [bne_eq_false_iff_eq] at hTag2; exact hTag2
                                                                                                        have hTag2' : ((bringToTopTags (bringToTopTags stPre.tags d0 .ref (Lower.operandConsume (Lower.computeLastUses m.body) [] mRef [mRef, sRef, pkRef] revPref.reverse.length)) d1 .ref (Lower.operandConsume (Lower.computeLastUses m.body) [] sRef [mRef, sRef, pkRef] revPref.reverse.length))[d2]? != some .ref) = false := hTag2
                                                                                                        simp only [hTag2', Bool.false_eq_true, ↓reduceIte] at hChk
                                                                                                        let p2 := Lower.loadRefOperand p1.2 pkRef allArgs idxW lastUses []
                                                                                                        cases hEmp : (p2.2.popN 3).isEmpty with
                                                                                                        | false =>
                                                                                                            simp only [p2, p1, p0, idxW, prefixBs, allArgs, lastUses] at hEmp
                                                                                                            simp only [hEmp, Bool.not_false, ↓reduceIte] at hChk; cases hChk
                                                                                                        | true =>
                                                                                                            have hEmp' : ((Lower.loadRefOperand (Lower.loadRefOperand (Lower.loadRefOperand stPre.sm mRef [mRef, sRef, pkRef] revPref.reverse.length (Lower.computeLastUses m.body) []).2 sRef [mRef, sRef, pkRef] revPref.reverse.length (Lower.computeLastUses m.body) []).2 pkRef [mRef, sRef, pkRef] revPref.reverse.length (Lower.computeLastUses m.body) []).2.popN 3).isEmpty = true := hEmp
                                                                                                            simp only [hEmp', Bool.not_true, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at hChk
                                                                                                            change _ = preLower at hChk
                                                                                                            subst hChk
                                                                                                            have hPop3Nil : p2.2.popN 3 = [] := List.isEmpty_iff.mp hEmp
                                                                                                            -- 1. Prove exact lowered op-list shape `preLower ++ wotsPlusBodyOpsTail`.
                                                                                                            let rPref := Lower.lowerBindingsP p.methods p.properties
                                                                                                              Lower.defaultInlineBudget 0 lastUses [] localBindings
                                                                                                              constInts sm0 prefixBs rawSlots false arrayElems
                                                                                                            have hSplit1 := lowerBindingsP_append_singleton_cf p.methods p.properties
                                                                                                              paramNames Lower.defaultInlineBudget lastUses [] constInts
                                                                                                              rawSlots false arrayElems prefixBs
                                                                                                              ⟨bnW, .call "verifyWOTSPlus" [mRef, sRef, pkRef], locW⟩
                                                                                                              0 localBindings sm0 tags0 Γ0 Γ0 stPre hPrefChk
                                                                                                            have hPrefSm := lowerBindingsP_sm_eq_of_checkCF p.methods p.properties
                                                                                                              paramNames Lower.defaultInlineBudget 0 lastUses [] localBindings
                                                                                                              constInts rawSlots false arrayElems sm0 tags0 Γ0 Γ0 prefixBs stPre hPrefChk
                                                                                                            have hLower2 : ∀ sm' lb',
                                                                                                                Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                                                                                                                  idxW lastUses [] lb' constInts sm'
                                                                                                                  [⟨bnW, .call "verifyWOTSPlus" [mRef, sRef, pkRef], locW⟩,
                                                                                                                   ⟨bnA, .assert bnW, locA⟩]
                                                                                                                  rawSlots false arrayElems =
                                                                                                                (let (wOps, wSm, lb1) := Lower.lowerValueP p.methods p.properties
                                                                                                                   Lower.defaultInlineBudget idxW lastUses [] lb' constInts sm'
                                                                                                                   bnW (.call "verifyWOTSPlus" [mRef, sRef, pkRef]) rawSlots false arrayElems
                                                                                                                 let (aOps, aSm, _) := Lower.lowerValueP p.methods p.properties
                                                                                                                   Lower.defaultInlineBudget (idxW + 1) lastUses [] lb1 constInts wSm
                                                                                                                   bnA (.assert bnW) rawSlots false arrayElems
                                                                                                                 (wOps ++ aOps, aSm)) := by
                                                                                                              intro sm' lb'
                                                                                                              rw [Lower.lowerBindingsP]; dsimp only
                                                                                                              rw [Lower.lowerBindingsP]; dsimp only
                                                                                                              rw [Lower.lowerBindingsP]; simp
                                                                                                            -- Split `lowerBindingsP ... (prefixBs ++ [bW, bA])`.
                                                                                                            have hApp2 : ∀ (bs1 bs2 : List ANFBinding) (idx0 : Nat) (lb0 : List String) (smStart : StackMap) (tgStart : List SlotTag) (G0 GP0 : List (String × ValType)) (st1 : CFAbstract),
                                                                                                                checkBindingsCF p.methods p.properties paramNames Lower.defaultInlineBudget idx0
                                                                                                                  lastUses [] lb0 constInts rawSlots false arrayElems smStart tgStart G0 GP0 bs1 = some st1 →
                                                                                                                Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget idx0
                                                                                                                  lastUses [] lb0 constInts smStart (bs1 ++ bs2) rawSlots false arrayElems =
                                                                                                                (let r1 := Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget idx0
                                                                                                                   lastUses [] lb0 constInts smStart bs1 rawSlots false arrayElems
                                                                                                                 let r2 := Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget (idx0 + bs1.length)
                                                                                                                   lastUses [] st1.lb constInts st1.sm bs2 rawSlots false arrayElems
                                                                                                                 (r1.1 ++ r2.1, r2.2)) := by
                                                                                                              intro bs1
                                                                                                              induction bs1 with
                                                                                                              | nil =>
                                                                                                                  intro bs2 idx0 lb0 smStart tgStart G0 GP0 st1 hc
                                                                                                                  simp only [checkBindingsCF, Option.some.injEq] at hc; subst hc
                                                                                                                  simp [Lower.lowerBindingsP]
                                                                                                              | cons b0 br ih =>
                                                                                                                  intro bs2 idx0 lb0 smStart tgStart G0 GP0 st1 hc
                                                                                                                  rcases b0 with ⟨n0, v0, l0⟩
                                                                                                                  unfold checkBindingsCF at hc
                                                                                                                  cases hcv : checkValueCF p.methods p.properties paramNames Lower.defaultInlineBudget idx0
                                                                                                                          lastUses [] lb0 constInts rawSlots false arrayElems smStart tgStart G0 GP0 n0 v0 with
                                                                                                                  | none => simp [hcv] at hc
                                                                                                                  | some stMid0 =>
                                                                                                                      simp only [hcv] at hc
                                                                                                                      have ⟨hSm0, hLb0⟩ := lowerValueP_sm_eq_of_checkCF p.methods p.properties paramNames
                                                                                                                        Lower.defaultInlineBudget idx0 lastUses [] lb0 constInts rawSlots false arrayElems
                                                                                                                        smStart tgStart G0 GP0 n0 v0 stMid0 hcv
                                                                                                                      simp only [List.cons_append, List.length_cons]
                                                                                                                      rw [Lower.lowerBindingsP, Lower.lowerBindingsP]
                                                                                                                      dsimp only
                                                                                                                      rw [hSm0, hLb0, ih bs2 (idx0 + 1) stMid0.lb stMid0.sm stMid0.tags stMid0.Γ stMid0.ΓP st1 hc]
                                                                                                                      simp [Nat.add_assoc, Nat.add_comm 1, List.append_assoc]
                                                                                                            have hWotsLow := lowerValueP_call_verifyWOTSPlus p.methods p.properties
                                                                                                              Lower.defaultInlineBudget idxW lastUses [] stPre.lb constInts stPre.sm
                                                                                                              bnW mRef sRef pkRef rawSlots false arrayElems
                                                                                                            have hWotsSm : (Lower.lowerVerifyWotsPlusOpsLive stPre.sm bnW mRef sRef pkRef idxW lastUses []).2 = [some bnW] := by
                                                                                                              unfold Lower.lowerVerifyWotsPlusOpsLive
                                                                                                              change (p2.2.popN 3).push bnW = [some bnW]
                                                                                                              rw [hPop3Nil]; rfl
                                                                                                            have hLastUseBnW : Lower.isLastUse lastUses bnW (idxW + 1) = true := by
                                                                                                              have hLastA : m.body.getLast? = some ⟨bnA, .assert bnW, locA⟩ := by
                                                                                                                rw [← List.head?_reverse, hRev]; rfl
                                                                                                              -- `computeLastUses` records `bnW` at index `idxW + 1` (the final binding).
                                                                                                              have hGo : ∀ (bs : List ANFBinding) (acc : List (String × Nat)) (k : Nat),
                                                                                                                  Lower.lastUsesLookup (Lower.computeLastUses.go acc k (bs ++ [⟨bnA, .assert bnW, locA⟩])) bnW = some (k + bs.length) := by
                                                                                                                intro bs
                                                                                                                induction bs with
                                                                                                                | nil =>
                                                                                                                    intro acc k
                                                                                                                    simp only [List.nil_append, List.length_nil, Nat.add_zero,
                                                                                                                      Lower.computeLastUses.go, Lower.collectRefs, List.foldl_cons, List.foldl_nil]
                                                                                                                    -- `lastUsesUpdate acc bnW k` maps `bnW` to `k`.
                                                                                                                    have hUpd : ∀ a, Lower.lastUsesLookup (Lower.lastUsesUpdate a bnW k) bnW = some k := by
                                                                                                                      intro a
                                                                                                                      induction a with
                                                                                                                      | nil => simp [Lower.lastUsesUpdate, Lower.lastUsesLookup]
                                                                                                                      | cons kv kr ihA =>
                                                                                                                          by_cases he : kv.1 = bnW
                                                                                                                          · simp [Lower.lastUsesUpdate, Lower.lastUsesLookup, he]
                                                                                                                          · simp [Lower.lastUsesUpdate, Lower.lastUsesLookup, he, ihA]
                                                                                                                    exact hUpd acc
                                                                                                                | cons x xs ihB =>
                                                                                                                    intro acc k
                                                                                                                    rcases x with ⟨xn, xv, xl⟩
                                                                                                                    simp only [List.cons_append, List.length_cons, Lower.computeLastUses.go]
                                                                                                                    have hRec := ihB ((Lower.collectRefs xv).foldl (init := acc) fun a r => Lower.lastUsesUpdate a r k) (k + 1)
                                                                                                                    simpa [Nat.add_assoc, Nat.add_comm 1] using hRec
                                                                                                              have hBodySplitLast : m.body = (prefixBs ++ [⟨bnW, .call "verifyWOTSPlus" [mRef, sRef, pkRef], locW⟩]) ++ [⟨bnA, .assert bnW, locA⟩] := by
                                                                                                                rw [hBodyEq, List.append_assoc]; rfl
                                                                                                              unfold Lower.isLastUse
                                                                                                              rw [show lastUses = Lower.computeLastUses.go [] 0 m.body from rfl, hBodySplitLast, hGo]
                                                                                                              simp [idxW]
                                                                                                            have hAssertLow :
                                                                                                                Lower.lowerValueP p.methods p.properties Lower.defaultInlineBudget
                                                                                                                  (idxW + 1) lastUses [] stPre.lb constInts [some bnW]
                                                                                                                  bnA (.assert bnW) rawSlots false arrayElems =
                                                                                                                ([.opcode "OP_VERIFY"], [], stPre.lb) := by
                                                                                                              rw [lowerValueP_assert]
                                                                                                              simp [Lower.loadRefLive, Lower.listContains, hLastUseBnW,
                                                                                                                Lower.bringToTop, StackMap.depth?, StackMap.popN]
                                                                                                            have hRawEq :
                                                                                                                Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                                                                                                                  0 lastUses [] localBindings constInts sm0 m.body
                                                                                                                  rawSlots false arrayElems =
                                                                                                                (((rPref.1 ++ p0.1 ++ p1.1 ++ p2.1 ++ [.rot]) ++ wotsPlusBodyOpsTail) ++ [.opcode "OP_VERIFY"], []) := by
                                                                                                              have hArg := congrArg
                                                                                                                (fun bs => Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                                                                                                                  0 lastUses [] localBindings constInts sm0 bs rawSlots false arrayElems)
                                                                                                                hBodyEq
                                                                                                              dsimp only at hArg
                                                                                                              rw [hArg, hApp2 prefixBs _ 0 localBindings sm0 tags0 Γ0 Γ0 stPre hPrefChk]
                                                                                                              dsimp only
                                                                                                              rw [Nat.zero_add, hLower2, hWotsLow]
                                                                                                              dsimp only
                                                                                                              rw [hWotsSm, hAssertLow]
                                                                                                              dsimp only
                                                                                                              unfold Lower.lowerVerifyWotsPlusOpsLive
                                                                                                              rw [wotsPlusBodyOps_eq_rot_cons_tail]
                                                                                                              simp [rPref, p0, p1, p2, allArgs, List.append_assoc]
                                                                                                            have hEndsAssert : Lower.bodyEndsInAssert m.body = true := by
                                                                                                              rw [hBodyEq]
                                                                                                              induction prefixBs with
                                                                                                              | nil => rfl
                                                                                                              | cons x xs ih =>
                                                                                                                  cases xs with
                                                                                                                  | nil => rcases x with ⟨_, xv, _⟩; cases xv <;> simp [Lower.bodyEndsInAssert]
                                                                                                                  | cons y ys => simpa [Lower.bodyEndsInAssert] using ih
                                                                                                            have hLoweredEq : (Lower.lowerMethod p.methods p.properties m).ops =
                                                                                                                (rPref.1 ++ p0.1 ++ p1.1 ++ p2.1 ++ [.rot]) ++ wotsPlusBodyOpsTail := by
                                                                                                              rw [Lower.lowerMethod_of_noShadow p.methods p.properties m hShad]
                                                                                                              unfold Lower.lowerMethodCore
                                                                                                              simp only [hPub, hSL, hPre, hEndIf, hEndsAssert, Bool.and_true, Bool.true_and,
                                                                                                                Bool.and_false, Bool.false_eq_true, ↓reduceIte]
                                                                                                              have hRaw' :
                                                                                                                  Lower.lowerBindingsP p.methods p.properties Lower.defaultInlineBudget
                                                                                                                    0 (Lower.computeLastUses m.body) [] (m.body.map (·.name))
                                                                                                                    (Lower.collectConstInts m.body) (m.params.map (fun x => some x.name)).reverse
                                                                                                                    m.body (Lower.collectRawSlots m.body) false (Lower.arrayElemsOf m.body) =
                                                                                                                  (((rPref.1 ++ p0.1 ++ p1.1 ++ p2.1 ++ [.rot]) ++ wotsPlusBodyOpsTail) ++ [.opcode "OP_VERIFY"], []) := hRawEq
                                                                                                              rw [hRaw']
                                                                                                              have hLastOp : (((rPref.1 ++ p0.1 ++ p1.1 ++ p2.1 ++ [StackOp.rot]) ++ wotsPlusBodyOpsTail) ++ [StackOp.opcode "OP_VERIFY"]).getLast? =
                                                                                                                  some (StackOp.opcode "OP_VERIFY") := List.getLast?_concat
                                                                                                              have hDropLastOp : (((rPref.1 ++ p0.1 ++ p1.1 ++ p2.1 ++ [StackOp.rot]) ++ wotsPlusBodyOpsTail) ++ [StackOp.opcode "OP_VERIFY"]).dropLast =
                                                                                                                  (rPref.1 ++ p0.1 ++ p1.1 ++ p2.1 ++ [StackOp.rot]) ++ wotsPlusBodyOpsTail := by
                                                                                                                rw [List.dropLast_append_of_ne_nil (by simp)]; simp
                                                                                                              dsimp only
                                                                                                              rw [hLastOp, hDropLastOp]
                                                                                                              simp
                                                                                                            refine ⟨hLoweredEq, ?_⟩
                                                                                                            -- 2. Prove `acceptAgrees` by composing prefix simulation + `load_three_operands_live` + `wotsPlusBodyOps_scriptAccepts_eq_anyMeta`.
                                                                                                            have hP0 : TypedParams Γ0 initialAnf :=
                                                                                                              typedParams_of_entry hT hParams (initialParamTypes?_mem_wots hΓ0)
                                                                                                            have ⟨_, hSimRes0⟩ := sim_bindingsCF p.methods p.properties paramNames
                                                                                                              Lower.defaultInlineBudget 0 lastUses [] localBindings
                                                                                                              constInts rawSlots false arrayElems sm0 tags0 Γ0 Γ0 prefixBs
                                                                                                              stPre initialAnf initialStack
                                                                                                              (stackInv_to_live hInv) hT hP0 hProps hParams hPrefChk
                                                                                                            have hPrefD1 : ANF.Eval.callDepth1Bindings p.methods prefixBs = true := by
                                                                                                              have hAllD1 : ANF.Eval.callDepth1Bindings p.methods (prefixBs ++ [⟨bnW, .call "verifyWOTSPlus" [mRef, sRef, pkRef], locW⟩, ⟨bnA, .assert bnW, locA⟩]) = true := by
                                                                                                                rwa [← hBodyEq]
                                                                                                              have hApp : ∀ xs ys, ANF.Eval.callDepth1Bindings p.methods (xs ++ ys) = true → ANF.Eval.callDepth1Bindings p.methods xs = true := by
                                                                                                                intro xs
                                                                                                                induction xs with
                                                                                                                | nil => intro _ _; rfl
                                                                                                                | cons b bs ih =>
                                                                                                                    intro ys h
                                                                                                                    rcases b with ⟨_, bv, _⟩
                                                                                                                    simp only [List.cons_append, ANF.Eval.callDepth1Bindings, Bool.and_eq_true] at h ⊢
                                                                                                                    exact ⟨h.1, ih ys h.2⟩
                                                                                                              exact hApp prefixBs _ hAllD1
                                                                                                            have hSimRes : SimOutcomeCF p.properties paramNames stPre initialStack
                                                                                                                (ANF.Eval.evalBindingsP p.methods initialAnf prefixBs)
                                                                                                                (runOps rPref.1 initialStack) := by
                                                                                                              have hEq : ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf prefixBs =
                                                                                                                  ANF.Eval.evalBindingsP p.methods initialAnf prefixBs :=
                                                                                                                ANF.Eval.evalBindingsPFuel_eq_evalBindingsP (Lower.defaultInlineBudget - 1) p.methods initialAnf prefixBs hPrefD1
                                                                                                              rwa [hEq] at hSimRes0
                                                                                                            have hBodyEval :
                                                                                                                ANF.Eval.evalBindingsP p.methods initialAnf m.body =
                                                                                                                (do let s1 ← ANF.Eval.evalBindingsP p.methods initialAnf prefixBs
                                                                                                                    ANF.Eval.evalBindingsP p.methods s1
                                                                                                                      [⟨bnW, .call "verifyWOTSPlus" [mRef, sRef, pkRef], locW⟩,
                                                                                                                       ⟨bnA, .assert bnW, locA⟩]) := by
                                                                                                              conv => lhs; rw [hBodyEq]
                                                                                                              exact evalBindingsP_append p.methods prefixBs _ initialAnf
                                                                                                            rw [hBodyEval]
                                                                                                            have hOpsReassoc :
                                                                                                                (rPref.1 ++ p0.1 ++ p1.1 ++ p2.1 ++ [.rot]) ++ wotsPlusBodyOpsTail =
                                                                                                                rPref.1 ++ (p0.1 ++ (p1.1 ++ p2.1)) ++ WotsPlus.wotsPlusBodyOps := by
                                                                                                              rw [wotsPlusBodyOps_eq_rot_cons_tail]; simp [List.append_assoc]
                                                                                                            rw [hOpsReassoc]
                                                                                                            rcases hSimRes with ⟨anf1, stk1, hAnf1, hStk1, hInv1, hT1, _, _, _, _, _, _, _⟩ | ⟨e1, e2, hAnfErr, hStkErr⟩
                                                                                                            · rw [hAnf1]
                                                                                                              obtain ⟨vm, hResM, hMatchM⟩ := hT1 mRef .tBytes ht0
                                                                                                              obtain ⟨vs, hResS, hMatchS⟩ := hT1 sRef .tBytes ht1
                                                                                                              obtain ⟨vp, hResP, hMatchP⟩ := hT1 pkRef .tBytes ht2
                                                                                                              rcases vm with _ | _ | msg | _ | _ <;> try exact False.elim hMatchM
                                                                                                              rcases vs with _ | _ | sig | _ | _ <;> try exact False.elim hMatchS
                                                                                                              rcases vp with _ | _ | pk | _ | _ <;> try exact False.elim hMatchP
                                                                                                              obtain ⟨stk3, tail, hRun3, hStk3, _, _, _, _, _⟩ :=
                                                                                                                load_three_operands_live hInv1 hd0 hTag0Eq hResM hResS hResP rfl hd1 hTag1Eq hd2 hTag2Eq
                                                                                                              have hRunWots :
                                                                                                                  runOps (rPref.1 ++ (p0.1 ++ (p1.1 ++ p2.1)) ++ WotsPlus.wotsPlusBodyOps) initialStack =
                                                                                                                  runOps WotsPlus.wotsPlusBodyOps stk3 := by
                                                                                                                rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hStk1]
                                                                                                                dsimp only; rw [hRun3]
                                                                                                              unfold acceptAgrees
                                                                                                              rw [hRunWots]
                                                                                                              cases hStk3C : stk3 with
                                                                                                              | mk st3 alt3 out3 pr3 pre3 =>
                                                                                                                  simp only [hStk3C] at hStk3
                                                                                                                  subst hStk3
                                                                                                                  rw [wotsPlusBodyOps_scriptAccepts_eq_anyMeta hSha32 msg sig pk tail alt3 out3 pr3 pre3]
                                                                                                                  -- Evaluate the 2 tail ANF bindings.
                                                                                                                  simp only [Bind.bind, Except.bind]
                                                                                                                  rw [ANF.Eval.evalBindingsP.eq_2, evalValueP_call]
                                                                                                                  have hCallW : ANF.Eval.callBuiltin? "verifyWOTSPlus" [.vBytes msg, .vBytes sig, .vBytes pk] =
                                                                                                                      .ok (some (.vBool (Crypto.WotsPlusSpec.verifyWOTSPlus ANF.Eval.Crypto.sha256 msg sig pk))) := rfl
                                                                                                                  simp only [List.mapM, List.mapM.loop, List.reverse_cons, List.reverse_nil,
                                                                                                                    List.nil_append, List.cons_append, List.append_assoc,
                                                                                                                    ANF.Eval.lookupRef, hResM, hResS, hResP, hCallW,
                                                                                                                    Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                                                                                  rw [ANF.Eval.evalBindingsP.eq_2, evalValueP_assert]
                                                                                                                  simp only [ANF.Eval.lookupRef, ANF.Eval.State.addBinding,
                                                                                                                    ANF.Eval.State.resolveRef, ANF.Eval.State.lookupBinding,
                                                                                                                    List.find?_cons, beq_self_eq_true, Option.map_some,
                                                                                                                    HOrElse.hOrElse, OrElse.orElse, Option.orElse]
                                                                                                                  cases hVerW : Crypto.WotsPlusSpec.verifyWOTSPlus ANF.Eval.Crypto.sha256 msg sig pk with
                                                                                                                  | true =>
                                                                                                                      simp only [Bind.bind, Except.bind, Pure.pure, Except.pure]
                                                                                                                      rw [ANF.Eval.evalBindingsP.eq_1]
                                                                                                                      simp [Except.toOption]
                                                                                                                  | false => simp [Bind.bind, Except.bind, Except.toOption]
                                                                                                            · unfold acceptAgrees
                                                                                                              rw [hAnfErr]
                                                                                                              have hRunErr : runOps (rPref.1 ++ (p0.1 ++ (p1.1 ++ p2.1)) ++ WotsPlus.wotsPlusBodyOps) initialStack = .error e2 := by
                                                                                                                rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hStkErr]
                                                                                                              rw [hRunErr]
                                                                                                              simp [Bind.bind, Except.bind, Except.toOption]
                                          · simp [hRev, hFn] at hChk
                                      | _ => simp [hRev] at hChk
                              | _ => simp [hRev] at hChk

/-- Structural equality check on `List StackOp` (for peephole no-op fast path). -/
private def wotsPushValEq : PushVal → PushVal → Bool
  | .bigint a, .bigint b => a == b
  | .bool a, .bool b => a == b
  | .bytes a, .bytes b => a.data == b.data
  | _, _ => false

private theorem wotsPushValEq_sound : ∀ {a b : PushVal}, wotsPushValEq a b = true → a = b
  | .bigint a, .bigint b, h => by simp [wotsPushValEq] at h; subst h; rfl
  | .bool a, .bool b, h => by simp [wotsPushValEq] at h; subst h; rfl
  | .bytes ⟨a⟩, .bytes ⟨b⟩, h => by simp [wotsPushValEq] at h; subst h; rfl

mutual
private def wotsStackOpEq : StackOp → StackOp → Bool
  | .push a, .push b => wotsPushValEq a b
  | .dup, .dup => true
  | .swap, .swap => true
  | .roll a, .roll b => a == b
  | .pick a, .pick b => a == b
  | .pickStruct a, .pickStruct b => a == b
  | .drop, .drop => true
  | .nip, .nip => true
  | .over, .over => true
  | .rot, .rot => true
  | .tuck, .tuck => true
  | .opcode a, .opcode b => a == b
  | .ifOp t1 none, .ifOp t2 none => wotsStackOpsEq t1 t2
  | .ifOp t1 (some e1), .ifOp t2 (some e2) => wotsStackOpsEq t1 t2 && wotsStackOpsEq e1 e2
  | .placeholder i1 n1, .placeholder i2 n2 => (i1 == i2) && (n1 == n2)
  | .pushCodesepIndex, .pushCodesepIndex => true
  | .rawBytes a, .rawBytes b => a.data == b.data
  | _, _ => false

private def wotsStackOpsEq : List StackOp → List StackOp → Bool
  | [], [] => true
  | a :: as, b :: bs => wotsStackOpEq a b && wotsStackOpsEq as bs
  | _, _ => false
end

mutual
private theorem wotsStackOpEq_sound : ∀ (a b : StackOp), wotsStackOpEq a b = true → a = b
  | .push x, .push y, h => congrArg StackOp.push (wotsPushValEq_sound h)
  | .dup, .dup, _ => rfl
  | .swap, .swap, _ => rfl
  | .roll x, .roll y, h => by simp [wotsStackOpEq] at h; subst h; rfl
  | .pick x, .pick y, h => by simp [wotsStackOpEq] at h; subst h; rfl
  | .pickStruct x, .pickStruct y, h => by simp [wotsStackOpEq] at h; subst h; rfl
  | .drop, .drop, _ => rfl
  | .nip, .nip, _ => rfl
  | .over, .over, _ => rfl
  | .rot, .rot, _ => rfl
  | .tuck, .tuck, _ => rfl
  | .opcode x, .opcode y, h => by simp [wotsStackOpEq] at h; subst h; rfl
  | .ifOp t1 none, .ifOp t2 none, h => congrArg (StackOp.ifOp · none) (wotsStackOpsEq_sound t1 t2 h)
  | .ifOp t1 (some e1), .ifOp t2 (some e2), h => by
      simp only [wotsStackOpEq, Bool.and_eq_true] at h
      rw [wotsStackOpsEq_sound t1 t2 h.1, wotsStackOpsEq_sound e1 e2 h.2]
  | .placeholder i1 n1, .placeholder i2 n2, h => by
      simp [wotsStackOpEq] at h; obtain ⟨rfl, rfl⟩ := h; rfl
  | .pushCodesepIndex, .pushCodesepIndex, _ => rfl
  | .rawBytes ⟨x⟩, .rawBytes ⟨y⟩, h => by simp [wotsStackOpEq] at h; subst h; rfl
termination_by a _ => sizeOf a
decreasing_by all_goals simp_wf; try omega

private theorem wotsStackOpsEq_sound : ∀ (xs ys : List StackOp), wotsStackOpsEq xs ys = true → xs = ys
  | [], [], _ => rfl
  | a :: as, b :: bs, h => by
      simp only [wotsStackOpsEq, Bool.and_eq_true] at h
      rw [wotsStackOpEq_sound a b h.1, wotsStackOpsEq_sound as bs h.2]
termination_by xs _ => sizeOf xs
decreasing_by all_goals simp_wf; try omega
end

private def distinctNamesWots : List String → Bool
  | [] => true
  | x :: xs => !(xs.contains x) && distinctNamesWots xs

private theorem wotsStackMatchesTypes_of_entry
    (params : List ANFParam) (Γ0 : List (String × ValType))
    (anf : ANF.Eval.State) (stk : StackState)
    (hΓ0 : initialParamTypes? params = some Γ0)
    (hDist : distinctNamesWots (params.map (·.name)) = true)
    (hInv : StackInv (params.map (fun q => some q.name)).reverse anf stk)
    (hT : TypedEnv Γ0 anf) :
    StackMatchesTypes stk.stack (Γ0.map Prod.snd).reverse := by
  have hAux : ∀ (ps : List ANFParam) (Γ : List (String × ValType)),
      initialParamTypes? ps = some Γ → distinctNamesWots (ps.map (·.name)) = true →
      Γ.length = ps.length ∧
      (∀ (i : Nat) (q : ANFParam) (t : ValType),
        ps[i]? = some q → (Γ.map Prod.snd)[i]? = some t → lookupType Γ q.name = some t) := by
    intro ps; induction ps with
    | nil => intro Γ h _; simp [initialParamTypes?] at h; subst h; exact ⟨rfl, fun _ _ _ hq _ => by cases hq⟩
    | cons p ps ih =>
        intro Γ h hD
        unfold initialParamTypes? at h
        simp only [List.mapM_cons, Bind.bind, Option.bind] at h
        cases hTy : anfTypeToValType p.type with
        | none => simp [hTy] at h
        | some t0 =>
            simp only [hTy, Option.map_some] at h
            cases hRest : ps.mapM (fun q => (anfTypeToValType q.type).map (q.name, ·)) with
            | none => simp [hRest] at h
            | some Γr =>
                simp only [hRest, pure, Option.some.injEq] at h; subst h
                simp only [List.map_cons, distinctNamesWots, Bool.and_eq_true, Bool.not_eq_true'] at hD
                have ⟨hLenR, hAllR⟩ := ih Γr hRest hD.2
                refine ⟨by simp [hLenR], fun i q t hq ht => ?_⟩
                cases i with
                | zero => simp only [List.map_cons, List.getElem?_cons_zero, Option.some.injEq] at hq ht; subst hq; subst ht; simp [lookupType]
                | succ j =>
                    simp only [List.map_cons, List.getElem?_cons_succ] at hq ht
                    have hMemQ : q.name ∈ ps.map (·.name) := List.mem_map.mpr ⟨q, List.mem_of_getElem? hq, rfl⟩
                    have hNe : p.name ≠ q.name := fun heq => by
                      rw [← heq] at hMemQ; have hC := List.contains_iff_mem.mpr hMemQ; rw [hC] at hD; cases hD.1
                    have hbeq : (p.name == q.name) = false := beq_false_of_ne hNe
                    unfold lookupType; simp only [List.find?_cons, hbeq]; exact hAllR j q t hq ht
  obtain ⟨hLenΓ, hLookup⟩ := hAux params Γ0 hΓ0 hDist
  have hLenStk : stk.stack.length = (Γ0.map Prod.snd).reverse.length := by rw [hInv.lenEq]; simp [hLenΓ]
  have hOfAll : ∀ (vs : List Value) (ts : List ValType), vs.length = ts.length →
      (∀ (i : Nat) (t : ValType), ts[i]? = some t → ∃ v, vs[i]? = some v ∧ valMatchesType v t) → StackMatchesTypes vs ts := by
    intro vs; induction vs with
    | nil => intro ts hl _; cases ts with | nil => trivial | cons _ _ => simp at hl
    | cons v vs ih =>
        intro ts hl ha; cases ts with
        | nil => simp at hl
        | cons t ts =>
            obtain ⟨v0, hv0, hm0⟩ := ha 0 t rfl
            simp only [List.getElem?_cons_zero, Option.some.injEq] at hv0; subst hv0
            exact ⟨hm0, ih ts (Nat.succ.inj hl) (fun i ti hti => ha (i + 1) ti hti)⟩
  apply hOfAll stk.stack (Γ0.map Prod.snd).reverse hLenStk
  intro i t ht
  have hLtRev : i < (Γ0.map Prod.snd).reverse.length := by
    cases h : (Γ0.map Prod.snd).reverse[i]? with | none => rw [h] at ht; cases ht | some _ => exact (List.getElem?_eq_some_iff.mp h).1
  have hIdxLt : params.length - 1 - i < params.length := by simp [hLenΓ] at hLtRev; omega
  have hRevT : (Γ0.map Prod.snd).reverse[i]? = (Γ0.map Prod.snd)[params.length - 1 - i]? := by
    rw [List.getElem?_reverse (by simpa [hLenΓ] using hLtRev)]; simp [hLenΓ]
  rw [hRevT] at ht
  let q := params[params.length - 1 - i]
  have hq : params[params.length - 1 - i]? = some q := List.getElem?_eq_getElem hIdxLt
  obtain ⟨v, hRes, hMatchV⟩ := hT q.name t (hLookup (params.length - 1 - i) q t hq ht)
  have hSmSlot : (params.map (fun x => some x.name)).reverse[i]? = some (some q.name) := by
    rw [List.getElem?_reverse (by simp [hLenΓ] at hLtRev ⊢; omega)]
    simp only [List.length_map, List.getElem?_map, hq, Option.map_some]
  exact ⟨v, by rw [hInv.slotEq i q.name hSmSlot, hRes], hMatchV⟩

/-- **Decidable O(1) Static Verification Gate for WOTS+-Tail Contracts.**
Never traverses the 30,257-op `wotsPlusBodyOpsTail`: only checks the small
prefix `preLower` (lowering, 4-phase peephole, emit/parse exact tags). -/
def compSimWotsTailVerifiedB (p : ANFProgram) : Bool :=
  if !(WF.programIsWF p) then false else
  match p.methods.filter (·.isPublic) with
  | [m] =>
      if m.name == "constructor" then false
      else if !(distinctNamesWots (m.params.map (·.name))) then false
      else
        match initialParamTypes? m.params, checkWotsTailMethodPre p m with
        | some Γ0, some preLower =>
            let ts0 := (Γ0.map Prod.snd).reverse
            let preFinal := Pipeline.peepholeMethodOps preLower
            let peepOK := wotsStackOpsEq preFinal preLower || peepholeIfTypesOK preLower ts0
            let canonOK :=
              match checkCanonOps preFinal (List.replicate m.params.length .exact) [] with
              | some (tagsMid, altMid) => tagsMid.all (· == .exact) && altMid.all (· == .exact)
              | none => false
            peepOK && compEmittableOpsExt preFinal && canonOK
        | _, _ => false
  | _ => false

/-- **Headline Axiom-Free End-to-End Theorem for WOTS+-Tail Contracts:**
For ANY `ANFProgram` `p` accepted by `compSimWotsTailVerifiedB p = true`,
whenever `Pipeline.compileSafe p = .ok bytes`, executing the parsed wire bytes
via `Pipeline.Soundness.runParsedBytes` agrees with `ANF.Eval.evalBindingsP`
under consensus-faithful `acceptAgrees` on **every** symbolic well-typed entry
state `(initialAnf, initialStack)` with empty initial altstack — assuming only
FIPS 180-4 SHA-256 32-byte digest length `hSha32` and zero codegen axioms. -/
theorem compileSafe_compSim_wotsTail_acceptAgrees
    (hSha32 : ∀ b, (ANF.Eval.Crypto.sha256 b).size = 32)
    (p : ANFProgram) (m : ANFMethod) (Γ0 : List (String × ValType)) (bytes : ByteArray)
    (initialAnf : ANF.Eval.State) (initialStack : StackState)
    (hVer : compSimWotsTailVerifiedB p = true)
    (hPub : p.methods.filter (·.isPublic) = [m])
    (hΓ0 : initialParamTypes? m.params = some Γ0)
    (hComp : Pipeline.compileSafe p = .ok bytes)
    (hInv : StackInv (m.params.map (fun q => some q.name)).reverse initialAnf initialStack)
    (hAlt0 : initialStack.altstack = [])
    (hT : TypedEnv Γ0 initialAnf)
    (hProps : PropsMatch p.properties initialAnf)
    (hParams : ParamsBound (m.params.map (·.name)) initialAnf) :
    acceptAgrees
      (ANF.Eval.evalBindingsP p.methods initialAnf m.body)
      (Pipeline.Soundness.runParsedBytes bytes initialStack) := by
  unfold compSimWotsTailVerifiedB at hVer
  cases hWF : WF.programIsWF p with
  | false => simp [hWF] at hVer
  | true =>
      simp only [hWF, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hPub] at hVer
      cases hCtor : (m.name == "constructor") with
      | true => simp [hCtor] at hVer
      | false =>
          have hNameNe : m.name ≠ "constructor" := fun heq => by rw [heq] at hCtor; cases hCtor
          simp only [hCtor, Bool.false_eq_true, ↓reduceIte] at hVer
          cases hDist : distinctNamesWots (m.params.map (·.name)) with
          | false => simp [hDist] at hVer
          | true =>
              simp only [hDist, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hΓ0] at hVer
              cases hPreChk : checkWotsTailMethodPre p m with
              | none => simp [hPreChk] at hVer
              | some preLower =>
                  simp only [hPreChk, Bool.and_eq_true, Bool.or_eq_true] at hVer
                  obtain ⟨⟨hPeepOK, hEmitOK⟩, hCanonOK⟩ := hVer
                  let preFinal := Pipeline.peepholeMethodOps preLower
                  cases hCan : checkCanonOps preFinal (List.replicate m.params.length .exact) [] with
                  | none => simp [preFinal, hCan] at hCanonOK
                  | some pair =>
                      rcases pair with ⟨tagsMid, altMid⟩
                      simp only [preFinal, hCan, Bool.and_eq_true] at hCanonOK
                      obtain ⟨hTagsExact, hAltExact⟩ := hCanonOK
                      -- 1. Lowering: `(Lower.lowerMethod ...).ops = preLower ++ wotsPlusBodyOpsTail` + `acceptAgrees`.
                      have ⟨hLoweredEq, hLowAcc⟩ := lowerMethod_wotsTail_and_acceptAgrees hSha32 p m Γ0 preLower
                        initialAnf initialStack hΓ0 hPreChk hInv hT hProps hParams
                      -- 2. Extract exact emitted bytes from `compileSafe p = .ok bytes`.
                      have hBytesEq : bytes = Emit.emitFast (Pipeline.peepholeProgram (Lower.lower p)) := by
                        unfold Pipeline.compileSafe at hComp
                        cases hVal : Pipeline.validateStackProgram (Pipeline.peepholeProgram (Lower.lower p)) with
                        | error e => simp [hVal, Bind.bind, Except.bind] at hComp
                        | ok _ => simp [hVal, Bind.bind, Except.bind] at hComp; exact hComp.symm
                      have ⟨hPubShape, _⟩ := Pipeline.Soundness.peepholeProgram_single_public_shape p m hPub hNameNe
                      have hEmitSingle : bytes = Emit.emitOpsFast (preFinal ++ wotsPlusBodyOpsTail) := by
                        rw [hBytesEq]; unfold Emit.emitFast; rw [hPubShape]
                        change Emit.emitOpsFast (Pipeline.peepholeMethodOps (Lower.lowerMethod p.methods p.properties m).ops) = _
                        rw [hLoweredEq, peepholeMethodOps_append_wotsPlusBodyOpsTail]
                      -- 3. Emit/Parse split on `preFinal ++ wotsPlusBodyOpsTail`.
                      have hLen0 : initialStack.stack.length = m.params.length := by
                        rw [hInv.lenEq]; simp
                      have hParseEquiv :
                          stackResultEquiv (Pipeline.Soundness.runParsedBytes bytes initialStack)
                            (runOps (preFinal ++ wotsPlusBodyOpsTail) initialStack) := by
                        rw [hEmitSingle]
                        exact runParsedBytes_emitOpsFast_append_wotsPlusBodyOpsTail preFinal m.params.length
                          tagsMid altMid hEmitOK hCan hTagsExact hAltExact initialStack hLen0 hAlt0
                      -- 4. Peephole soundness on `preLower` (and hence on `preLower ++ wotsPlusBodyOpsTail`).
                      have hPeepPre : runOps preFinal initialStack = runOps preLower initialStack := by
                        rcases hPeepOK with hNoop | hTyOK
                        · rw [wotsStackOpsEq_sound preFinal preLower hNoop]
                        · have hMatch0 := wotsStackMatchesTypes_of_entry m.params Γ0 initialAnf initialStack hΓ0 hDist hInv hT
                          exact peepholeMethodOps_runOps_eq_of_ifTypesOK preLower (Γ0.map Prod.snd).reverse initialStack hMatch0 hAlt0 hTyOK
                      have hPeepFull :
                          runOps (preFinal ++ wotsPlusBodyOpsTail) initialStack =
                          runOps (preLower ++ wotsPlusBodyOpsTail) initialStack := by
                        rw [Stack.Eval.runOps_append, Stack.Eval.runOps_append, hPeepPre]
                      -- 5. Combine layers!
                      unfold acceptAgrees at hLowAcc ⊢
                      have hAccEq : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes initialStack) =
                          scriptAccepts (runOps (preFinal ++ wotsPlusBodyOpsTail) initialStack) := by
                        cases h1 : Pipeline.Soundness.runParsedBytes bytes initialStack <;>
                        cases h2 : runOps (preFinal ++ wotsPlusBodyOpsTail) initialStack <;>
                        simp [h1, h2, stackResultEquiv, scriptAccepts] at hParseEquiv ⊢
                        subst hParseEquiv; rfl
                      rw [hAccEq, hPeepFull]
                      exact hLowAcc

end CompSim
end RunarVerification.Stack
