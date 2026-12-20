import RunarVerification.ANF.Eval.Defs

/-!
# ANF IR — Evaluator Bridges, Smoke Samples & Step Lemmas

Re-exports `RunarVerification.ANF.Eval.Defs` so all existing
`import RunarVerification.ANF.Eval` callers see the full surface.
-/

namespace RunarVerification.ANF
namespace Eval

open RunarVerification.ANF
open RunarVerification.ANF.Eval.Crypto

/-! ### The equality bridge: `evalBindingsP = evalBindings` on methodCall-free bodies

`evalValueP` / `evalBindingsP` / `runLoopP` differ from the core
evaluator ONLY at `.methodCall`. So on any value / body / loop that
contains no `.methodCall` constructor (transitively, through `ifVal`
branches and `loop` bodies), the two evaluators are pointwise equal.

`noMethodCall*` are Boolean structural predicates capturing "this term
has no `.methodCall` anywhere". The equality theorems are proved by
mutual induction over the term, using `noMethodCall*` to rule out the
one divergent arm and `rfl` / congruence on every other arm. -/

mutual

/-- `true` iff the `ANFValue` contains no `.methodCall` (transitively
through `ifVal` branches and `loop` bodies). -/
def noMethodCallValue : ANFValue → Bool
  | .methodCall _ _ _ => false
  | .ifVal _ thenBs elseBs _ => noMethodCallBindings thenBs && noMethodCallBindings elseBs
  | .loop _ body _ _ _ => noMethodCallBindings body
  | _ => true

/-- `true` iff every binding in the list has a methodCall-free value. -/
def noMethodCallBindings : List ANFBinding → Bool
  | [] => true
  | .mk _ v _ :: rest => noMethodCallValue v && noMethodCallBindings rest

end

mutual

/-- Bridge (value level): on a methodCall-free `ANFValue`, the
program-aware `evalValueP` agrees with the core `evalValue`. Mutually
proved with the bindings-level bridge below. -/
theorem evalValueP_eq_evalValue_of_noMethodCall
    (methods : List ANFMethod) :
    ∀ (s : State) (v : ANFValue),
      noMethodCallValue v = true →
      evalValueP methods s v = evalValue s v
  | s, v => by
    cases v with
    | methodCall obj method args =>
        intro hNo; simp only [noMethodCallValue] at hNo; exact absurd hNo (by decide)
    | ifVal cond thenBs elseBs _ =>
        intro hNo
        simp only [noMethodCallValue, Bool.and_eq_true] at hNo
        obtain ⟨hThen, hElse⟩ := hNo
        rw [evalValueP, evalValue]
        cases hc : lookupRef s cond with
        | error e => rfl
        | ok cv =>
            simp only [bind, Except.bind]
            cases cv with
            | vBool b =>
                cases b with
                | true =>
                    rw [evalBindingsP_eq_evalBindings_of_noMethodCall methods s thenBs hThen]
                | false =>
                    rw [evalBindingsP_eq_evalBindings_of_noMethodCall methods s elseBs hElse]
            | vBigint _ => rfl
            | vBytes _ => rfl
            | vThis => rfl
            | vOpaque _ => rfl
    | loop count body iterVar start step =>
        intro hNo
        simp only [noMethodCallValue] at hNo
        rw [evalValueP, evalValue]
        rw [runLoopP_eq_runLoop_of_noMethodCall methods count body iterVar s start step hNo]
    | loadParam name => intro _; rw [evalValueP, evalValue]
    | loadProp name => intro _; rw [evalValueP, evalValue]
    | loadConst c => intro _; cases c <;> rw [evalValueP, evalValue]
    | binOp op l r rt => intro _; rw [evalValueP, evalValue]
    | unaryOp op operand rt => intro _; rw [evalValueP, evalValue]
    | call func args => intro _; rw [evalValueP, evalValue]
    | assert ref => intro _; rw [evalValueP, evalValue]
    | updateProp name ref => intro _; rw [evalValueP, evalValue]
    | getStateScript => intro _; rw [evalValueP, evalValue]
    | checkPreimage preimage _ _ => intro _; rw [evalValueP, evalValue]
    | deserializeState preimage => intro _; rw [evalValueP, evalValue]
    | addOutput sats sv pre => intro _; rw [evalValueP, evalValue]
    | addRawOutput sats sb => intro _; rw [evalValueP, evalValue]
    | addDataOutput sats sb => intro _; rw [evalValueP, evalValue]
    | arrayLiteral elems => intro _; rw [evalValueP, evalValue]
    | rawScript bytes ia oa => intro _; rw [evalValueP, evalValue]

/-- Bridge (bindings level): on a methodCall-free body, the
program-aware `evalBindingsP` agrees with the core `evalBindings`.
**This is THE bridge** — it transfers every already-retired
(methodCall-free) family's discharge from `evalBindings` to
`evalBindingsP` mechanically when the omnibus is re-stated. -/
theorem evalBindingsP_eq_evalBindings_of_noMethodCall
    (methods : List ANFMethod) :
    ∀ (s : State) (body : List ANFBinding),
      noMethodCallBindings body = true →
      evalBindingsP methods s body = evalBindings s body
  | s, [] => by intro _; rw [evalBindingsP, evalBindings]
  | s, .mk name v src :: rest => by
      intro hNo
      simp only [noMethodCallBindings, Bool.and_eq_true] at hNo
      obtain ⟨hHead, hTail⟩ := hNo
      rw [evalBindingsP, evalBindings]
      rw [evalValueP_eq_evalValue_of_noMethodCall methods s v hHead]
      cases hv : evalValue s v with
      | error e => rfl
      | ok p =>
          obtain ⟨val, s'⟩ := p
          simp only [bind, Except.bind]
          exact evalBindingsP_eq_evalBindings_of_noMethodCall methods
            (s'.addBinding name val) rest hTail

/-- Bridge (loop level): on a methodCall-free loop body, `runLoopP`
agrees with `runLoop`. Proved by induction on the iteration budget,
reusing the bindings-level bridge for each iteration. -/
theorem runLoopP_eq_runLoop_of_noMethodCall
    (methods : List ANFMethod) :
    ∀ (count : Nat) (body : List ANFBinding) (iterVar : String) (s : State)
      (cur step : Int),
      noMethodCallBindings body = true →
      runLoopP methods count body iterVar s cur step = runLoop count body iterVar s cur step
  | 0, body, iterVar, s, cur, step => by intro _; rw [runLoopP, runLoop]
  | n + 1, body, iterVar, s, cur, step => by
      intro hNo
      rw [runLoopP, runLoop]
      rw [evalBindingsP_eq_evalBindings_of_noMethodCall methods _ body hNo]
      cases evalBindings { s with params := (iterVar, .vBigint cur) :: s.params } body with
      | error e => rfl
      | ok s' =>
          exact runLoopP_eq_runLoop_of_noMethodCall methods n body iterVar
            { s' with params := s'.params.filter (·.fst != iterVar) } (cur + step) step hNo

end

/-! ### Smoke tests — the equality bridge holds on a methodCall-free body
and the two evaluators DIFFER on a methodCall body. -/

/-- Smoke method table: one helper `h` returning a constant `7`. -/
private def smokeBridgeMethods : List ANFMethod :=
  [{ name := "h", params := [],
     body := [ANFBinding.mk "r0" (.loadConst (.int 7)) none],
     isPublic := false }]

/-- A methodCall-FREE body: two const loads + a binOp. -/
private def smokeNoMethodCallBody : List ANFBinding :=
  [ANFBinding.mk "t0" (.loadConst (.int 3)) none,
   ANFBinding.mk "t1" (.loadConst (.int 4)) none,
   ANFBinding.mk "t2" (.binOp "+" "t0" "t1" none) none]

/-- Bridge smoke (HOLDS): on the methodCall-free body, `evalBindingsP`
and `evalBindings` are literally equal — the predicate is satisfied and
the equality theorem fires. -/
theorem smoke_bridge_eq_on_noMethodCall :
    evalBindingsP smokeBridgeMethods (default : State) smokeNoMethodCallBody
      = evalBindings (default : State) smokeNoMethodCallBody := by
  exact evalBindingsP_eq_evalBindings_of_noMethodCall smokeBridgeMethods
    (default : State) smokeNoMethodCallBody (by decide)

/-- A body whose single binding is a `.methodCall` of `h`. -/
private def smokeMethodCallBody : List ANFBinding :=
  [ANFBinding.mk "c0" (.methodCall "this" "h" []) none]

/-- Bridge smoke (DIFFER): on the methodCall body the predicate is FALSE,
so the bridge does not apply — and indeed the two evaluators disagree on
their success bit. `evalBindingsP` inlines `h` (succeeds, `isSome = true`),
`evalBindings` errors (`isSome = false`). This is the anti-vacuity
witness: the bridge is non-trivially scoped to methodCall-free bodies.
(`EvalResult State` has no `DecidableEq`, so we compare the decidable
success bits rather than the raw results.) -/
theorem smoke_bridge_differ_on_methodCall :
    (evalBindingsP smokeBridgeMethods (default : State) smokeMethodCallBody).toOption.isSome
      ≠ (evalBindings (default : State) smokeMethodCallBody).toOption.isSome := by
  simp [smokeBridgeMethods, smokeMethodCallBody, evalBindingsP, evalBindings, evalValueP, evalValue,
    evalMethodCall, lookupMethod, bindCallArgs, State.addBinding, State.lookupBinding,
    Bind.bind, Except.bind, Except.toOption, Pure.pure, Except.pure]
  decide

/-- The methodCall body's predicate is genuinely `false` (the bridge's
hypothesis fails here, confirming the smoke above is non-vacuous). -/
theorem smoke_methodCallBody_predicate_false :
    noMethodCallBindings smokeMethodCallBody = false := by
  simp [noMethodCallBindings, noMethodCallValue, smokeMethodCallBody]

/-! ### Concrete ANF byte / number samples

Executable samples pin the ANF evaluator to the same bytewise and
script-number helpers used by the Stack VM.
-/

theorem evalBinOp_XOR_bytes_sample :
    (match evalBinOp "^"
        (.vBytes (ByteArray.mk #[0x0f]))
        (.vBytes (ByteArray.mk #[0xf0]))
        none with
     | .ok (.vBytes out) => out.toList == [0xff]
     | _ => false) = true := by
  change (match (match RunarVerification.Stack.zipBytesWith? (· ^^^ ·)
                        (ByteArray.mk #[0x0f]) (ByteArray.mk #[0xf0]) with
                 | some out => (Except.ok (.vBytes out) : EvalResult Value)
                 | none => .error (.typeError "bitwise op length mismatch")) with
          | .ok (.vBytes out) => out.toList == [0xff]
          | _ => false) = true
  simp only [RunarVerification.Stack.zipBytesWith?,
    RunarVerification.Stack.byteArray_toList_eq_data_toList]
  decide

theorem evalBinOp_AND_length_mismatch_errors :
    (match evalBinOp "&"
        (.vBytes (ByteArray.mk #[0x0f]))
        (.vBytes (ByteArray.mk #[0xf0, 0x00]))
        none with
     | .error (.typeError _) => true
     | _ => false) = true := by
  decide

theorem callBuiltin_num2bin_sample :
    (match callBuiltin? "num2bin" [.vBigint (-128), .vBigint 4] with
     | .ok (some (.vBytes out)) => out.toList == [0x80, 0x00, 0x00, 0x80]
     | _ => false) = true := by
  have h128 : RunarVerification.Stack.absToBytesLE 128 = [128] := by
    unfold RunarVerification.Stack.absToBytesLE; simp
    unfold RunarVerification.Stack.absToBytesLE; rfl
  have hn2b : RunarVerification.Stack.num2binEncode? (-128) 4 =
      some (ByteArray.mk #[0x80, 0x00, 0x00, 0x80]) := by
    simp [RunarVerification.Stack.num2binEncode?, RunarVerification.Stack.encodeMinimalLE,
      h128, RunarVerification.Stack.byteArray_toList_eq_data_toList]
    decide
  change (match (match RunarVerification.Stack.num2binEncode? (-128) 4 with
                 | some out => (Except.ok (some (.vBytes out)) : EvalResult (Option Value))
                 | none => .error (.typeError "num2bin value does not fit byte length")) with
          | .ok (some (.vBytes out)) => out.toList == [0x80, 0x00, 0x00, 0x80]
          | _ => false) = true
  rw [hn2b]
  simp only [RunarVerification.Stack.byteArray_toList_eq_data_toList]
  decide

theorem callBuiltin_bin2num_sample :
    (match callBuiltin? "bin2num" [.vBytes (ByteArray.mk #[0x80, 0x80])] with
     | .ok (some (.vBigint n)) => n == -128
     | _ => false) = true := by
  change (RunarVerification.Stack.decodeMinimalLE (ByteArray.mk #[0x80, 0x80]) == -128) = true
  simp [RunarVerification.Stack.decodeMinimalLE,
    RunarVerification.Stack.byteArray_toList_eq_data_toList]
  decide

theorem callBuiltin_substr_sample :
    (match callBuiltin? "substr"
        [.vBytes (ByteArray.mk #[0x01, 0x02, 0x03, 0x04]), .vBigint 1, .vBigint 2] with
     | .ok (some (.vBytes out)) => out.toList == [0x02, 0x03]
     | _ => false) = true := by
  change (((ByteArray.mk #[0x01, 0x02, 0x03, 0x04]).extract 1 3).toList == [0x02, 0x03]) = true
  simp [RunarVerification.Stack.byteArray_toList_eq_data_toList]

theorem callBuiltin_split_returns_suffix_sample :
    (match callBuiltin? "split"
        [.vBytes (ByteArray.mk #[0x01, 0x02, 0x03, 0x04]), .vBigint 2] with
     | .ok (some (.vBytes out)) => out.toList == [0x03, 0x04]
     | _ => false) = true := by
  change (((ByteArray.mk #[0x01, 0x02, 0x03, 0x04]).extract 2 4).toList == [0x03, 0x04]) = true
  simp [RunarVerification.Stack.byteArray_toList_eq_data_toList]

/-- `reverseBytes` reverses an input of exactly 520 bytes (the unroll bound). -/
theorem callBuiltin_reverseBytes_520_sample :
    (match callBuiltin? "reverseBytes"
        [.vBytes (ByteArray.mk ((List.range 520).map (fun i => (i % 256).toUInt8)).toArray)] with
     | .ok (some (.vBytes out)) =>
         out.toList == ((List.range 520).map (fun i => (i % 256).toUInt8)).reverse
     | _ => false) = true := by
  generalize hl : ((List.range 520).map (fun i => (i % 256).toUInt8)) = l
  have hlen : l.length = 520 := by rw [← hl]; simp
  have hsz : (ByteArray.mk l.toArray).size = 520 := by
    show l.toArray.size = 520; simp [hlen]
  change (match (if (ByteArray.mk l.toArray).size > 520 then
            (Except.error (.typeError "reverseBytes input exceeds the 520-byte limit") : EvalResult (Option Value))
          else
            .ok (some (.vBytes (ByteArray.mk ((ByteArray.mk l.toArray).toList.reverse.toArray))))) with
     | .ok (some (.vBytes out)) => out.toList == l.reverse
     | _ => false) = true
  simp [hsz, RunarVerification.Stack.byteArray_toList_eq_data_toList]

/-- `reverseBytes` on 521 bytes is an error, as the compiled script ABORTS
there (`OP_0 OP_EQUALVERIFY` after the 520 unrolled iterations, D12 BM-F3). -/
theorem callBuiltin_reverseBytes_521_errors :
    (match callBuiltin? "reverseBytes" [.vBytes (ByteArray.mk (Array.replicate 521 0))] with
     | .error (.typeError _) => true
     | _ => false) = true := by
  generalize ha : (Array.replicate 521 (0 : UInt8)) = a
  have hsz : (ByteArray.mk a).size = 521 := by
    show a.size = 521; rw [← ha]; simp
  change (match (if (ByteArray.mk a).size > 520 then
            (Except.error (.typeError "reverseBytes input exceeds the 520-byte limit") : EvalResult (Option Value))
          else
            .ok (some (.vBytes (ByteArray.mk ((ByteArray.mk a).toList.reverse.toArray))))) with
     | .error (.typeError _) => true
     | _ => false) = true
  simp [hsz]

theorem callBuiltin_abs_sample :
    (match callBuiltin? "abs" [.vBigint (-9)] with
     | .ok (some (.vBigint n)) => n == 9
     | _ => false) = true := by
  decide

theorem callBuiltin_min_sample :
    (match callBuiltin? "min" [.vBigint 7, .vBigint (-3)] with
     | .ok (some (.vBigint n)) => n == -3
     | _ => false) = true := by
  decide

theorem callBuiltin_max_sample :
    (match callBuiltin? "max" [.vBigint 7, .vBigint (-3)] with
     | .ok (some (.vBigint n)) => n == 7
     | _ => false) = true := by
  decide

theorem callBuiltin_within_true_sample :
    (match callBuiltin? "within" [.vBigint 7, .vBigint 3, .vBigint 9] with
     | .ok (some (.vBool b)) => b == true
     | _ => false) = true := by
  decide

theorem callBuiltin_within_false_at_hi_sample :
    (match callBuiltin? "within" [.vBigint 9, .vBigint 3, .vBigint 9] with
     | .ok (some (.vBool b)) => b == false
     | _ => false) = true := by
  decide

theorem evalValue_call_abs_sample :
    (match evalValue { (default : State) with bindings := [("x", .vBigint (-9))] }
        (.call "abs" ["x"]) with
     | .ok (.vBigint n, _) => n == 9
     | _ => false) = true := by
  simp [evalValue, lookupRef, Bind.bind, Except.bind]
  decide

theorem evalValue_call_min_sample :
    (match evalValue
        { (default : State) with bindings := [("r", .vBigint (-3)), ("l", .vBigint 7)] }
        (.call "min" ["l", "r"]) with
     | .ok (.vBigint n, _) => n == -3
     | _ => false) = true := by
  simp [evalValue, lookupRef, Bind.bind, Except.bind]
  decide

theorem evalValue_call_within_sample :
    (match evalValue
        { (default : State) with
          bindings := [("hi", .vBigint 9), ("lo", .vBigint 3), ("x", .vBigint 7)] }
        (.call "within" ["x", "lo", "hi"]) with
     | .ok (.vBool b, _) => b == true
     | _ => false) = true := by
  simp [evalValue, lookupRef, Bind.bind, Except.bind]
  decide

/-! ### `method_call` additive-evaluator smoke (Path 2 Tier 1 — A8 bridge)

The A8 Tier-1 leaf shape (`Stack/AgreesA8.lean`
`singletonMethodCallLeafValue`): a `method_call` to a callee with empty
params whose body is a flat sequence of literal loads. The Stack inliner
reduces such a call to the structural lowering of the callee body, which
`runOps` succeeds on (the `runOps_lowerBindingsP_singleton_methodCallLeaf_isSome`
half). These smokes pin the **ANF** side of the same shape: `evalMethodCall`
resolves the callee, evaluates its constant body, and returns the
last-binding value — so the ANF result `.isSome` is now `true`, exactly
the half the A8 substrate was missing. Both sides `.isSome` is what
`successAgrees` needs to retire `method_call`. -/

/-- A leaf callee `helper()` whose body returns the literal `42`. -/
private def smokeLeafProgramMethods : List ANFMethod :=
  [ { name := "helper", params := [], isPublic := false,
      body := [ .mk "r" (.loadConst (.int 42)) none ] } ]

/-- `evalMethodCall` resolves `helper`, evaluates its constant body, and
returns the callee's last-binding value `42`. The ANF `.isSome` half of
the A8 leaf bridge. -/
theorem evalMethodCall_leaf_const_returns_callee_result :
    (match evalMethodCall smokeLeafProgramMethods (default : State)
        "this" "helper" [] with
     | .ok (.vBigint n, _) => n == 42
     | _ => false) = true := by
  simp [evalMethodCall, smokeLeafProgramMethods, lookupMethod, bindCallArgs,
    evalBindings, evalValue, State.addBinding, State.lookupBinding,
    Bind.bind, Except.bind, Pure.pure, Except.pure]
  decide

/-- The leaf `method_call` evaluates successfully: `.isSome = true`. This
is precisely the half that `evalValue`'s `.methodCall := .error` arm
denies (where `.isSome = false`), and the gap that made `successAgrees`
structurally false for any lowering `method_call`. -/
theorem evalMethodCall_leaf_const_isSome :
    (evalMethodCall smokeLeafProgramMethods (default : State)
      "this" "helper" []).toOption.isSome = true := by
  simp [evalMethodCall, smokeLeafProgramMethods, lookupMethod, bindCallArgs,
    evalBindings, evalValue, State.addBinding, State.lookupBinding,
    Bind.bind, Except.bind, Except.toOption, Pure.pure, Except.pure]
  decide

/-- An unresolved method name fails, so callers can distinguish a real
method-resolution miss from a successful inline. -/
theorem evalMethodCall_unresolved_errors :
    (evalMethodCall smokeLeafProgramMethods (default : State)
      "this" "nonexistent" []).toOption.isSome = false := by
  decide

/-- A callee with one param: `evalMethodCall` binds the call-site arg to
the param and returns the body's last binding (here the param itself),
showing `bindCallArgs` threads positional args into the callee scope. -/
private def smokeIdentityProgramMethods : List ANFMethod :=
  [ { name := "ident", params := [{ name := "p", type := .bigint }],
      isPublic := false,
      body := [ .mk "r" (.loadParam "p") none ] } ]

theorem evalMethodCall_identity_returns_arg :
    (match evalMethodCall smokeIdentityProgramMethods
        { (default : State) with bindings := [("a", .vBigint 7)] }
        "this" "ident" ["a"] with
     | .ok (.vBigint n, _) => n == 7
     | _ => false) = true := by
  simp [evalMethodCall, smokeIdentityProgramMethods, lookupMethod, bindCallArgs,
    evalBindings, evalValue, lookupRef, State.addBinding, State.lookupBinding,
    State.lookupParam, Bind.bind, Except.bind, Pure.pure, Except.pure]
  decide

/-! ### Compound builtin samples (B11)

Executable samples pin the concrete `buildChangeOutput` /
`computeStateOutput` / `extractOutputHash` semantics against the
byte-exact layouts the TypeScript stack lowering emits.
-/

private theorem absToBytesLE_step_anf (n : Nat) :
    RunarVerification.Stack.absToBytesLE n =
      if n = 0 then []
      else UInt8.ofNat (n &&& 0xff) :: RunarVerification.Stack.absToBytesLE (n >>> 8) := by
  conv => lhs; unfold RunarVerification.Stack.absToBytesLE
  split <;> rfl

private theorem absToBytesLE_0_anf : RunarVerification.Stack.absToBytesLE 0 = [] := by
  rw [absToBytesLE_step_anf]; rfl
private theorem absToBytesLE_1_anf : RunarVerification.Stack.absToBytesLE 1 = [1] := by
  rw [absToBytesLE_step_anf]; simp [absToBytesLE_0_anf]
private theorem absToBytesLE_19_anf : RunarVerification.Stack.absToBytesLE 19 = [19] := by
  rw [absToBytesLE_step_anf]; simp [absToBytesLE_0_anf]
private theorem absToBytesLE_5000_anf : RunarVerification.Stack.absToBytesLE 5000 = [0x88, 0x13] := by
  rw [absToBytesLE_step_anf]; simp [absToBytesLE_19_anf]

/-- `buildChangeOutput pkh amount` produces 34 bytes for a 20-byte
`pkh` and an 8-byte representable `amount` (matches the on-chain
P2PKH change-output layout). -/
theorem buildChangeOutput_p2pkh_layout_sample :
    ((Crypto.buildChangeOutput
        (ByteArray.mk #[
          0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
          0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14])
        5000).toList ==
       [0x88, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x19, 0x76, 0xa9, 0x14,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14,
        0x88, 0xac]) = true := by
  simp [Crypto.buildChangeOutput, Crypto.numToBinFixed,
    RunarVerification.Stack.num2binEncode?, RunarVerification.Stack.encodeMinimalLE,
    absToBytesLE_5000_anf, RunarVerification.Stack.byteArray_toList_eq_data_toList]
  decide

/-- `buildChangeOutput` total size is exactly `8 + 4 + pkh.size + 2` —
the 4-byte prefix is `varint(25) ++ DUP ++ HASH160 ++ PUSH20` and the
2-byte suffix is `EQUALVERIFY ++ CHECKSIG`. -/
theorem buildChangeOutput_total_size_sample :
    (Crypto.buildChangeOutput
        (ByteArray.mk (Array.replicate 20 0xab)) 1).size = 34 := by
  simp [Crypto.buildChangeOutput, Crypto.numToBinFixed,
    RunarVerification.Stack.num2binEncode?, RunarVerification.Stack.encodeMinimalLE,
    absToBytesLE_1_anf, RunarVerification.Stack.byteArray_toList_eq_data_toList]
  decide

/-- `computeStateOutput preimage stateBytes newAmount` returns the
amount-prefixed, varint-length-prefixed serialization of
`OP_RETURN ++ stateBytes` (codePart placeholder is empty at the ANF
interpreter level — see the `Crypto.computeStateOutput` docstring). -/
theorem computeStateOutput_empty_codepart_layout_sample :
    ((Crypto.computeStateOutput
        ByteArray.empty
        (ByteArray.mk #[0xaa, 0xbb])
        1).toList ==
      [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
       0x03,
       0x6a,
       0xaa, 0xbb]) = true := by
  simp [Crypto.computeStateOutput, Crypto.numToBinFixed,
    RunarVerification.Stack.num2binEncode?, RunarVerification.Stack.encodeMinimalLE,
    absToBytesLE_1_anf, RunarVerification.Stack.byteArray_toList_eq_data_toList]
  decide

/-- `extractOutputHash` exposed via `callBuiltin?`: dispatches to the
concrete `Crypto.extractOutputHash` BIP-143 projection. -/
theorem callBuiltin_extractOutputHash_sample :
    (match callBuiltin? "extractOutputHash"
        [.vBytes (ByteArray.mk #[
           -- 156 bytes of fixed-width fields + a 1-byte scriptCode varint
           -- + 1 byte of scriptCode = 158 bytes total; hashOutputs lives
           -- at the size-40..size-8 window.
           0x02, 0x00, 0x00, 0x00,
           0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
           0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
           0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
           0,0,0,0,
           0x01,
           0x51,
           0x88, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
           0x00, 0x00, 0x00, 0x00,
           0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
           0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
           0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
           0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
           0x00, 0x00, 0x00, 0x00,
           0x41, 0x00, 0x00, 0x00])] with
     | .ok (some (.vBytes out)) =>
         out.toList == [
           0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
           0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
           0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
           0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef]
     | _ => false) = true := by
  change ((Crypto.extractOutputHash (ByteArray.mk #[
           0x02, 0x00, 0x00, 0x00,
           0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
           0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
           0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
           0,0,0,0,
           0x01,
           0x51,
           0x88, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
           0x00, 0x00, 0x00, 0x00,
           0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
           0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
           0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
           0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
           0x00, 0x00, 0x00, 0x00,
           0x41, 0x00, 0x00, 0x00])).toList == [
           0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
           0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
           0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
           0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef]) = true
  simp only [Crypto.extractOutputHash, RunarVerification.Stack.byteArray_toList_eq_data_toList]
  decide +kernel

/-- `callBuiltin? "super"` returns the `@this` marker. -/
theorem callBuiltin_super_sample :
    (match callBuiltin? "super" [] with
     | .ok (some .vThis) => true
     | _ => false) = true := by
  decide

/-- `callBuiltin? "buildChangeOutput"` dispatches to the concrete spec. -/
theorem callBuiltin_buildChangeOutput_sample :
    (match callBuiltin? "buildChangeOutput"
        [.vBytes (ByteArray.mk (Array.replicate 20 0xab)), .vBigint 1] with
     | .ok (some (.vBytes out)) => out.size == 34
     | _ => false) = true := by
  change ((Crypto.buildChangeOutput (ByteArray.mk (Array.replicate 20 0xab)) 1).size == 34) = true
  rw [buildChangeOutput_total_size_sample]
  rfl

/-- `callBuiltin? "computeStateOutput"` dispatches to the concrete spec. -/
theorem callBuiltin_computeStateOutput_sample :
    (match callBuiltin? "computeStateOutput"
        [.vBytes ByteArray.empty,
         .vBytes (ByteArray.mk #[0xaa, 0xbb]),
         .vBigint 1] with
     | .ok (some (.vBytes out)) =>
         out.toList ==
           [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x03, 0x6a, 0xaa, 0xbb]
     | _ => false) = true := by
  exact computeStateOutput_empty_codepart_layout_sample

/-! ### A4 / B11 math-builtin smoke samples

Pin the concrete arms in `callBuiltin?` for the math/byte builtins
listed in the A4 corpus. Each test runs through `evalValue` to exercise
both the binding lookup and the dispatch.
-/

theorem callBuiltin_safediv_sample :
    (match callBuiltin? "safediv" [.vBigint 10, .vBigint 3] with
     | .ok (some (.vBigint n)) => n == 3
     | _ => false) = true := by
  decide

theorem callBuiltin_safediv_div_by_zero :
    (match callBuiltin? "safediv" [.vBigint 10, .vBigint 0] with
     | .error .divByZero => true
     | _ => false) = true := by
  decide

theorem callBuiltin_safemod_sample :
    (match callBuiltin? "safemod" [.vBigint 10, .vBigint 3] with
     | .ok (some (.vBigint n)) => n == 1
     | _ => false) = true := by
  decide

theorem callBuiltin_divmod_sample :
    (match callBuiltin? "divmod" [.vBigint 17, .vBigint 5] with
     | .ok (some (.vBigint n)) => n == 3
     | _ => false) = true := by
  decide

theorem callBuiltin_clamp_below_sample :
    (match callBuiltin? "clamp" [.vBigint (-3), .vBigint 0, .vBigint 10] with
     | .ok (some (.vBigint n)) => n == 0
     | _ => false) = true := by
  decide

theorem callBuiltin_clamp_above_sample :
    (match callBuiltin? "clamp" [.vBigint 99, .vBigint 0, .vBigint 10] with
     | .ok (some (.vBigint n)) => n == 10
     | _ => false) = true := by
  decide

theorem callBuiltin_clamp_inside_sample :
    (match callBuiltin? "clamp" [.vBigint 5, .vBigint 0, .vBigint 10] with
     | .ok (some (.vBigint n)) => n == 5
     | _ => false) = true := by
  decide

theorem callBuiltin_sign_neg_sample :
    (match callBuiltin? "sign" [.vBigint (-9)] with
     | .ok (some (.vBigint n)) => n == -1
     | _ => false) = true := by
  decide

theorem callBuiltin_sign_zero_sample :
    (match callBuiltin? "sign" [.vBigint 0] with
     | .ok (some (.vBigint n)) => n == 0
     | _ => false) = true := by
  decide

theorem callBuiltin_sign_pos_sample :
    (match callBuiltin? "sign" [.vBigint 42] with
     | .ok (some (.vBigint n)) => n == 1
     | _ => false) = true := by
  decide

theorem callBuiltin_mulDiv_sample :
    (match callBuiltin? "mulDiv" [.vBigint 7, .vBigint 11, .vBigint 5] with
     | .ok (some (.vBigint n)) => n == 15
     | _ => false) = true := by
  decide

theorem callBuiltin_percentOf_sample :
    -- 5% of 1234 in basis points = (1234 * 500) / 10000 = 61
    (match callBuiltin? "percentOf" [.vBigint 1234, .vBigint 500] with
     | .ok (some (.vBigint n)) => n == 61
     | _ => false) = true := by
  decide

theorem callBuiltin_pow_sample :
    (match callBuiltin? "pow" [.vBigint 2, .vBigint 10] with
     | .ok (some (.vBigint n)) => n == 1024
     | _ => false) = true := by
  decide

theorem callBuiltin_pow_negative_exp :
    (match callBuiltin? "pow" [.vBigint 2, .vBigint (-1)] with
     | .error (.typeError _) => true
     | _ => false) = true := by
  decide

theorem callBuiltin_pow_exp33_errors :
    (match callBuiltin? "pow" [.vBigint 2, .vBigint 33] with
     | .error (.typeError _) => true
     | _ => false) = true := by
  decide

theorem callBuiltin_sqrt_perfect_sample :
    (match callBuiltin? "sqrt" [.vBigint 144] with
     | .ok (some (.vBigint n)) => n == 12
     | _ => false) = true := by
  decide

theorem callBuiltin_sqrt_imperfect_sample :
    (match callBuiltin? "sqrt" [.vBigint 145] with
     | .ok (some (.vBigint n)) => n == 12
     | _ => false) = true := by
  decide

theorem callBuiltin_sqrt_zero_sample :
    (match callBuiltin? "sqrt" [.vBigint 0] with
     | .ok (some (.vBigint n)) => n == 0
     | _ => false) = true := by
  decide

theorem callBuiltin_sqrt_negative_errors :
    (match callBuiltin? "sqrt" [.vBigint (-4)] with
     | .error (.typeError _) => true
     | _ => false) = true := by
  decide

theorem callBuiltin_sqrt_2pow495_errors :
    (match callBuiltin? "sqrt"
      [.vBigint 0x8000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000] with
     | .error (.typeError _) => true
     | _ => false) = true := by
  decide

theorem callBuiltin_gcd_sample :
    (match callBuiltin? "gcd" [.vBigint 12, .vBigint 18] with
     | .ok (some (.vBigint n)) => n == 6
     | _ => false) = true := by
  decide

theorem callBuiltin_gcd_negative_sample :
    (match callBuiltin? "gcd" [.vBigint (-12), .vBigint 18] with
     | .ok (some (.vBigint n)) => n == 6
     | _ => false) = true := by
  decide

theorem callBuiltin_log2_sample :
    (match callBuiltin? "log2" [.vBigint 1024] with
     | .ok (some (.vBigint n)) => n == 10
     | _ => false) = true := by
  decide

theorem callBuiltin_log2_non_power_of_two :
    -- ⌊log2(1000)⌋ = 9 (since 2^9 = 512, 2^10 = 1024)
    (match callBuiltin? "log2" [.vBigint 1000] with
     | .ok (some (.vBigint n)) => n == 9
     | _ => false) = true := by
  decide

theorem callBuiltin_log2_non_positive_errors :
    (match callBuiltin? "log2" [.vBigint 0] with
     | .error (.typeError _) => true
     | _ => false) = true := by
  decide

/-! ### Wave 32 Deliverable A — per-binding SUCCESS cons-step (ANF side)

The success-direction analogue of wave 30's failure cons-step.  When the
HEAD operands of an emittable-arith binding both resolve to `.vBigint`,
`evalBinOp` reduces (its `"+"`/`"-"`/`"*"` arms `return .vBigint (a ⊙ b)`),
so the `do`-bind in `evalBindings` succeeds and the whole `evalBindings`
of the cons UNFOLDS to `evalBindings` of `rest` on the state extended with
the new binding.  This needs ONLY the two head operands' bigint-ness, not
whole-state `taggedAllBigint`.

`arithBinResultBigint` / `arithUnaryResultBigint` are local result helpers
(the AgreesA3 `emittableBinOpResult` / `emittableUnaryOpResult` post-date
this module — these are their definitional twins so the cons-step is stated
without a forward reference). -/

/-- The bigint result of an emittable arith binOp on two bigint operands. -/
def arithBinResultBigint (op : String) (a b : Int) : Int :=
  match op with
  | "+" => a + b
  | "-" => a - b
  | "*" => a * b
  | _   => 0

/-- The bigint result of the emittable arith unaryOp (`"-"` ⇒ negate). -/
def arithUnaryResultBigint (op : String) (a : Int) : Int :=
  match op with
  | "-" => -a
  | _   => 0

/-- For an emittable arith binOp on two bigint operands, `evalBinOp`
returns the bigint result directly (the `"+"`/`"-"`/`"*"` arms). -/
theorem evalBinOp_emittable_bigint
    (op : String) (a b : Int) (rt : Option String)
    (hEmit : op = "+" ∨ op = "-" ∨ op = "*") :
    evalBinOp op (.vBigint a) (.vBigint b) rt
      = .ok (.vBigint (arithBinResultBigint op a b)) := by
  rcases hEmit with h | h | h <;> subst h <;> rfl

/-- For the emittable arith unaryOp (`"-"`) on a bigint operand,
`evalUnaryOp` returns the negated bigint. -/
theorem evalUnaryOp_emittable_bigint
    (a : Int) (rt : Option String) :
    evalUnaryOp "-" (.vBigint a) rt
      = .ok (.vBigint (arithUnaryResultBigint "-" a)) := rfl

/-- **Wave 32 Deliverable A — ANF binOp SUCCESS cons-step.**

When the head operands `l`, `r` resolve (under `anfSt`) to `.vBigint a` /
`.vBigint b` and `op` is emittable, `evalBindings` of the binding cons
advances by exactly one binding: it equals `evalBindings` of `rest` on the
state extended with `name ↦ .vBigint (arithBinResultBigint op a b)`. -/
theorem evalBindings_binOp_bigint_cons_step
    (anfSt : State) (name op l r : String) (rt : Option String)
    (src : Option RunarVerification.ANF.SourceLoc)
    (a b : Int) (rest : List ANFBinding)
    (hEmit : op = "+" ∨ op = "-" ∨ op = "*")
    (hl : anfSt.resolveRef l = some (.vBigint a))
    (hr : anfSt.resolveRef r = some (.vBigint b)) :
    evalBindings anfSt (.mk name (.binOp op l r rt) src :: rest)
      = evalBindings (anfSt.addBinding name (.vBigint (arithBinResultBigint op a b))) rest := by
  have hVal : evalValue anfSt (.binOp op l r rt)
      = .ok (.vBigint (arithBinResultBigint op a b), anfSt) := by
    simp only [evalValue, lookupRef, hl, hr, bind, Except.bind,
      evalBinOp_emittable_bigint op a b rt hEmit]
    rfl
  show evalBindings anfSt (.mk name (.binOp op l r rt) src :: rest) = _
  simp only [evalBindings, hVal, bind, Except.bind]

/-- **Wave 32 Deliverable A (unary peer) — ANF unaryOp SUCCESS cons-step.** -/
theorem evalBindings_unary_bigint_cons_step
    (anfSt : State) (name operand : String) (rt : Option String)
    (src : Option RunarVerification.ANF.SourceLoc)
    (a : Int) (rest : List ANFBinding)
    (hOperand : anfSt.resolveRef operand = some (.vBigint a)) :
    evalBindings anfSt (.mk name (.unaryOp "-" operand rt) src :: rest)
      = evalBindings (anfSt.addBinding name (.vBigint (arithUnaryResultBigint "-" a))) rest := by
  have hVal : evalValue anfSt (.unaryOp "-" operand rt)
      = .ok (.vBigint (arithUnaryResultBigint "-" a), anfSt) := by
    simp only [evalValue, lookupRef, hOperand, bind, Except.bind,
      evalUnaryOp_emittable_bigint a rt]
    rfl
  show evalBindings anfSt (.mk name (.unaryOp "-" operand rt) src :: rest) = _
  simp only [evalBindings, hVal, bind, Except.bind]

/-- **Wave 32 — MANDATORY smoke A.** A concrete two-binding emittable-arith
body `[t0 = p0 + p1; t1 = -t0]` with bigint params reduces by one binding
(binOp cons-step), and then again (unary cons-step) to the empty-tail
`.ok` state carrying the final binding.  This pins both cons-steps to the
actual reduction (not a dodge). -/
theorem wave32_anf_cons_step_smoke :
    evalBindings
        { params := [("p0", .vBigint 3), ("p1", .vBigint 4)] }
        [.mk "t0" (.binOp "+" "p0" "p1" none) none,
         .mk "t1" (.unaryOp "-" "t0" none) none]
      = .ok
          ((({ params := [("p0", .vBigint 3), ("p1", .vBigint 4)] } : State).addBinding
              "t0" (.vBigint 7)).addBinding "t1" (.vBigint (-7))) := by
  rw [evalBindings_binOp_bigint_cons_step
        { params := [("p0", .vBigint 3), ("p1", .vBigint 4)] }
        "t0" "+" "p0" "p1" none none 3 4
        [.mk "t1" (.unaryOp "-" "t0" none) none] (Or.inl rfl) rfl rfl]
  show evalBindings
      (({ params := [("p0", .vBigint 3), ("p1", .vBigint 4)] } : State).addBinding
        "t0" (.vBigint 7))
      [.mk "t1" (.unaryOp "-" "t0" none) none] = _
  rw [evalBindings_unary_bigint_cons_step
        (({ params := [("p0", .vBigint 3), ("p1", .vBigint 4)] } : State).addBinding
            "t0" (.vBigint 7))
        "t1" "t0" none none 7 [] rfl]
  simp only [evalBindings, arithUnaryResultBigint]

/-! ### Add-only: `evalBindings` append split + `updateProp` cons-step

These two lemmas are **add-only** (no edit to `evalBindings` / `evalValue`):

* `evalBindings_append` — splits a body `xs ++ ys` into the prefix walk, then
  (on success) the suffix walk from the post-prefix state. This is the
  `evalBindings` peer of `Stack.Eval.runOps_append`; it exposes the
  intermediate post-prefix ANF state needed by the body-split in `AgreesA5`.
* `evalBindings_updateProp_cons_step` — the `update_prop` per-binding ANF
  reduction: when `ref` resolves to `v`, an `update_prop propName ref` binding
  advances `evalBindings` by one step, leaving the state
  `(s.setProp propName v).addBinding bn v`. Peer of
  `evalBindings_binOp_bigint_cons_step` for the `update_prop` value. -/

/-- **Add-only — `evalBindings` append split.** The whole-body walk over a
concatenated body `xs ++ ys` evaluates the prefix `xs`, then (on success)
evaluates the suffix `ys` from the post-prefix state. The `evalBindings`
analogue of `runOps_append`, exposing the intermediate state. -/
theorem evalBindings_append : ∀ (xs ys : List ANFBinding) (s : State),
    evalBindings s (xs ++ ys)
      = match evalBindings s xs with
        | .error e => .error e
        | .ok s'   => evalBindings s' ys := by
  intro xs
  induction xs with
  | nil =>
      intro ys s
      simp only [List.nil_append, evalBindings]
  | cons hd rest ih =>
      intro ys s
      obtain ⟨name, v, src⟩ := hd
      show evalBindings s (.mk name v src :: (rest ++ ys))
            = match evalBindings s (.mk name v src :: rest) with
              | .error e => .error e
              | .ok s'   => evalBindings s' ys
      simp only [evalBindings, bind, Except.bind]
      cases hVal : evalValue s v with
      | error e => rfl
      | ok p =>
          obtain ⟨val, s'⟩ := p
          simp only []
          exact ih ys (s'.addBinding name val)

/-- **Add-only — `update_prop` ANF cons-step.** When `ref` resolves to `v`, an
`update_prop propName ref` binding advances `evalBindings` by exactly one step,
producing the post-state `(s.setProp propName v).addBinding bn v`. -/
theorem evalBindings_updateProp_cons_step
    (s : State) (bn propName ref : String)
    (src : Option RunarVerification.ANF.SourceLoc)
    (v : Value) (rest : List ANFBinding)
    (hRef : s.resolveRef ref = some v) :
    evalBindings s (.mk bn (.updateProp propName ref) src :: rest)
      = evalBindings ((s.setProp propName v).addBinding bn v) rest := by
  have hVal : evalValue s (.updateProp propName ref)
      = .ok (v, s.setProp propName v) := by
    simp only [evalValue, lookupRef, hRef, bind, Except.bind, pure, Except.pure]
  show evalBindings s (.mk bn (.updateProp propName ref) src :: rest) = _
  simp only [evalBindings, hVal, bind, Except.bind]

/-- **Add-only — `loadProp` ANF cons-step (Wave 58).** When the property `n`
resolves via `lookupProp` to `v`, a `loadProp n` binding advances `evalBindings`
by exactly one step, leaving the state extended with `bn ↦ v` (the property slot
itself is unchanged — `loadProp` is a value-COMPUTING read, not a mutation).
Peer of `evalBindings_binOp_bigint_cons_step` for the `loadProp` value. -/
theorem evalBindings_loadProp_cons_step
    (s : State) (bn n : String)
    (src : Option RunarVerification.ANF.SourceLoc)
    (v : Value) (rest : List ANFBinding)
    (hProp : s.lookupProp n = some v) :
    evalBindings s (.mk bn (.loadProp n) src :: rest)
      = evalBindings (s.addBinding bn v) rest := by
  have hVal : evalValue s (.loadProp n) = .ok (v, s) := by
    simp only [evalValue, hProp]
  show evalBindings s (.mk bn (.loadProp n) src :: rest) = _
  simp only [evalBindings, hVal, bind, Except.bind]

/-- **Add-only — `loadConst (.int i)` ANF cons-step (Wave 58).** A
`loadConst (.int i)` binding advances `evalBindings` by exactly one step,
unconditionally, leaving the state extended with `bn ↦ .vBigint i` (a constant
push computes a value and never mutates state). Peer of
`evalBindings_loadProp_cons_step` for the integer-constant value. -/
theorem evalBindings_loadConst_int_cons_step
    (s : State) (bn : String)
    (src : Option RunarVerification.ANF.SourceLoc)
    (i : Int) (rest : List ANFBinding) :
    evalBindings s (.mk bn (.loadConst (.int i)) src :: rest)
      = evalBindings (s.addBinding bn (.vBigint i)) rest := by
  have hVal : evalValue s (.loadConst (.int i)) = .ok (.vBigint i, s) := by
    simp only [evalValue]
  show evalBindings s (.mk bn (.loadConst (.int i)) src :: rest) = _
  simp only [evalBindings, hVal, bind, Except.bind]

/-- **Add-only — generic `evalBindings` cons-step from an `evalValue` reduction
(Wave 58).** When `evalValue s v` succeeds with `(val, s')`, the binding
`(name, v)` advances `evalBindings` by exactly one step, leaving the state
`s'.addBinding name val`. This is the value-AGNOSTIC peer of the per-construct
cons-step lemmas (binOp / unary / updateProp / loadProp / loadConst), exposing the
generic threading the prefix-reduction builder chains. -/
theorem evalBindings_cons_of_evalValue
    (s s' : State) (name : String) (v : ANFValue)
    (src : Option RunarVerification.ANF.SourceLoc)
    (val : Value) (rest : List ANFBinding)
    (hVal : evalValue s v = .ok (val, s')) :
    evalBindings s (.mk name v src :: rest)
      = evalBindings (s'.addBinding name val) rest := by
  show evalBindings s (.mk name v src :: rest) = _
  simp only [evalBindings, hVal, bind, Except.bind]

end Eval
end RunarVerification.ANF
