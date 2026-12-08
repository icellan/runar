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

private def collectPlaceholderIndices.fast (ops : List StackOp) : List Nat :=
  (collectPlaceholderIndices.go #[] ops).toList

attribute [implemented_by collectPlaceholderIndices.fast] collectPlaceholderIndices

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
directly by index and overwrites matching 9-byte pins in place without ever
allocating a `List UInt8`. -/
private def patchCodePartLenPins.fast (bs : ByteArray) (delta : Nat) (_exact : Bool) :
    ByteArray := Id.run do
  let n := bs.size
  if n < 9 then return bs
  let len := n + delta
  let b0 : UInt8 := UInt8.ofNat (len &&& 0xff)
  let b1 : UInt8 := UInt8.ofNat ((len >>> 8) &&& 0xff)
  let b2 : UInt8 := UInt8.ofNat ((len >>> 16) &&& 0xff)
  let b3 : UInt8 := UInt8.ofNat ((len >>> 24) &&& 0xff)
  let mut out := bs
  let mut i : Nat := 0
  while i + 9 ≤ n do
    if out.get! i == 0x76 && out.get! (i + 1) == 0x04 &&
       out.get! (i + 2) == 0x00 && out.get! (i + 3) == 0x00 &&
       out.get! (i + 4) == 0x00 && out.get! (i + 5) == 0x00 &&
       out.get! (i + 6) == 0x81 &&
       (out.get! (i + 7) == 0x9c || out.get! (i + 7) == 0xa2) &&
       out.get! (i + 8) == 0x69 then
      out := out.set! (i + 2) b0
      out := out.set! (i + 3) b1
      out := out.set! (i + 4) b2
      out := out.set! (i + 5) b3
      out := out.set! (i + 7) 0x9c
      i := i + 9
    else
      i := i + 1
  return out

attribute [implemented_by patchCodePartLenPins.fast] patchCodePartLenPins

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

private def validateStackOps.fast (methodName : String) :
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

attribute [implemented_by validateStackOps.fast] validateStackOps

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
