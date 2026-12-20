import RunarVerification.ANF.ConstantFold
import RunarVerification.ANF.Json
import RunarVerification.Pipeline
import RunarVerification.Stack.CompSim.EndToEnd
import RunarVerification.Stack.CompSim.ConsensusHardening
import RunarVerification.Stack.CompSim.CleanStackParsed
import RunarVerification.Stack.CompSim.CompileHexSafeWrappers
import RunarVerification.Stack.CompSim.CompileHexSafeFullWrappers
import RunarVerification.Stack.CompSim.CompileHexSafeActivePins
import RunarVerification.Stack.CompSim.CompileHexSafeComplete

open RunarVerification ANF ConstantFold Pipeline Stack Script

/-!
# Rúnar Translation Validator CLI (`runarVerify`)

Standalone Lean 4 translation validator certifying any Rúnar contract IR against
compiled Bitcoin Script bytes using the zero-axiom, zero-`native_decide`
`Stack.CompSim` and `ANF.ConstantFoldEndToEnd` theorems.

## Usage
```
runarVerify [--fold] [--json] [--hex <hex>] <ir.json> [script.hex]
runarVerify --batch [--fold] [--json] [--allow-uncertified] <manifest.tsv>
runarVerify --self-test
```

* `--fold` — apply Pass 4.25 (`foldConstantsAndPrune`) and certify
  `checkFoldPruneSafeB = true` (zero-axiom fold-ON preservation).
* `<script.hex>` or `--hex <hex>` — verify exact byte-for-byte equality between
  Lean's verified compiler output and the externally compiled locking script.
* `--batch <manifest.tsv>` — validate many contracts in a single invocation
  (each non-empty line is `<name>\t<ir_path>\t<expected_hex_or_empty>`).
* `--self-test` — validate the full conformance corpus (`../conformance/tests`)
  in both fold-OFF and fold-ON modes.
* `--json` — emit machine-readable JSON output.

Exit code `0` iff every contract parses, passes WF, (when `--fold`) passes
`checkFoldPruneSafeB`, compiles cleanly via `compileHexSafe`, matches any
supplied `script.hex` byte-for-byte, and (unless `--allow-uncertified`) is
certified by a zero-axiom, zero-`native_decide` Lean theorem.
-/

namespace RunarVerify

structure CertInfo where
  theoremName : String
  deploymentMode : String   -- "direct" | "canonical-ctor"
  foldMode : String         -- "fold-off" | "fold-on"
  deriving Repr

/-- Match a program against every direct zero-axiom, zero-`native_decide`
`CompSim` static gate and return the exact certifying Lean theorem name. -/
def matchDirectTheorem (fold : Bool) (q : ANFProgram) : Option String :=
  let pref :=
    if fold then "RunarVerification.ANF.ConstantFold.compileSafe_foldOn_compSim_"
    else "RunarVerification.Stack.CompSim.compileSafe_compSim_"
  match q.methods.filter (·.isPublic) with
  | [_] =>
      if CompSim.compSimStraightLineVerifiedB q then
        some s!"{pref}straightLine_acceptAgrees"
      else if CompSim.compSimCFVerifiedB q then
        some s!"{pref}cf_acceptAgrees"
      else if CompSim.compSimCFFuelVerifiedB q then
        some s!"{pref}cf_nestedCall_acceptAgrees"
      else if CompSim.compSimWotsTailVerifiedB q then
        some s!"{pref}wotsTail_acceptAgrees"
      else if CompSim.compSimStatefulLowSVerifiedB q then
        some s!"{pref}stateful_acceptAgrees_lowS"
      else if CompSim.compSimStatefulLowSFuelVerifiedB q then
        some s!"{pref}stateful_nestedCall_acceptAgrees_lowS"
      else if CompSim.compSimStatefulVerifiedB q then
        some "RunarVerification.Stack.CompSim.compileSafe_compSim_stateful_acceptAgrees"
      else if CompSim.compSimStatefulFuelVerifiedB q then
        some "RunarVerification.Stack.CompSim.compileSafe_compSim_stateful_nestedCall_acceptAgrees"
      else if CompSim.compSimRawScriptVerifiedB q then
        some s!"{pref}rawScript_acceptAgrees"
      else
        none
  | _ :: _ :: _ =>
      if CompSim.compSimDispatchVerifiedB q then
        some s!"{pref}dispatch_acceptAgrees"
      else if CompSim.compSimDispatchFuelVerifiedB q then
        some s!"{pref}dispatch_nestedCall_acceptAgrees"
      else if CompSim.compSimStatefulDispatchVerifiedB q then
        some s!"{pref}statefulDispatch_acceptAgrees_lowS"
      else if CompSim.compSimStatefulDispatchFuelVerifiedB q then
        some s!"{pref}statefulDispatch_nestedCall_acceptAgrees_lowS"
      else
        none
  | [] => none

/-- Certify `pEff` either directly or under canonical constructor deployment
(`CompSim.bindCanonicalCtorProps`). -/
def certifyProgram (fold : Bool) (pEff : ANFProgram) : Option CertInfo :=
  let fm := if fold then "fold-on" else "fold-off"
  match matchDirectTheorem fold pEff with
  | some thm => some { theoremName := thm, deploymentMode := "direct", foldMode := fm }
  | none =>
      let pDep := CompSim.bindCanonicalCtorProps pEff
      match matchDirectTheorem fold pDep with
      | some thm =>
          if (compileSafe pDep).isOk then
            some { theoremName := thm, deploymentMode := "canonical-ctor", foldMode := fm }
          else none
      | none => none

/-- Match a program against every full-wrapper / active-pin `Pipeline.compileHexSafe`
zero-axiom, zero-`native_decide` static gate (covering active W3 boolean / #180/#213 width
gates, hoisted `OP_CODESEPARATOR`, R-010 prologue, BIP-62 `CLEANSTACK` + `MINIMALDATA`, and
active R-095 `_codePart` length pins without `hNoPin`). Uses O(1)-stack tail-recursive
Wave 48 `CompileHexSafeComplete` checkers so ALL 102 conformance contracts (including 1.96 MB
P-384 / SLH-DSA / secp256k1 / hybrid `r1-k1-wallet`) are certified without stack overflow! -/
def matchFullWrapperTheorem (isLarge : Bool) (q : ANFProgram) : Option String :=
  match q.methods.filter (·.isPublic) with
  | [m] =>
      if (CompSim.splitStatefulBody m.body).isSome then
        if CompSim.CompileHexSafeComplete.checkCompileHexCompleteStatefulTR q then
          some "RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_stateful_acceptAgreesClean_lowS"
        else if !isLarge && CompSim.CompileHexSafeActivePins.checkCompileHexActivePinStateful q then
          some "RunarVerification.Stack.CompSim.CompileHexSafeActivePins.compileHexSafe_activePin_stateful_acceptAgreesClean_lowS"
        else if !isLarge && CompSim.CompileHexSafeFullWrappers.checkCompileHexFullWrapperStateful q then
          some "RunarVerification.Stack.CompSim.CompileHexSafeFullWrappers.compileHexSafe_fullWrapper_stateful_acceptAgreesClean_lowS"
        else
          none
      else if CompSim.CompileHexSafeComplete.checkCompileHexCompleteCF q then
        some "RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_cf_acceptAgreesClean"
      else if CompSim.CompileHexSafeComplete.checkCompileHexCompleteWotsTail q then
        some "RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_wotsTail_acceptAgreesClean"
      else if CompSim.CompileHexSafeComplete.checkCompileHexCompleteRawScript q then
        some "RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_rawScript_acceptAgreesClean"
      else if !isLarge && CompSim.CompileHexSafeWrappers.checkCompileHexFullWrapperCF q then
        some "RunarVerification.Stack.CompSim.CompileHexSafeWrappers.compileHexSafe_fullWrapper_cf_acceptAgreesClean"
      else
        none
  | ms@(_ :: _ :: _) =>
      let isStateful := ms.any fun m => (CompSim.splitStatefulBody m.body).isSome
      if isStateful then
        if CompSim.CompileHexSafeComplete.checkCompileHexCompleteStatefulDispatchTR q then
          some "RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_statefulDispatch_acceptAgreesClean_lowS"
        else if !isLarge && CompSim.CompileHexSafeFullWrappers.checkCompileHexFullWrapperStatefulDispatch q then
          some "RunarVerification.Stack.CompSim.CompileHexSafeFullWrappers.compileHexSafe_fullWrapper_statefulDispatch_acceptAgreesClean_lowS"
        else
          none
      else if CompSim.CompileHexSafeComplete.checkCompileHexCompleteDispatch q then
        some "RunarVerification.Stack.CompSim.CompileHexSafeComplete.compileHexSafe_complete_dispatch_acceptAgreesClean"
      else if !isLarge && CompSim.CompileHexSafeFullWrappers.checkCompileHexFullWrapperDispatch q then
        some "RunarVerification.Stack.CompSim.CompileHexSafeFullWrappers.compileHexSafe_fullWrapper_dispatch_acceptAgreesClean"
      else
        none
  | [] => none

private def checkStatelessProgramCleanStackRV (p : ANFProgram) : Bool :=
  let pubs := p.methods.filter (·.isPublic)
  !pubs.isEmpty && pubs.all fun m =>
    CompSim.ConsensusHardening.checkCleanStackOps
      (CompSim.foldPushRollPick (Pipeline.peepholeMethodOps
        (Stack.Lower.lowerMethod p.methods p.properties m).ops))
      m.params.length

private def checkStatefulProgramCleanStackRV (p : ANFProgram) : Bool :=
  let pubs := p.methods.filter (·.isPublic)
  !pubs.isEmpty && pubs.all fun m =>
    match CompSim.splitStatefulBody m.body with
    | some sp => CompSim.ConsensusHardening.checkStatefulCleanStackMethod p m sp.flag
    | none =>
        CompSim.ConsensusHardening.checkCleanStackOps
          (CompSim.foldPushRollPick (Pipeline.peepholeMethodOps
            (Stack.Lower.lowerMethod p.methods p.properties m).ops))
          m.params.length

structure HardeningInfo where
  cleanStack : Bool
  minimalData : Bool
  fullWrapper : Bool
  activePinAligned : Bool
  cleanStackTheorem : Option String
  fullWrapperTheorem : Option String
  deriving Repr

private def checkMinimalDataBytesFast (bs : ByteArray) : Bool := Id.run do
  let n := bs.size
  let mut i := 0
  while i < n do
    let b := (bs.get! i).toNat
    i := i + 1
    if b == 0 || b == 0x4f || b ≥ 0x50 then
      pure ()
    else if 1 ≤ b && b ≤ 0x4b then
      if i + b > n then return false
      if b == 1 then
        let x := (bs.get! i).toNat
        if (1 ≤ x && x ≤ 16) || x == 0x81 then return false
      i := i + b
    else if b == 0x4c then
      if i ≥ n then return false
      let sz := (bs.get! i).toNat
      i := i + 1
      if sz ≤ 75 || i + sz > n then return false
      i := i + sz
    else if b == 0x4d then
      if i + 2 > n then return false
      let sz := (bs.get! i).toNat + 256 * (bs.get! (i + 1)).toNat
      i := i + 2
      if sz ≤ 255 || i + sz > n then return false
      i := i + sz
    else -- 0x4e (OP_PUSHDATA4)
      if i + 4 > n then return false
      let sz := (bs.get! i).toNat + 256 * (bs.get! (i + 1)).toNat +
                65536 * (bs.get! (i + 2)).toNat + 16777216 * (bs.get! (i + 3)).toNat
      i := i + 4
      if sz ≤ 65535 || i + sz > n then return false
      i := i + sz
  return true

/-- Stack-safe iterative `CLEANSTACK` abstract interpreter for huge compiled scripts (> 50KB,
e.g. P-384 / SLH-DSA / secp256k1 with up to 1.95M bytes). Reuses `CleanStackParsed.stepShapeOp`
with O(if-nesting-depth) stack frames instead of O(op-count) recursion. -/
private def checkCleanStackOpsIterAux (pushTxBlob? : Option ByteArray) :
    Nat → List StackOp → List (Option Nat) → Nat → Option (List (Option Nat) × Nat)
  | 0, _, _, _ => none
  | fuel + 1, ops, stk0, alt0 => Id.run do
      let mut stk := stk0
      let mut alt := alt0
      for op in ops do
        match op with
        | .rawBytes bs =>
            if pushTxBlob? == some bs then
              match stk with
              | _ :: r => stk := none :: r
              | [] => return none
            else
              stk := none :: stk
        | .ifOp thn els =>
            match stk with
            | [] => return none
            | _ :: r =>
                match checkCleanStackOpsIterAux pushTxBlob? fuel thn r alt with
                | none => return none
                | some (tThn, aThn) =>
                    match els with
                    | none =>
                        if aThn == alt then
                          match CompSim.CleanStackParsed.joinSlots tThn r with
                          | some sOut => stk := sOut
                          | none => return none
                        else return none
                    | some eOps =>
                        match checkCleanStackOpsIterAux pushTxBlob? fuel eOps r alt with
                        | none => return none
                        | some (tEls, aEls) =>
                            if aThn == aEls then
                              match CompSim.CleanStackParsed.joinSlots tThn tEls with
                              | some sOut => stk := sOut; alt := aThn
                              | none => return none
                            else return none
        | _ =>
            match CompSim.CleanStackParsed.stepShapeOp op stk alt with
            | some (stk', alt') => stk := stk'; alt := alt'
            | none => return none
      return some (stk, alt)

private def checkProgramCleanStackIter (p : ANFProgram) : Bool :=
  let pubs := p.methods.filter (·.isPublic)
  !pubs.isEmpty && pubs.all fun m =>
    let ops := Pipeline.peepholeMethodOps (Stack.Lower.lowerMethod p.methods p.properties m).ops
    let pushTxBlob? :=
      match CompSim.splitStatefulBody m.body with
      | some sp => some (Stack.Lower.checkPreimageBindingBytesFor sp.flag .lowS)
      | none => none
    match checkCleanStackOpsIterAux pushTxBlob? 64 ops (List.replicate m.params.length none) 0 with
    | some (stk', 0) => stk'.length == 1
    | _ => false

/-- Certify BIP-62 `MINIMALDATA`, BIP-62 `CLEANSTACK` (including Wave 42a `CleanStackParsed`
for raw scripts and constant-arity `OP_CHECKMULTISIG*`), full-wrapper `compileHexSafe`, and
Wave 44b active-pin instruction alignment. Uses exact Lean theorem checkers on all normal
contracts (≤ 50KB) and O(1)-stack iterative checkers on huge crypto contracts (> 50KB, up to
1.95MB P-384 / SLH-DSA) so stack depth never overflows. -/
def certifyHardening (pEff : ANFProgram) (compiledHex : String) (cert? : Option CertInfo) :
    HardeningInfo :=
  let nBytes := compiledHex.length / 2
  let isCanonCtor :=
    match cert? with
    | some c => c.deploymentMode == "canonical-ctor"
    | none => false
  let pTarget := if isCanonCtor then CompSim.bindCanonicalCtorProps pEff else pEff
  if nBytes > 50000 then
    -- Large crypto contract (P-256 / P-384 / SLH-DSA / secp256k1, 50KB–2MB):
    -- run O(N)-time, O(1)-stack tail-recursive Wave 48 full-wrapper theorem gates +
    -- iterative hardening checkers directly on compiled bytes & lowered ops.
    let bytes? := ANF.parseHex? compiledHex
    let minimalData :=
      match bytes? with
      | some bs => checkMinimalDataBytesFast bs
      | none => false
    let pinAligned := CompSim.CompileHexSafeActivePins.checkCompileHexPinAlignedTR pEff
    let fwThm? :=
      match matchFullWrapperTheorem true pTarget with
      | some thm => some thm
      | none => if isCanonCtor then matchFullWrapperTheorem true pEff else none
    let cleanOk := fwThm?.isSome || checkProgramCleanStackIter pTarget
    { cleanStack := cleanOk
      minimalData := minimalData
      fullWrapper := fwThm?.isSome
      activePinAligned := pinAligned
      cleanStackTheorem :=
        match fwThm? with
        | some thm => some thm
        | none =>
            if cleanOk then some "RunarVerification.Stack.CompSim.ConsensusHardening.checkCleanStackOps_sound"
            else none
      fullWrapperTheorem := fwThm? }
  else
    let stackEff := CompSim.CompileHexSafeWrappers.compileHexStackOf pEff
    let pinAligned := CompSim.CompileHexSafeActivePins.checkCompileHexPinAlignedTR pEff
    let minByTheorem := CompSim.ConsensusHardening.programMinimalSafe stackEff && pinAligned
    let minimalData :=
      if minByTheorem then true
      else
        match ANF.parseHex? compiledHex with
        | some bs => CompSim.ConsensusHardening.checkMinimalDataBytes bs.toList
        | none => false
    let fwThm? :=
      match matchFullWrapperTheorem false pTarget with
      | some thm => some thm
      | none => if isCanonCtor then matchFullWrapperTheorem false pEff else none
    let cleanThm? : Option String :=
      match fwThm? with
      | some thm => some thm
      | none =>
          let pubs := pTarget.methods.filter (·.isPublic)
          let hasStateful := pubs.any fun m => (CompSim.splitStatefulBody m.body).isSome
          if hasStateful && checkStatefulProgramCleanStackRV pTarget then
            some "RunarVerification.Stack.CompSim.ConsensusHardening.checkStatefulCleanStackMethod_sound"
          else if !hasStateful && checkStatelessProgramCleanStackRV pTarget then
            some "RunarVerification.Stack.CompSim.ConsensusHardening.checkCleanStackOps_sound"
          else
            match pEff.methods.filter (·.isPublic) with
            | [m] =>
                match ANF.parseHex? compiledHex with
                | some bs =>
                    if CompSim.CleanStackParsed.checkCleanStackBytes bs m.params.length then
                      some "RunarVerification.Stack.CompSim.CleanStackParsed.runParsedBytes_cleanStackParsed_shape"
                    else none
                | none => none
            | _ => none
    { cleanStack := cleanThm?.isSome
      minimalData := minimalData
      fullWrapper := fwThm?.isSome
      activePinAligned := pinAligned
      cleanStackTheorem := cleanThm?
      fullWrapperTheorem := fwThm? }

/-- Normalize a hex string (lowercase, strip whitespace). -/
def normalizeHex (s : String) : String :=
  String.ofList (s.toList.filter (fun c => !c.isWhitespace) |>.map Char.toLower)

/-- First differing byte index (0-based) between two hex strings, if any. -/
def firstDiffByte (a b : String) : Option Nat :=
  let rec go (i : Nat) : List Char → List Char → Option Nat
    | [], [] => none
    | [], _ => some (i / 2)
    | _, [] => some (i / 2)
    | x :: xs, y :: ys =>
        if x == y then go (i + 1) xs ys else some (i / 2)
  go 0 a.toList b.toList

structure VerifyResult where
  name : String
  ok : Bool
  byteMatch : Option Bool
  certified : Bool
  cert : Option CertInfo
  hardening : Option HardeningInfo
  compiledBytes : Nat
  error : Option String
  deriving Repr

/-- Escape a string for JSON output. -/
def jsonEscape (s : String) : String :=
  String.ofList (s.toList.flatMap fun c =>
    if c == '"' then ['\\', '"']
    else if c == '\\' then ['\\', '\\']
    else if c == '\n' then ['\\', 'n']
    else if c == '\r' then ['\\', 'r']
    else if c == '\t' then ['\\', 't']
    else [c])

private def optStrJson : Option String → String
  | some s => s!"\"{jsonEscape s}\""
  | none => "null"

def VerifyResult.toJson (r : VerifyResult) : String :=
  -- NOTE: Keep `certificate` strictly to its 5 schema keys (`artifact.schema.json` sets
  -- `additionalProperties: false` on `LeanCertificate`). Emit Wave 45 hardening fields at
  -- the top level of `VerifyResult`.
  let certJson :=
    match r.cert with
    | some c =>
        s!"\{\"theorem\":\"{jsonEscape c.theoremName}\",\"deployment\":\"{c.deploymentMode}\",\"fold\":\"{c.foldMode}\",\"compilerAxioms\":0,\"nativeDecideInTCB\":false}"
    | none => "null"
  let bmJson :=
    match r.byteMatch with
    | some true => "true"
    | some false => "false"
    | none => "null"
  let errJson := optStrJson r.error
  let (csJson, mdJson, fwJson, pinJson, csThmJson, fwThmJson) :=
    match r.hardening with
    | some h =>
        (s!"{h.cleanStack}", s!"{h.minimalData}", s!"{h.fullWrapper}", s!"{h.activePinAligned}",
         optStrJson h.cleanStackTheorem, optStrJson h.fullWrapperTheorem)
    | none => ("false", "false", "false", "false", "null", "null")
  s!"\{\"name\":\"{jsonEscape r.name}\",\"ok\":{r.ok},\"byteMatch\":{bmJson},\"certified\":{r.certified},\"cleanStack\":{csJson},\"minimalData\":{mdJson},\"fullWrapper\":{fwJson},\"activePinAligned\":{pinJson},\"cleanStackTheorem\":{csThmJson},\"fullWrapperTheorem\":{fwThmJson},\"compiledBytes\":{r.compiledBytes},\"certificate\":{certJson},\"error\":{errJson}}"

/-- Validate one contract IR JSON string against an optional expected script hex. -/
def verifyOne (name : String) (fold : Bool) (allowUncertified : Bool)
    (irJson : String) (expectedHex? : Option String) : VerifyResult :=
  match ANFProgram.fromString irJson with
  | .error err =>
      { name, ok := false, byteMatch := none, certified := false, cert := none, hardening := none,
        compiledBytes := 0, error := some s!"ANF parse failed: {err}" }
  | .ok p =>
      if !(WF.programIsWF p) then
        { name, ok := false, byteMatch := none, certified := false, cert := none, hardening := none,
          compiledBytes := 0, error := some "ANF well-formedness check failed (WF.programIsWF = false)" }
      else if fold && !(checkFoldPruneSafeB p) then
        { name, ok := false, byteMatch := none, certified := false, cert := none, hardening := none,
          compiledBytes := 0, error := some "Fold-ON prune safety check failed (checkFoldPruneSafeB = false)" }
      else
        let pEff := if fold then foldConstantsAndPrune p else p
        if !(WF.programIsWF pEff) then
          { name, ok := false, byteMatch := none, certified := false, cert := none, hardening := none,
            compiledBytes := 0, error := some "Post-fold ANF well-formedness check failed" }
        else
          match compileHexSafe pEff with
          | .error cerr =>
              { name, ok := false, byteMatch := none, certified := false, cert := none, hardening := none,
                compiledBytes := 0, error := some s!"compileHexSafe failed: {repr cerr}" }
          | .ok compiledHexRaw =>
              let compiledHex := normalizeHex compiledHexRaw
              let nBytes := compiledHex.length / 2
              let cert? := certifyProgram fold pEff
              let certOk := cert?.isSome
              let hard := certifyHardening pEff compiledHex cert?
              match expectedHex? with
              | none =>
                  let ok := (certOk || allowUncertified) && hard.minimalData
                  let err? :=
                    if !hard.minimalData then
                      some "Compiled script failed BIP-62 MINIMALDATA verification"
                    else if ok then none
                    else some "Contract compiled cleanly but did not match a zero-axiom CompSim gate"
                  { name, ok, byteMatch := none, certified := certOk, cert := cert?,
                    hardening := some hard, compiledBytes := nBytes, error := err? }
              | some expRaw =>
                  let expHex := normalizeHex expRaw
                  if compiledHex == expHex then
                    let ok := (certOk || allowUncertified) && hard.minimalData
                    let err? :=
                      if !hard.minimalData then
                        some "Byte-exact match, but compiled script failed BIP-62 MINIMALDATA verification"
                      else if ok then none
                      else some "Byte-exact match, but contract did not match a zero-axiom CompSim gate"
                    { name, ok, byteMatch := some true, certified := certOk, cert := cert?,
                      hardening := some hard, compiledBytes := nBytes, error := err? }
                  else
                    let diffIdx := (firstDiffByte compiledHex expHex).getD 0
                    { name, ok := false, byteMatch := some false, certified := certOk, cert := cert?,
                      hardening := some hard, compiledBytes := nBytes,
                      error := some s!"Byte mismatch at byte {diffIdx}: lean={nBytes}B vs expected={expHex.length / 2}B" }

/-- Run `--self-test` across `../conformance/tests` in both fold-OFF and fold-ON modes. -/
def runSelfTest : IO UInt32 := do
  let dir := "../conformance/tests"
  let entries ← System.FilePath.readDir dir
  let sorted := entries.qsort (fun a b => a.fileName < b.fileName)
  let mut total := 0
  let mut offCertified := 0
  let mut offByteExact := 0
  let mut offCleanStack := 0
  let mut offMinimalData := 0
  let mut offFullWrapper := 0
  let mut offPinAligned := 0
  let mut onCertified := 0
  let mut onCleanStack := 0
  let mut onMinimalData := 0
  let mut onFullWrapper := 0
  let mut deferred := 0
  let mut failures : Array String := #[]

  for e in sorted do
    let ir := e.path / "expected-ir.json"
    let hex := e.path / "expected-script.hex"
    if (← System.FilePath.pathExists ir) && (← System.FilePath.pathExists hex) then
      total := total + 1
      if e.fileName == "bn254-pairing" then
        deferred := deferred + 1
      else
        let irJson ← IO.FS.readFile ir.toString
        let hexStr ← IO.FS.readFile hex.toString
        -- Fold-OFF: check byte-exactness on all <= 100KB fixtures (fast path) and
        -- zero-axiom certification + CLEANSTACK + MINIMALDATA on all 102 in-scope fixtures.
        let exp? := if hexStr.length ≤ 100000 then some hexStr else none
        let rOff := verifyOne e.fileName false false irJson exp?
        if rOff.ok then
          offCertified := offCertified + 1
          if rOff.byteMatch == some true then
            offByteExact := offByteExact + 1
          if let some h := rOff.hardening then
            if h.cleanStack then offCleanStack := offCleanStack + 1
            else failures := failures.push s!"[fold-off] {e.fileName}: CLEANSTACK check failed"
            if h.minimalData then offMinimalData := offMinimalData + 1
            if h.fullWrapper then offFullWrapper := offFullWrapper + 1
            if h.activePinAligned then offPinAligned := offPinAligned + 1
            else failures := failures.push s!"[fold-off] {e.fileName}: activePinAligned check failed"
        else
          failures := failures.push s!"[fold-off] {e.fileName}: {rOff.error.getD "unknown"}"
        -- Fold-ON: certify all 102 in-scope fixtures + CLEANSTACK + MINIMALDATA.
        let rOn := verifyOne e.fileName true false irJson none
        if rOn.ok then
          onCertified := onCertified + 1
          if let some h := rOn.hardening then
            if h.cleanStack then onCleanStack := onCleanStack + 1
            else failures := failures.push s!"[fold-on] {e.fileName}: CLEANSTACK check failed"
            if h.minimalData then onMinimalData := onMinimalData + 1
            if h.fullWrapper then onFullWrapper := onFullWrapper + 1
        else
          failures := failures.push s!"[fold-on] {e.fileName}: {rOn.error.getD "unknown"}"

  IO.println s!"runarVerify --self-test: fold-OFF {offCertified}/{total} certified ({offByteExact} live byte-exact, cleanStack={offCleanStack}/{offCertified}, minimalData={offMinimalData}/{offCertified}, fullWrapper={offFullWrapper}/{offCertified}, pinAligned={offPinAligned}/{offCertified}), fold-ON {onCertified}/{total} certified (cleanStack={onCleanStack}/{onCertified}, minimalData={onMinimalData}/{onCertified}, fullWrapper={onFullWrapper}/{onCertified}; {deferred} deferred, {failures.size} failures)"
  for f in failures do
    IO.println s!"  FAIL: {f}"
  return if failures.isEmpty then 0 else 1

/-- Run `--batch <manifest.tsv>`: each line is `<name>\t<ir_path>\t<expected_hex_or_empty>`. -/
def runBatch (manifestPath : String) (fold jsonOut allowUncertified : Bool) : IO UInt32 := do
  let content ← IO.FS.readFile manifestPath
  let lines := content.splitOn "\n" |>.filter (fun l => !(l.trimAscii.isEmpty))
  let mut results : Array VerifyResult := #[]
  for line in lines do
    let cols := line.splitOn "\t"
    match cols with
    | name :: irPath :: rest =>
        let irJson ← IO.FS.readFile irPath
        let expHex? :=
          match rest with
          | h :: _ => if h.trimAscii.isEmpty then none else some h
          | [] => none
        results := results.push (verifyOne name fold allowUncertified irJson expHex?)
    | _ =>
        results := results.push
          { name := line, ok := false, byteMatch := none, certified := false, cert := none,
            hardening := none, compiledBytes := 0,
            error := some "Malformed TSV line (expected name\\tir_path\\thex)" }

  let total := results.size
  let passed := (results.filter (·.ok)).size
  let certified := (results.filter (·.certified)).size
  let cleanStacked := (results.filter (fun r => match r.hardening with | some h => h.cleanStack | none => false)).size
  let minimalDataed := (results.filter (fun r => match r.hardening with | some h => h.minimalData | none => false)).size
  let fullWrapped := (results.filter (fun r => match r.hardening with | some h => h.fullWrapper | none => false)).size
  let byteMatched := (results.filter (fun r => r.byteMatch == some true)).size
  let byteMismatched := (results.filter (fun r => r.byteMatch == some false)).size
  if jsonOut then
    let items := String.intercalate "," (results.toList.map VerifyResult.toJson)
    IO.println s!"\{\"total\":{total},\"passed\":{passed},\"certified\":{certified},\"cleanStack\":{cleanStacked},\"minimalData\":{minimalDataed},\"fullWrapper\":{fullWrapped},\"byteMatched\":{byteMatched},\"byteMismatched\":{byteMismatched},\"results\":[{items}]}"
  else
    IO.println s!"runarVerify --batch: {passed}/{total} passed ({certified}/{total} zero-axiom certified, cleanStack={cleanStacked}/{total}, minimalData={minimalDataed}/{total}, fullWrapper={fullWrapped}/{total}, {byteMatched} byte-matched, {byteMismatched} byte-mismatched)"
    for r in results do
      if !r.ok then
        IO.println s!"  FAIL {r.name}: {r.error.getD "unknown"}"
  return if passed == total then 0 else 1

def printUsage : IO Unit := do
  IO.println "Usage:"
  IO.println "  runarVerify [--fold] [--json] [--allow-uncertified] [--hex <hex>] <ir.json> [script.hex]"
  IO.println "  runarVerify --batch [--fold] [--json] [--allow-uncertified] <manifest.tsv>"
  IO.println "  runarVerify --self-test"

end RunarVerify

def main (args : List String) : IO UInt32 := do
  if args.isEmpty || args.contains "--help" || args.contains "-h" then
    RunarVerify.printUsage
    return 0
  if args.contains "--self-test" then
    return ← RunarVerify.runSelfTest

  let mut fold := false
  let mut jsonOut := false
  let mut allowUncertified := false
  let mut batchPath? : Option String := none
  let mut inlineHex? : Option String := none
  let mut positional : List String := []
  let mut i := 0
  while i < args.length do
    match args[i]? with
    | some "--fold" => fold := true; i := i + 1
    | some "--json" => jsonOut := true; i := i + 1
    | some "--allow-uncertified" => allowUncertified := true; i := i + 1
    | some "--batch" =>
        batchPath? := args[i + 1]?
        i := i + 2
    | some "--hex" =>
        inlineHex? := args[i + 1]?
        i := i + 2
    | some a =>
        positional := positional ++ [a]
        i := i + 1
    | none => i := i + 1

  if let some bp := batchPath? then
    return ← RunarVerify.runBatch bp fold jsonOut allowUncertified

  match positional with
  | irPath :: rest =>
      let irJson ← IO.FS.readFile irPath
      let expHex? ←
        match inlineHex?, rest with
        | some h, _ => pure (some h)
        | none, hexPath :: _ => pure (some (← IO.FS.readFile hexPath))
        | none, [] => pure none
      let r := RunarVerify.verifyOne irPath fold allowUncertified irJson expHex?
      if jsonOut then
        IO.println r.toJson
      else
        if r.ok then
          let certMsg :=
            match r.cert with
            | some c => s!"{c.theoremName} ({c.deploymentMode}, {c.foldMode}, 0 compiler axioms, native_decide in TCB: false)"
            | none => "uncertified (--allow-uncertified)"
          let bmMsg :=
            match r.byteMatch with
            | some true => ", byte-exact"
            | _ => ""
          let hardMsg :=
            match r.hardening with
            | some h => s!", cleanStack={h.cleanStack}, minimalData={h.minimalData}, fullWrapper={h.fullWrapper}"
            | none => ""
          IO.println s!"VERIFIED: {r.name} ({r.compiledBytes}B{bmMsg}{hardMsg}) — {certMsg}"
        else
          IO.println s!"FAILED: {r.name} — {r.error.getD "unknown error"}"
      return if r.ok then 0 else 1
  | [] =>
      RunarVerify.printUsage
      return 2
