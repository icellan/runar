import RunarVerification.ANF.ConstantFold
import RunarVerification.ANF.Json
import RunarVerification.Pipeline
import RunarVerification.Stack.CompSim.EndToEnd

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

def VerifyResult.toJson (r : VerifyResult) : String :=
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
  let errJson :=
    match r.error with
    | some e => s!"\"{jsonEscape e}\""
    | none => "null"
  s!"\{\"name\":\"{jsonEscape r.name}\",\"ok\":{r.ok},\"byteMatch\":{bmJson},\"certified\":{r.certified},\"compiledBytes\":{r.compiledBytes},\"certificate\":{certJson},\"error\":{errJson}}"

/-- Validate one contract IR JSON string against an optional expected script hex. -/
def verifyOne (name : String) (fold : Bool) (allowUncertified : Bool)
    (irJson : String) (expectedHex? : Option String) : VerifyResult :=
  match ANFProgram.fromString irJson with
  | .error err =>
      { name, ok := false, byteMatch := none, certified := false, cert := none,
        compiledBytes := 0, error := some s!"ANF parse failed: {err}" }
  | .ok p =>
      if !(WF.programIsWF p) then
        { name, ok := false, byteMatch := none, certified := false, cert := none,
          compiledBytes := 0, error := some "ANF well-formedness check failed (WF.programIsWF = false)" }
      else if fold && !(checkFoldPruneSafeB p) then
        { name, ok := false, byteMatch := none, certified := false, cert := none,
          compiledBytes := 0, error := some "Fold-ON prune safety check failed (checkFoldPruneSafeB = false)" }
      else
        let pEff := if fold then foldConstantsAndPrune p else p
        if !(WF.programIsWF pEff) then
          { name, ok := false, byteMatch := none, certified := false, cert := none,
            compiledBytes := 0, error := some "Post-fold ANF well-formedness check failed" }
        else
          match compileHexSafe pEff with
          | .error cerr =>
              { name, ok := false, byteMatch := none, certified := false, cert := none,
                compiledBytes := 0, error := some s!"compileHexSafe failed: {repr cerr}" }
          | .ok compiledHexRaw =>
              let compiledHex := normalizeHex compiledHexRaw
              let nBytes := compiledHex.length / 2
              let cert? := certifyProgram fold pEff
              let certOk := cert?.isSome
              match expectedHex? with
              | none =>
                  let ok := certOk || allowUncertified
                  let err? :=
                    if ok then none
                    else some "Contract compiled cleanly but did not match a zero-axiom CompSim gate"
                  { name, ok, byteMatch := none, certified := certOk, cert := cert?,
                    compiledBytes := nBytes, error := err? }
              | some expRaw =>
                  let expHex := normalizeHex expRaw
                  if compiledHex == expHex then
                    let ok := certOk || allowUncertified
                    let err? :=
                      if ok then none
                      else some "Byte-exact match, but contract did not match a zero-axiom CompSim gate"
                    { name, ok, byteMatch := some true, certified := certOk, cert := cert?,
                      compiledBytes := nBytes, error := err? }
                  else
                    let diffIdx := (firstDiffByte compiledHex expHex).getD 0
                    { name, ok := false, byteMatch := some false, certified := certOk, cert := cert?,
                      compiledBytes := nBytes,
                      error := some s!"Byte mismatch at byte {diffIdx}: lean={nBytes}B vs expected={expHex.length / 2}B" }

/-- Run `--self-test` across `../conformance/tests` in both fold-OFF and fold-ON modes. -/
def runSelfTest : IO UInt32 := do
  let dir := "../conformance/tests"
  let entries ← System.FilePath.readDir dir
  let sorted := entries.qsort (fun a b => a.fileName < b.fileName)
  let mut total := 0
  let mut offCertified := 0
  let mut offByteExact := 0
  let mut onCertified := 0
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
        -- zero-axiom certification on all 102 in-scope fixtures.
        let exp? := if hexStr.length ≤ 100000 then some hexStr else none
        let rOff := verifyOne e.fileName false false irJson exp?
        if rOff.ok then
          offCertified := offCertified + 1
          if rOff.byteMatch == some true then
            offByteExact := offByteExact + 1
        else
          failures := failures.push s!"[fold-off] {e.fileName}: {rOff.error.getD "unknown"}"
        -- Fold-ON: certify all 102 in-scope fixtures.
        let rOn := verifyOne e.fileName true false irJson none
        if rOn.ok then
          onCertified := onCertified + 1
        else
          failures := failures.push s!"[fold-on] {e.fileName}: {rOn.error.getD "unknown"}"

  IO.println s!"runarVerify --self-test: fold-OFF {offCertified}/{total} certified ({offByteExact} live byte-exact), fold-ON {onCertified}/{total} certified ({deferred} deferred, {failures.size} failures)"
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
            compiledBytes := 0, error := some "Malformed TSV line (expected name\\tir_path\\thex)" }

  let total := results.size
  let passed := (results.filter (·.ok)).size
  let certified := (results.filter (·.certified)).size
  let byteMatched := (results.filter (fun r => r.byteMatch == some true)).size
  let byteMismatched := (results.filter (fun r => r.byteMatch == some false)).size
  if jsonOut then
    let items := String.intercalate "," (results.toList.map VerifyResult.toJson)
    IO.println s!"\{\"total\":{total},\"passed\":{passed},\"certified\":{certified},\"byteMatched\":{byteMatched},\"byteMismatched\":{byteMismatched},\"results\":[{items}]}"
  else
    IO.println s!"runarVerify --batch: {passed}/{total} passed ({certified}/{total} zero-axiom certified, {byteMatched} byte-matched, {byteMismatched} byte-mismatched)"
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
          IO.println s!"VERIFIED: {r.name} ({r.compiledBytes}B{bmMsg}) — {certMsg}"
        else
          IO.println s!"FAILED: {r.name} — {r.error.getD "unknown error"}"
      return if r.ok then 0 else 1
  | [] =>
      RunarVerify.printUsage
      return 2
