import RunarVerification.ANF.ConstantFold
import RunarVerification.ANF.Json
import RunarVerification.Pipeline
import RunarVerification.Stack.CompSim.EndToEnd

open RunarVerification ANF ConstantFold Pipeline Stack

/-!
# Fold-ON Conformance & Parity Harness (`foldParity`)

Walks every conformance fixture under `../conformance/tests/`:
1. Parses `expected-ir.json` and verifies `WF.programIsWF p`.
2. Runs `foldConstantsAndPrune p` and verifies `checkFoldPruneSafeB p = true`
   (certifying zero-axiom semantic preservation of folding + orphan pruning).
3. Verifies `WF.programIsWF (foldConstantsAndPrune p) = true`.
4. Verifies `CompSim` direct `VERIFIED` certification on `foldConstantsAndPrune p`
   (either directly or under `CompSim.bindCanonicalCtorProps`).
5. Optionally (`--dump-hex <outDir>`), writes fold-ON `compileHex` output for
   each fixture (skipping fixtures whose `expected-script.hex` exceeds 100 KB
   unless `--full` is passed) so an external script can cross-check exact
   byte-for-byte parity against the TypeScript compiler (`disableConstantFolding: false`).
-/

private def isCompSimDirect (q : ANFProgram) : Bool :=
  match q.methods.filter (·.isPublic) with
  | [_] =>
      CompSim.compSimStraightLineVerifiedB q
      || CompSim.compSimCFVerifiedB q
      || CompSim.compSimWotsTailVerifiedB q
      || CompSim.compSimStatefulLowSVerifiedB q
      || CompSim.compSimStatefulVerifiedB q
      || CompSim.compSimRawScriptVerifiedB q
  | _ :: _ :: _ =>
      CompSim.compSimDispatchVerifiedB q
      || CompSim.compSimStatefulDispatchVerifiedB q
  | [] => false

private def isCompSimCertified (p : ANFProgram) : Bool :=
  let pDep := CompSim.bindCanonicalCtorProps p
  isCompSimDirect p || (isCompSimDirect pDep && (compileSafe pDep).isOk)

/-- Per-fixture fold-ON outcome. -/
inductive FoldOutcome where
  | verified (changed : Bool)
  | deferred
  | fail (msg : String)

/-- Pure per-fixture check (kept out of the `IO` loop so the tallies cannot be
lost to `do`-block mutation scoping). -/
def checkFixtureFold (name irJson : String) : FoldOutcome × Option ANFProgram :=
  match ANFProgram.fromString irJson with
  | .error err =>
      if name == "bn254-pairing" then (.deferred, none)
      else (.fail s!"{name}: parse failed ({err})", none)
  | .ok p =>
      if name == "bn254-pairing" then (.deferred, none)
      else if !(WF.programIsWF p) then (.fail s!"{name}: input not WF", none)
      else
        let pFold := foldConstantsAndPrune p
        let pruneOk := checkFoldPruneSafeB p
        let wfOk := WF.programIsWF pFold
        let compOk := (compileSafe pFold).isOk
        let directOk := isCompSimCertified pFold
        let beforeCount := p.methods.foldl (fun acc m => acc + countTotalBindings m.body) 0
        let afterCount := pFold.methods.foldl (fun acc m => acc + countTotalBindings m.body) 0
        if pruneOk && wfOk && compOk && directOk then
          (.verified (beforeCount != afterCount), some pFold)
        else
          (.fail s!"{name}: pruneOk={pruneOk} wfOk={wfOk} compOk={compOk} directOk={directOk} (bindings {beforeCount}->{afterCount})", none)

def main (args : List String) : IO Unit := do
  let dumpDir? : Option String :=
    match args.dropWhile (· != "--dump-hex") with
    | _ :: d :: _ => some d
    | _ => none
  let fullMode := args.contains "--full"
  if let some d := dumpDir? then
    IO.FS.createDirAll d
  let dir := "../conformance/tests"
  let entries ← System.FilePath.readDir dir
  let sorted := entries.qsort (fun a b => a.fileName < b.fileName)
  let mut outcomes : Array (String × FoldOutcome) := #[]
  for e in sorted do
    let ir := e.path / "expected-ir.json"
    let hex := e.path / "expected-script.hex"
    if (← System.FilePath.pathExists ir) && (← System.FilePath.pathExists hex) then
      let irJson ← IO.FS.readFile ir.toString
      let (out, pFold?) := checkFixtureFold e.fileName irJson
      outcomes := outcomes.push (e.fileName, out)
      if let (some d, some pFold) := (dumpDir?, pFold?) then
        let hexStr ← IO.FS.readFile hex.toString
        if fullMode || hexStr.length ≤ 100000 then
          IO.FS.writeFile s!"{d}/{e.fileName}.hex" (compileHex pFold)
  let total := outcomes.size
  let verified := (outcomes.filter fun o => match o.2 with | .verified _ => true | _ => false).size
  let changed := (outcomes.filter fun o => match o.2 with | .verified true => true | _ => false).size
  let deferred := (outcomes.filter fun o => match o.2 with | .deferred => true | _ => false).size
  let failures := outcomes.toList.filterMap fun o => match o.2 with | .fail m => some m | _ => none
  IO.println s!"foldParity: {verified}/{total} VERIFIED ({deferred} deferred, {changed} changed by fold+prune, {failures.length} failures)"
  for o in outcomes do
    if let .verified true := o.2 then
      IO.println s!"  changed: {o.1}"
  for f in failures do
    IO.println s!"  FAIL: {f}"
  if !failures.isEmpty then
    IO.Process.exit 1
