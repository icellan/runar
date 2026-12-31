import RunarVerification.ANF.Json
import RunarVerification.Script.Parse
import RunarVerification.Stack.Eval
import RunarVerification.Stack.Accept
import RunarVerification.Stack.NumEncoding
import RunarVerification.Stack.CompSim.BsvConsensusSemantics
import RunarVerification.Stack.CompSim.BsvConsensusLifting

/-!
# Adversarial Bitcoin Script VM Oracle (`vmOracle`)

Wave 13 / Wave 66 differential oracle exposing Lean's trusted unified BSV consensus VM
(`runBsvConsensusBytes` with `BsvExecFlags.nVersion1` / `BsvExecFlags.nVersion2`)
for adversarial opcode-by-opcode differential testing against production BSV consensus engines
(`@bsv/sdk` `Spend` and Go `go-sdk`) in `scripts/vm-differential-bsv.cts` and
`scripts/vm-fuzz-bsv.cts`.

## Usage
```
vmOracle [--tx-version 1|2] --batch <manifest.tsv>   # lines: <name>\t<unlockHex>\t<lockHex>
vmOracle --self-test                                 # built-in adversarial VM sanity checks
```

Default `--tx-version` is `1` (`BsvExecFlags.nVersion1`: strict `SCRIPT_VERIFY_MINIMALDATA`,
post-Genesis `OP_RETURN`, BIP-146 `NULLFAIL`, BIP-147 `NULLDUMMY`). Pass `--tx-version 2` for
BSV `nVersion = 2` (Chronicle / relaxed numeric `MINIMALDATA`).

Zero axioms, zero `native_decide`, zero `sorry`.
-/

open RunarVerification.ANF (parseHex?)
open RunarVerification.ANF.Eval (Value EvalError)
open RunarVerification.Script.Parse (parseScript)
open RunarVerification.Stack (StackOp encodeMinimalLE)
open RunarVerification.Stack.Eval (StackState runOps scriptAccepts)
open RunarVerification.Stack.CompSim.ConsensusHardening (scriptAcceptsClean)
open RunarVerification.Stack.CompSim.BsvConsensusSemantics
  (BsvExecFlags splitTopLevelOpReturn runOpsPostGenesis checkSigPushOnlyBytes scriptAcceptsBsv)
open RunarVerification.Stack.CompSim.BsvConsensusLifting (BsvConsensusEnv runBsvConsensusBytes)

namespace RunarVerification.VmOracle

private def byteToHex (b : UInt8) : String :=
  let n := b.toNat
  let hi := n / 16
  let lo := n % 16
  let digit (k : Nat) : Char :=
    if k < 10 then Char.ofNat ('0'.toNat + k)
    else Char.ofNat ('a'.toNat + (k - 10))
  String.ofList [digit hi, digit lo]

private def renderBytes (b : ByteArray) : String := Id.run do
  let mut s := ""
  for byte in b.toList do
    s := s ++ byteToHex byte
  return s

private def valueToHex : Value → String
  | .vBigint i  => renderBytes (encodeMinimalLE i)
  | .vBool true => "01"
  | .vBool false => ""
  | .vBytes b   => renderBytes b
  | .vOpaque b  => renderBytes b
  | .vThis      => "<this>"

private def jsonEscape (s : String) : String :=
  String.ofList (s.toList.flatMap fun c =>
    if c == '"' then ['\\', '"']
    else if c == '\\' then ['\\', '\\']
    else if c == '\n' then ['\\', 'n']
    else if c == '\r' then ['\\', 'r']
    else if c == '\t' then ['\\', 't']
    else [c])

private def errorToString : EvalError → String
  | .unboundName n     => s!"unboundName:{n}"
  | .unboundProperty n => s!"unboundProperty:{n}"
  | .typeError msg     => s!"typeError:{msg}"
  | .assertFailed      => "assertFailed"
  | .unsupported msg   => s!"unsupported:{msg}"
  | .divByZero         => "divByZero"

structure VmResult where
  name     : String
  accepted : Bool
  stackLen : Nat
  topHex   : Option String
  error    : Option String
  deriving Repr

private def oracleConsensusEnv (flags : BsvExecFlags) : BsvConsensusEnv :=
  { flags := flags
    ecdsaVerify := fun _ _ _ => false
    computeSighash := fun _ _ => none
    codeSepOffset := 0 }

def evalPairWithFlags (flags : BsvExecFlags) (name unlockHex lockHex : String) : VmResult :=
  let uTrim := unlockHex.trimAscii.toString
  let lTrim := lockHex.trimAscii.toString
  match (if uTrim.isEmpty then some ByteArray.empty else parseHex? uTrim),
        (if lTrim.isEmpty then some ByteArray.empty else parseHex? lTrim) with
  | none, _ =>
      { name, accepted := false, stackLen := 0, topHex := none, error := some "hexDecode:unlock" }
  | _, none =>
      { name, accepted := false, stackLen := 0, topHex := none, error := some "hexDecode:lock" }
  | some uBytes, some lBytes =>
      -- Wave 95/100 (Audit F6): Enforce SCRIPT_VERIFY_SIGPUSHONLY on scriptSig (`CScript::IsPushOnly`)
      -- when v1 malleability flags are active (`flags.requireMinimalNum = true`); Chronicle nVersion >= 2
      -- relaxes SIGPUSHONLY (matching @bsv/sdk, go-sdk, and bitcoin-sv v1.2.3 / bsvs).
      if flags.requireMinimalNum && !checkSigPushOnlyBytes uBytes then
        { name, accepted := false, stackLen := 0, topHex := none,
          error := some "unlock:SIGPUSHONLY" }
      else
      let env := oracleConsensusEnv flags
      let initState : StackState := {}
      match runBsvConsensusBytes env uBytes initState with
      | .error e =>
          { name, accepted := false, stackLen := 0, topHex := none,
            error := some s!"unlock:{errorToString e}" }
      | .ok afterUnlock =>
          -- Bitcoin Script clears altstack between scriptSig and scriptPubKey.
          let lockInit : StackState := { afterUnlock with altstack := [] }
          match runBsvConsensusBytes env lBytes lockInit with
          | .error e =>
              { name, accepted := false, stackLen := 0, topHex := none,
                error := some s!"lock:{errorToString e}" }
          | .ok finalState =>
              -- Wave 95 (Audit F6): BSV version-dependent main-stack-only CLEANSTACK (`scriptAcceptsBsv`):
              -- at nVersion <= 1 (`requireMinimalNum = true`), enforces `stack.length == 1` (ignoring altstack);
              -- at Chronicle nVersion > 1, relaxes CLEANSTACK to non-empty truthy main stack.
              let acc := scriptAcceptsBsv flags.requireMinimalNum (.ok finalState)
              let top := finalState.stack.head?.map valueToHex
              { name, accepted := acc, stackLen := finalState.stack.length,
                topHex := top, error := none }

def evalPair (name unlockHex lockHex : String) : VmResult :=
  evalPairWithFlags BsvExecFlags.nVersion1 name unlockHex lockHex

def VmResult.toJson (r : VmResult) : String :=
  let topJson := match r.topHex with | some h => s!"\"{jsonEscape h}\"" | none => "null"
  let errJson := match r.error with | some e => s!"\"{jsonEscape e}\"" | none => "null"
  s!"\{\"name\":\"{jsonEscape r.name}\",\"accepted\":{r.accepted},\"stackLen\":{r.stackLen},\"topHex\":{topJson},\"error\":{errJson}}"

/-- Built-in self-test verifying key BSV VM edge cases directly inside Lean under BOTH
`BsvExecFlags.nVersion1` (strict numeric `MINIMALDATA`) and `BsvExecFlags.nVersion2` (Chronicle). -/
def runSelfTest : IO UInt32 := do
  -- (name, unlockHex, lockHex, expectedAccepted under strict nVersion=1)
  let casesV1 : List (String × String × String × Bool) :=
    [ ("empty-stack-rejects",       "",     "",               false)
    , ("push-0-rejects",            "",     "00",             false)
    , ("push-neg0-80-rejects",      "",     "0180",           false)   -- CastToBool(-0) is false
    , ("push-0000-rejects",         "",     "020000",         false)   -- CastToBool(0x0000) is false
    , ("push-0080-rejects",         "",     "020080",         false)   -- CastToBool(0x0080) is false
    , ("push-8000-accepts",         "",     "028000",         true)    -- CastToBool(+128) is true
    , ("push-1-accepts",            "",     "51",             true)
    , ("push-neg1-accepts",         "",     "4f",             true)
    , ("bin2num-80-is-0",           "0180", "81009c",         true)    -- BIN2NUM(0x80) == 0
    , ("bin2num-0080-is-0",         "020080","81009c",        true)    -- BIN2NUM(0x0080) == 0
    , ("bin2num-ff00-is-255",       "02ff00","8102ff009c",    true)    -- BIN2NUM(0xff00) == 255
    , ("num2bin-neg1-4b",           "4f",   "5480040100008087", true)  -- NUM2BIN(-1, 4) == 01000080
    , ("num2bin-128-2b",            "028000","528002800087",  true)    -- NUM2BIN(128, 2) == 8000
    , ("num2bin-nonmin-data-v1-ok", "",     "0211005180",     true)    -- Wave 66: OP_NUM2BIN accepts non-minimal data!
    , ("num2bin-nonmin-size-v1-rej","",     "5102010080",     false)   -- Wave 66: OP_NUM2BIN rejects non-minimal size!
    , ("num2bin-overflow-rejects",  "028000","5180",          false)   -- NUM2BIN(128, 1) overflows!
    , ("num2bin-neg-width-rejects", "51",   "4f80",           false)   -- negative width aborts
    , ("div-neg-pos-trunc",         "018752","9601839c",      true)    -- -7 / 2 == -3 (trunc)
    , ("mod-neg-pos-trunc",         "018752","974f9c",        true)    -- -7 % 2 == -1 (trunc)
    , ("div-neg-neg-trunc",         "01870182","96539c",      true)    -- -7 / -2 == 3 (trunc)
    , ("mod-neg-neg-trunc",         "01870182","974f9c",      true)    -- -7 % -2 == -1 (trunc)
    , ("div-by-zero-rejects",       "5500", "96",             false)   -- 5 / 0 aborts
    , ("mod-by-zero-rejects",       "5500", "97",             false)   -- 5 % 0 aborts
    , ("split-oob-rejects",         "02aabb","537f",          false)   -- SPLIT(aabb, 3) aborts
    , ("split-neg-rejects",         "02aabb","4f7f",          false)   -- SPLIT(aabb, -1) aborts
    , ("lshift-basic",              "020001","519802000287",  true)    -- LSHIFT(0001, 1) == 0002
    , ("rshift-basic",              "020002","519902000187",  true)    -- RSHIFT(0002, 1) == 0001
    , ("lshift-cross-byte",         "020180","599802000087",  true)    -- LSHIFT(0180, 9) == 0000
    , ("lshift-neg-rejects",        "01ff", "4f98",           false)   -- negative LSHIFT aborts
    , ("rshift-neg-rejects",        "01ff", "4f99",           false)   -- negative RSHIFT aborts
    , ("and-len-mismatch-rejects",  "01ff02ffff","84",        false)   -- OP_AND len mismatch aborts
    , ("if-neg0-takes-else",        "0180", "6300675168",     true)    -- -0 IF 0 ELSE 1 ENDIF
    , ("notif-0080-takes-then",     "020080","6451670068",    true)    -- 0x0080 NOTIF 1 ELSE 0 ENDIF
    , ("notif-no-else-falsy",       "00",   "645168",         true)    -- 0 NOTIF 1 ENDIF
    , ("untaken-if-skips-divzero",  "00",   "63510096675168", true)    -- 0 IF 1 0 DIV ELSE 1 ENDIF
    , ("untaken-if-skips-return",   "00",   "636a675168",     true)    -- 0 IF RETURN ELSE 1 ENDIF
    , ("taken-return-rejects",      "51",   "636a675168",     false)   -- 1 IF RETURN ELSE 1 ENDIF (empty stack -> false)
    , ("postgen-opreturn-state-ok", "5553", "93589c6a080102030405060708", true) -- Wave 63 post-Genesis OP_RETURN state tail
    , ("postgen-opreturn-raw-tail", "51",   "6a4cffffdead",   true)    -- Wave 63 raw unparseable state tail ignored
    , ("postgen-taken-if-return-ok","5151", "636a04deadbeef6800", true) -- Wave 66 nested taken OP_RETURN halts truthy in runBsvConsensusBytes
    , ("codesep-with-opreturn-ok",  "5255", "ab95ab5a9cab6a080000000000000001", true) -- Wave 63 OP_CODESEPARATOR + OP_RETURN
    , ("altstack-roundtrip",        "57",   "6b6c579c",       true)    -- 7 TOALT FROMALT 7 NUMEQUAL
    , ("altstack-cleared-boundary", "516b", "6c",             false)   -- altstack cleared between unlock & lock
    , ("altstack-underflow-rejects","",     "6c",             false)   -- FROMALT on empty aborts
    , ("codesep-noop",              "51",   "ab",             true)    -- 1 CODESEPARATOR accepts
    , ("0notequal-bytes-17-f3",     "",     "011192",         true)    -- Wave 55 F3: push 17 (bytes) OP_0NOTEQUAL -> true
    , ("0notequal-bytes-neg0-v1-rej","",    "018092",         false)   -- -0 OP_0NOTEQUAL -> rejected under v1 MINIMALDATA
    , ("0notequal-bytes-0080-v1-rej","",    "02008092",       false)   -- padded -0 OP_0NOTEQUAL -> rejected under v1 MINIMALDATA
    , ("0notequal-nonmin-021100-rej","",    "02110092",       false)   -- Wave 66: non-minimal 0x1100 rejected under v1
    , ("0notequal-bytes-128",       "",     "02800092",       true)    -- 128 OP_0NOTEQUAL -> true
    , ("0notequal-size-nip-p1",     "",     "51928277",       true)    -- Wave 58 Deep P1 #1: OP_1 OP_0NOTEQUAL OP_SIZE OP_NIP -> 1
    , ("0notequal-0-size-nip",      "",     "00928277",       false)   -- OP_0 OP_0NOTEQUAL OP_SIZE OP_NIP -> 0 (rejects)
    , ("0notequal-true-size-1",     "",     "519282519c697551", true)  -- OP_SIZE(OP_0NOTEQUAL(1)) == 1
    , ("0notequal-false-size-0",    "",     "009282009c697551", true)  -- OP_SIZE(OP_0NOTEQUAL(0)) == 0
    , ("bin2num-021100-0notequal",  "",     "0211008192",     true)    -- Wave 58 Deep P1 #2: OP_BIN2NUM normalizes 0x1100 before OP_0NOTEQUAL
    , ("pick-nonmin-depth-v1-rej",  "",     "5152020100797777", false) -- Wave 66: non-minimal OP_PICK depth rejected under v1
    , ("rshift-00-numequal-v1-rej", "",     "515199009c",     false)   -- Wave 66: (1 >> 1) = [0x00] non-minimal rejected by OP_NUMEQUAL under v1
    , ("multisig-nonempty-dummy-rej","",    "510000ae",       false)   -- BIP-147 NULLDUMMY rejects non-empty dummy
    , ("multisig-empty-dummy-ok",   "",     "000000ae",       true)    -- BIP-147 NULLDUMMY accepts empty dummy
    , ("f6-sigpushonly-op-add-rej", "515193","5287",          false)   -- Wave 95 F6: SIGPUSHONLY rejects OP_ADD in scriptSig
    , ("f6-altstack-nonempty-v1-ok","51",   "6b51",           true)    -- Wave 95 F6: BSV CLEANSTACK checks main stack only
    , ("f6-equal-bin2num-v1-ok",    "51",   "518781",         true)    -- Wave 95 F6: OP_EQUAL bool -> OP_BIN2NUM
    ]
  -- (name, unlockHex, lockHex, expectedAccepted under relaxed nVersion=2)
  let casesV2 : List (String × String × String × Bool) :=
    [ ("0notequal-nonmin-021100-v2-ok", "", "02110092",         true)
    , ("pick-nonmin-depth-v2-ok",       "", "5152020100797777", true)
    , ("rshift-00-numequal-v2-ok",      "", "515199009c",       true)
    , ("f6-cleanstack-extra-v2-ok",     "51", "51",             true)  -- Wave 95 F6: Chronicle v2 relaxes CLEANSTACK
    , ("f6-nulldummy-nonempty-v2-ok",   "51", "0000ae",         true)  -- Wave 95 F6: Chronicle v2 relaxes NULLDUMMY
    ]
  let mut passed := 0
  let mut failed := 0
  for (name, uHex, lHex, exp) in casesV1 do
    let r := evalPairWithFlags BsvExecFlags.nVersion1 name uHex lHex
    if r.accepted == exp then
      passed := passed + 1
    else
      failed := failed + 1
      IO.println s!"FAIL [v1/{name}]: expected accepted={exp}, got accepted={r.accepted} err={r.error}"
  for (name, uHex, lHex, exp) in casesV2 do
    let r := evalPairWithFlags BsvExecFlags.nVersion2 name uHex lHex
    if r.accepted == exp then
      passed := passed + 1
    else
      failed := failed + 1
      IO.println s!"FAIL [v2/{name}]: expected accepted={exp}, got accepted={r.accepted} err={r.error}"
  let total := casesV1.length + casesV2.length
  IO.println s!"vmOracle --self-test: {passed}/{total} passed, {failed} failed"
  return if failed == 0 then 0 else 1

def runBatch (flags : BsvExecFlags) (manifestPath : String) : IO UInt32 := do
  let content ← IO.FS.readFile manifestPath
  for rawLine in content.splitOn "\n" do
    let line := if rawLine.endsWith "\r" then (rawLine.dropEnd 1).toString else rawLine
    if line.trimAscii.toString.isEmpty || line.startsWith "#" then
      continue
    let parts := line.splitOn "\t"
    match parts with
    | [name, uHex, lHex] =>
        let r := evalPairWithFlags flags name uHex lHex
        IO.println r.toJson
    | [name, uHex] =>
        let r := evalPairWithFlags flags name uHex ""
        IO.println r.toJson
    | _ =>
        IO.eprintln s!"vmOracle: malformed TSV line: {line}"
        return 2
  return 0

end RunarVerification.VmOracle

def main (args : List String) : IO UInt32 := do
  match args with
  | ["--self-test"] => RunarVerification.VmOracle.runSelfTest
  | ["--batch", path] =>
      RunarVerification.VmOracle.runBatch
        RunarVerification.Stack.CompSim.BsvConsensusSemantics.BsvExecFlags.nVersion1 path
  | ["--tx-version", "1", "--batch", path] =>
      RunarVerification.VmOracle.runBatch
        RunarVerification.Stack.CompSim.BsvConsensusSemantics.BsvExecFlags.nVersion1 path
  | ["--tx-version", "2", "--batch", path] =>
      RunarVerification.VmOracle.runBatch
        RunarVerification.Stack.CompSim.BsvConsensusSemantics.BsvExecFlags.nVersion2 path
  | _ =>
      IO.eprintln "Usage: vmOracle --self-test | vmOracle [--tx-version 1|2] --batch <manifest.tsv>"
      return 2
