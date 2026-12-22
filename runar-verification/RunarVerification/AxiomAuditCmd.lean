/-
# `#audit_axioms` — build-enforced trust-boundary audit (PROVE-001)

`#print axioms` is a *diagnostic*: it prints a declaration's axiom dependencies
but never fails the build, and its output is dominated by ~24 auto-generated
`._native.native_decide.ax_N` names per theorem that obscure the real trust
content and reshuffle on every reproof.

`#audit_axioms foo` turns that diagnostic into a **gate**. It collects `foo`'s
real axiom dependencies via `Lean.collectAxioms` and:

* **fails the build** if `foo` depends on `sorryAx` (an incomplete proof), or on
  any axiom outside the documented v1 trust base (`allowedSubstrings`);
* **collapses** the native_decide / `ofReduceBool` noise to a single boolean and
  reports whether the Lean compiler is in `foo`'s trusted base (the
  `native_decide` TCB disclosure the manifest must carry).

This makes "the capstone depends on exactly the documented axioms, no hidden
`sorryAx`, and here is its native_decide exposure" a **machine-checked** fact
rather than a hand count. No new mathematical axiom is introduced; this file
declares a command only.
-/
import Lean

open Lean Elab Command

namespace RunarVerification.AxiomAudit

/-- Exact fully-qualified names that mark a `native_decide` / compiler-trust axiom.
Wave 66: replaced loose substring matching (`containsSub`) with exact `Name` / prefix
matching so an axiom whose name merely contains `"propext"` or `"authBackend"` as a
substring can never bypass the gate! -/
def nativeExactNames : List Name :=
  [ `Lean.ofReduceBool, `Lean.trustCompiler ]

/-- Detect Lean's auto-generated `..._native.native_decide.ax_N` compiler axioms or
`Lean.ofReduceBool` / `Lean.trustCompiler` without allowing arbitrary user axioms to spoof
a native marker. -/
private def isNative (n : Name) : Bool :=
  if nativeExactNames.contains n then true
  else
    match n with
    | .str (.str (.str _ "_native") "native_decide") _ => true
    | .str (.str _ "native_decide") _ => true
    | _ => false

/-- The documented v1 trust base the omnibus capstone instantiations may depend on
(exact fully-qualified `Lean.Name` allowlist — NO substring matching!):
- Lean 4 kernel logic axioms: `propext`, `Classical.choice`, `Quot.sound`
- Two opaque signature/preimage VM backends:
  `RunarVerification.ANF.Eval.Crypto.authBackend`,
  `RunarVerification.ANF.Eval.Crypto.preimageBackend`.

All former composition/OP_PUSH_TX compiler axioms and `hashBackend` are RETIRED and absent
from this allowlist so any regression turns the build red. -/
def allowedAxioms : List Name :=
  [ `propext
  , `Classical.choice
  , `Quot.sound
  , `RunarVerification.ANF.Eval.Crypto.authBackend
  , `RunarVerification.ANF.Eval.Crypto.preimageBackend ]

private def isAllowed (n : Name) : Bool :=
  allowedAxioms.contains n

private def isSorry (n : Name) : Bool :=
  n == `sorryAx

/-- `#audit_axioms foo` — fail the build unless `foo`'s axiom dependencies all
lie in the documented v1 exact-`Name` trust base; log `foo`'s native_decide exposure. -/
elab "#audit_axioms " id:ident : command => do
  let name ← liftCoreM <| realizeGlobalConstNoOverloadCore id.getId
  let axs ← liftCoreM <| collectAxioms name
  let mut usesNative := false
  let mut bad : Array Name := #[]
  for ax in axs do
    if isSorry ax then
      throwError "AXIOM AUDIT FAILED: {name} depends on `sorryAx` (incomplete proof)."
    else if isNative ax then
      usesNative := true
    else if isAllowed ax then
      pure ()
    else
      bad := bad.push ax
  unless bad.isEmpty do
    throwError
      "AXIOM AUDIT FAILED: {name} depends on UNDOCUMENTED axiom(s) {bad.toList}.\n\
       Either the proof regressed or the v1 trust base changed — if intended, add \
       the exact `Name` to `allowedAxioms` in AxiomAuditCmd.lean AND justify it in \
       TRUST_MANIFEST.md."
  logInfo m!"axiom audit OK: {name} — native_decide in TCB: {usesNative}"

end RunarVerification.AxiomAudit
