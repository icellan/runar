import RunarVerification.Pipeline.Defs
import RunarVerification.ANF.Json
open RunarVerification ANF Pipeline

/-! ## Stored Lean compileHex output for the cryptoAxiomPending bucket

The cryptoAxiomPending fixtures (15 when this section was written; 22 now) are kept in a separate bucket because
their end-to-end proofs still rely on crypto assumptions. This section
stores the pre-computed Lean `compileHex` output as a `String` constant per
fixture, so default-mode `pipelineGolden` can compare each constant
against `expected-script.hex` without rerunning live compilation.

### Two-tier gating

* **Default mode**: cryptoAxiomPending fixtures are counted through
  stored Lean-produced constants. A fixture with `none` is reported as
  "unpopulated, regen needed" and remains outside the byte-exact gate.

* **Regen mode** (`RUNAR_VERIFICATION_REGEN=1`): for each fixture,
  re-run `compileHex` on the parsed IR and compare the live output
  against the stored constant. If they diverge, the constant is
  STALE — the lowering pass has changed since the last regen, and
  the constant must be refreshed via offline computation. The live
  hex is dumped to stderr in regen mode for copy-paste back into
  this table. Stale constants fail regen.

* **Full mode** (`RUNAR_VERIFICATION_FULL=1`, pre-existing): runs
  the live compileHex for all fixtures including cryptoAxiomPending.

Empirical timing: even the smallest cryptoAxiomPending fixture
(post-quantum-slhdsa, 377KB hex) takes >25 min on M-series mac.
A full regen of all the cryptoAxiomPending fixtures (15 when written; 22 now) is a multi-hour batch.

### How to (re)generate

```
cd runar-verification
RUNAR_VERIFICATION_REGEN=1 lake env ./.lake/build/bin/pipelineGolden 2>/tmp/regen.out
# Per-fixture live hex is written under RUNAR_VERIFICATION_REGEN_DIR,
# or /tmp/runar-verification-regen when that env var is unset. The same
# directory gets cryptoAxiomPendingExpected.generated.lean, a
# ready-to-review match table for the lookup below.
```
-/

/-! ## Model fingerprint — provenance for the stored crypto byte anchors

Finding #24. A stored `cryptoAxiomPendingExpected` constant is only as
trustworthy as the Lean model that produced it. Once any model source changes
(`Stack/Lower.lean`, a crypto codegen module, `Script/Emit.lean`, …), a constant
derived under the OLD model can still byte-equal `expected-script.hex` and keep
passing the default gate — even though the CURRENT model would now emit
something else. Nothing recorded WHICH model produced which constant, so that
kind of staleness was invisible: the anchor looked live and was inert.

`computeModelFingerprint` digests the Lean model's own sources at run time:

  * `RunarVerification.lean` (the library root),
  * every `RunarVerification/**/*.lean` module, and
  * `lean-toolchain` (the compiler that evaluates the model).

`tests/**` is deliberately EXCLUDED: the stored constants and the recorded
fingerprints live there, so recording a fingerprint must not perturb the
fingerprint. Files are sorted by path (so `readDir` order cannot change the
result) and each contributes its path bytes followed by its content bytes to a
64-bit FNV-1a accumulator. The rendered value also carries the file count and
total byte count — `v1:<files>f:<bytes>b:<hash>` — so a mismatch is diagnosable
at a glance.

This is a DRIFT detector, not a tamper-proof seal: FNV-1a is not
collision-resistant and a determined forger can defeat it. What it does buy is
the thing finding #24 asks for — the silent failure ("model moved, stored anchor
kept passing") becomes a loud one.

`main` FAILS when a LIVE (non-inert) anchor's recorded fingerprint is not the
fingerprint of the model on disk. There are exactly two legitimate responses:

  1. **Re-derive** (the only response that restores the anchor as evidence):
     `RUNAR_VERIFICATION_REGEN=1 lake env ./.lake/build/bin/pipelineGolden`
     live-compiles the fixtures and writes both the constants and their matching
     provenance entries — stamped with the CURRENT fingerprint and origin
     `.regenLive` — to
     `$RUNAR_VERIFICATION_REGEN_DIR/cryptoAxiomPendingExpected.generated.lean`.
  2. **Re-attest**: bump `modelFingerprintAdopted` to the `MODEL FINGERPRINT:`
     value printed by every run and leave the entries at `.inherited`. That is a
     REVIEWED, VISIBLE claim that the model change cannot have moved those
     fixtures' hex. It adds NO evidence, and every run prints how many live
     anchors rest on it.

Never respond by pasting `expected-script.hex` into the constant table — that
makes the anchor permanently tautological (see `cryptoAnchorGaps`).
-/

/-- 64-bit FNV-1a offset basis. -/
def mfFnvOffset : UInt64 := 14695981039346656037

/-- 64-bit FNV-1a prime. -/
def mfFnvPrime : UInt64 := 1099511628211

def mfFnvBytes (h : UInt64) (bs : ByteArray) : UInt64 :=
  bs.foldl (fun acc b => (acc ^^^ b.toUInt64) * mfFnvPrime) h

def mfFnvString (h : UInt64) (s : String) : UInt64 :=
  mfFnvBytes h s.toUTF8

def mfHexDigit (n : Nat) : Char :=
  if n < 10 then Char.ofNat (48 + n) else Char.ofNat (87 + n)

/-- Big-endian 16-nibble rendering of a `UInt64`. -/
def mfHex16 (n : UInt64) : String :=
  let rec go (i : Nat) (acc : String) : String :=
    match i with
    | 0 => acc
    | j + 1 => go j (acc.push (mfHexDigit (((n >>> (j * 4).toUInt64) &&& 15).toNat)))
  go 16 ""

/-- Every `*.lean` file under `root`, recursively. -/
partial def mfCollectLeanFiles (root : System.FilePath) : IO (Array System.FilePath) := do
  let mut out : Array System.FilePath := #[]
  for e in (← root.readDir) do
    if (← e.path.isDir) then
      out := out ++ (← mfCollectLeanFiles e.path)
    else if e.path.extension == some "lean" then
      out := out.push e.path
  pure out

/-- Exact executable model closure hashed by `computeModelFingerprint`.
Pinned by `scripts/check-tcb-drift.sh` to be a superset of the transitive import
closure of `RunarVerification/Pipeline/Defs.lean` and
`RunarVerification/ANF/Json.lean`, so proof-only modules cannot invalidate the
model fingerprint while any executable compiler change ALWAYS moves it. -/
def mfExecutableModelFiles : List String := [
  "RunarVerification/ANF/Eval/Defs.lean",
  "RunarVerification/ANF/Json.lean",
  "RunarVerification/ANF/Syntax.lean",
  "RunarVerification/ANF/Typed.lean",
  "RunarVerification/ANF/WF.lean",
  "RunarVerification/Crypto/HashBackend.lean",
  "RunarVerification/Crypto/NistEC.lean",
  "RunarVerification/Crypto/Secp256k1.lean",
  "RunarVerification/Crypto/Spec.lean",
  "RunarVerification/Crypto/WotsPlusSpec.lean",
  "RunarVerification/Pipeline/Defs.lean",
  "RunarVerification/Script/Emit/Defs.lean",
  "RunarVerification/Script/Syntax.lean",
  "RunarVerification/Stack/BabyBear.lean",
  "RunarVerification/Stack/Blake3.lean",
  "RunarVerification/Stack/Ec.lean",
  "RunarVerification/Stack/Eval.lean",
  "RunarVerification/Stack/Eval/Defs.lean",
  "RunarVerification/Stack/Lower.lean",
  "RunarVerification/Stack/Merkle.lean",
  "RunarVerification/Stack/NumEncoding.lean",
  "RunarVerification/Stack/P256P384.lean",
  "RunarVerification/Stack/Peephole/Defs.lean",
  "RunarVerification/Stack/SlhDsa.lean",
  "RunarVerification/Stack/Syntax.lean",
  "RunarVerification/Stack/Wots.lean",
  "RunarVerification/Stack/WotsPlus.lean",
  "lean-toolchain"
]

/-- Fingerprint of the executable Lean compiler model on disk (v2: scoped to
`mfExecutableModelFiles` — the full transitive import closure of `Pipeline.Defs`
and `ANF.Json`, plus `lean-toolchain`). Throws loudly when run from the wrong
working directory or if any executable model file is missing. -/
def computeModelFingerprint : IO String := do
  let sorted := mfExecutableModelFiles.toArray.qsort (· < ·)
  let mut h := mfFnvOffset
  let mut nbytes := 0
  for p in sorted do
    unless (← System.FilePath.pathExists p) do
      throw (IO.userError
        s!"model fingerprint: '{p}' not found — pipelineGolden must run from the runar-verification/ directory")
    h := mfFnvString h p
    let bs ← IO.FS.readBinFile p
    nbytes := nbytes + bs.size
    h := mfFnvBytes h bs
  pure s!"v2:{sorted.size}f:{nbytes}b:{mfHex16 h}"

/-- How a stored `cryptoAxiomPendingExpected` constant was established under the
fingerprint recorded next to it. -/
inductive AnchorOrigin where
  /-- Produced by a LIVE `RUNAR_VERIFICATION_REGEN=1` compile of the Lean model
  at the recorded fingerprint. The strongest tier: the constant is genuine
  second-implementation output. -/
  | regenLive
  /-- Byte-matches the golden but has never been re-derived live at the recorded
  fingerprint — either it predates this mechanism or a reviewer re-attested it
  after a model change. It counts toward the byte-exact gate exactly as before,
  but it is weaker evidence, and every run prints how many anchors are in this
  tier. -/
  | inherited
  /-- Declared INERT in `cryptoAnchorGaps` (unpopulated or stale). Contributes
  nothing to the byte-exact count, so it carries no fingerprint claim. -/
  | inert
  deriving BEq, Repr

/-- Provenance record for one stored `cryptoAxiomPendingExpected` constant. -/
structure AnchorProvenance where
  fixture : String
  origin : AnchorOrigin
  /-- Model fingerprint under which `origin` was established. -/
  modelFingerprint : String

/-- Directory holding Lean-produced stored hex anchors for `cryptoAxiomPending`
fixtures (relative to `runar-verification/`). Externalized from Lean source so
`tests/PipelineGolden.lean` stays ~40 KB instead of 26.5 MB while preserving the
exact same anti-paste provenance guarantees. -/
def cryptoAnchorsDir : System.FilePath := "tests" / "golden-anchors"

/-- Load a stored Lean-produced `compileHex` anchor from
`tests/golden-anchors/<fixture>.hex`, returning `none` if unpopulated.

Do not populate these files by copying `expected-script.hex` — generate them
only via live `RUNAR_VERIFICATION_REGEN=1`. -/
def loadCryptoAnchor (fixture : String) : IO (Option String) := do
  let p := cryptoAnchorsDir / s!"{fixture}.hex"
  if ← System.FilePath.pathExists p then
    let s := (← IO.FS.readFile p.toString).trimAscii.toString
    if s.isEmpty then pure none else pure (some s)
  else
    pure none

/--
Finding #24 — the Lean model fingerprint under which the provenance entries in
`cryptoAxiomPendingProvenance` were established.

Bump this ONLY as part of a reviewed change, to the value printed on the
`MODEL FINGERPRINT:` line of any `pipelineGolden` run. Bumping it re-attests
every `.inherited` entry — it is a claim that the model change cannot have moved
those fixtures' hex, and it adds no evidence. The evidence-producing path is
`RUNAR_VERIFICATION_REGEN=1` (origin `.regenLive`). See the "Model fingerprint"
section at the top of this file.

Recorded 2026-07-28, when the provenance gate was adopted. Re-derived the
same day after `Stack/Peephole.lean` gained tail-recursive runtime twins for
`applyPushOneAdd` / `applyPushOneSub` / `postFoldList` / `applyRollPickFold`
(the stack-overflow fix below): every one of the 8 live anchors was
re-established `.regenLive` at this fingerprint, so nothing here rests on a
re-attest.

RE-ATTESTED 2026-08-11 to `v1:63f:6932983b:4e30adafc9a52a5a`. The model
changed (ANF `ifVal` gained a `results` field; `Stack.Lower` gained
`adoptDeclaredResults` and a widened `bodyOuterRefs` + final-iteration
outer-ref clamping), which moved the fingerprint and made the 4 remaining
live anchors — `babybear`, `babybear-ext4`, `merkle-proof`,
`state-covenant` — formally unattested.

This re-attest is backed by MEASUREMENT, not by argument. Each of those 4
fixtures was compiled through `Pipeline.compileSafe` on this branch and on
unmodified `main` (a17037d6) and the FULL hex compared: byte-identical for
all four (md5 of the concatenated dump `44212fb1b7d0bfe241a338387cde108f`
on both sides). A `RUNAR_VERIFICATION_REGEN=1` re-derive would therefore
reproduce the stored constants unchanged and alter only this string.

Why the change cannot have moved them: the new `ifVal` lowering path is
guarded on `results` being non-empty (`match results with | [] => <the
pre-existing term>`), and none of these fixtures declares results; the loop
changes only ADD outer refs to the protected set, and these bodies' refs
were already protected. The measurement above is the evidence; this
paragraph is only the mechanism.

RE-DERIVED 2026-08-16 to `v1:63f:6937697b:ac0ecf48bb32e29e` (issue #150 —
`Stack.Lower`'s declared-results `ifVal` arm gained the per-arm trim and the
declared-result protection, which moved the fingerprint). This is NOT a
re-attest: a full `RUNAR_VERIFICATION_REGEN=1` run against the model on disk
live-compiled all 20 `cryptoAxiomPending` fixtures, and all 4 live anchors —
`babybear`, `babybear-ext4`, `merkle-proof`, `state-covenant` — came back
`[fresh]`, i.e. the CURRENT model's `compileHex` reproduced the stored
constants byte-for-byte. The constants are unchanged because none of those
fixtures declares `if` results; the evidence is the live regen, not that
argument.

RE-DERIVED 2026-08-16 to `v1:63f:6954088b:b2b0b6347dcf1ef0` (issue #151 —
`Stack/P256P384.lean` gained the reference's ECDSA hardening). Again a live
`RUNAR_VERIFICATION_REGEN=1` run, not a re-attest: every live anchor was
re-derived by the model on disk. The 8 unchanged ones came back `[fresh]`,
and the 4 P-256/P-384 anchors are NEW constants written from that same live
run — their hex byte-equals `expected-script.hex`, which is what took them
out of `cryptoAnchorGaps`.

RE-DERIVED 2026-08-16 to `v1:63f:7012439b:18c4fd1c3c762aa9` (issue #150 —
`Stack/Lower.lean`'s `.ifVal` arm gained the empty-else COPY pad and its
post-`OP_ENDIF` stale-slot reconcile, and the shadow-rebind emissions were
re-aligned with the TS peephole's fold decisions; that moved the model
fingerprint). NOT a re-attest: all 8 live anchors were re-derived by the
model on disk via sharded live regen (`RUNAR_VERIFICATION_REGEN=1
RUNAR_VERIFICATION_SHARD=n RUNAR_VERIFICATION_SHARDS=20`, shards 1, 2, 7, 8,
9, 10, 11, 20 — one anchor per shard, none shared with an SLH-DSA fixture).
Every one came back `[fresh]` AND `byte-exact=true`: the CURRENT model's
live `compileHex` reproduces both the stored constant and
`expected-script.hex`. No constant changed, so none is pasted. Slowest was
`p384-wallet` at 472 ms. (Each sharded run also reports `FAIL: byte-exact
match regressed: 47 < 54` — Gate 1 is not shard-aware, so it counts the
19 crypto fixtures the shard deliberately skipped as misses. That is an
artifact of sharding, not of the anchors; the unsharded default-mode run is
the gate that matters.)

That the bytes did not move is what the change predicts: the new lowering
fires only inside `lowerValueP`'s `.ifVal` arm, and these fixtures reach
their work through the crypto codegen modules, which emit StackOps directly.
The live regen is the evidence; this sentence is only the mechanism.

RE-DERIVED 2026-08-16 to `v1:63f:7029633b:2377fc960a3793f5` (issue #150 —
`Stack/Lower.lean` gained the `insideBranch` thread: `lowerValueP` /
`lowerBindingsP` / `lowerLoopItersP` carry a trailing `insideBranch : Bool`
optParam, the `.ifVal` arm sets it `true` for both arms, and the
`.updateProp` arm now SKIPS the stale-property-slot removal when it is set —
TS `lowerUpdateProp`'s `!this._insideBranch` guard. That moved the model
fingerprint). NOT a re-attest: all 8 live anchors were re-derived by the
model on disk via sharded live regen (`RUNAR_VERIFICATION_REGEN=1
RUNAR_VERIFICATION_SHARD=n RUNAR_VERIFICATION_SHARDS=20`, shards 1, 2, 7, 8,
9, 10, 11, 20 — one anchor per shard, none shared with an SLH-DSA fixture).
Every one came back `[fresh]` AND `byte-exact=true`: the CURRENT model's
live `compileHex` reproduces both the stored constant and
`expected-script.hex`. No constant changed, so none is pasted and none rests
on a re-attest. Slowest was `p384-wallet` at 449 ms.

That the bytes did not move is what the change predicts: the gate is read
only by the `.updateProp` arm, and it can only be SET by the `.ifVal` arm,
so a fixture with no branch-local `update_prop` lowers identically. None of
the 8 anchors has one — they reach their work through the crypto codegen
modules, which emit StackOps directly. The live regen is the evidence; this
sentence is only the mechanism.

RE-DERIVED 2026-08-16 to `v1:63f:7045462b:783c3011eeeb715a` (issue #150 —
`StackMap` became `List (Option String)`: a slot is now `some name` or the
ANONYMOUS `none` that the TS reference pushes at 291 of its 383 push sites
and that `restoreInheritedLayout`'s two bail-outs test for. That moved the
model fingerprint). NOT a re-attest: all 8 live anchors were re-derived by
the model on disk via sharded live regen (`RUNAR_VERIFICATION_REGEN=1
RUNAR_VERIFICATION_SHARD=n RUNAR_VERIFICATION_SHARDS=20`, shards 1, 2, 7, 8,
9, 10, 11, 20 — one anchor per shard, none shared with an SLH-DSA fixture).
Every one came back `[fresh]` AND `byte-exact=true`: the CURRENT model's
live `compileHex` reproduces both the stored constant and
`expected-script.hex`. No constant changed, so none is pasted and none rests
on a re-attest. Slowest was `p384-wallet` at 459 ms.

That the bytes did not move is what the migration predicts: it is a change
of REPRESENTATION only. `StackMap.push` still takes a `String` and every
push site in the lowering still goes through it, so every slot the model
builds is `some name`; `StackMap.pushAnon` has no call site yet. `depth?` /
`findFrom?` match `some name`, which on an all-named map is the same index
they returned before. The live regen is the evidence; this sentence is only
the mechanism.

RE-DERIVED 2026-08-16 to `v1:63f:7065466b:33964d8d76161432` (issue #150 —
`Stack/Lower.lean`'s `.ifVal` arm now records the depth-balance pad as an
anonymous slot, pads in a loop, tucks a pad under a value-producing arm's
result, and runs issue #149's `restoreInheritedLayout` on both arms. That
moved the model fingerprint). NOT a re-attest: all 8 live anchors were
re-derived by the model on disk via sharded live regen
(`RUNAR_VERIFICATION_REGEN=1 RUNAR_VERIFICATION_SHARD=n
RUNAR_VERIFICATION_SHARDS=20`, shards 1, 2, 7, 8, 9, 10, 11, 20 — one anchor
per shard, none shared with an SLH-DSA fixture). Every one came back
`[fresh]` AND `byte-exact=true`: the CURRENT model's live `compileHex`
reproduces both the stored constant and `expected-script.hex`. No constant
changed, so none is pasted and none rests on a re-attest. Slowest was
`p384-wallet` at 452 ms.

That the bytes did not move is what the change predicts: all four steps live
inside `lowerValueP`'s `.ifVal` arm, and these 8 anchors reach their work
through the crypto codegen modules, which emit StackOps directly. The wider
evidence is the full non-crypto sweep: of the 55 fixtures compiled live on
both sides, exactly ONE (`assert-false-guard`) changed hex. The live regen is
the evidence; this sentence is only the mechanism.

RE-DERIVED 2026-08-16 to `v1:63f:7066596b:aa22efefb572db62`
(`addOutputStateValuesLive` grew the `prop.type = ByteString` ⇒
`pushDataEncodeOps` arm the TS reference has at
`05-stack-lower.ts:3721-3724`; that moved the model fingerprint). NOT a
re-attest: all 8 live anchors were re-derived by the model on disk via
sharded live regen (`RUNAR_VERIFICATION_REGEN=1 RUNAR_VERIFICATION_SHARD=n
RUNAR_VERIFICATION_SHARDS=20`, shards 1, 2, 7, 8, 9, 10, 11, 20 — one anchor
per shard, none shared with an SLH-DSA fixture). Every one came back
`[fresh]` AND `byte-exact=true`. No constant changed. Slowest was
`p384-wallet` at 459 ms.

That the bytes did not move is what the change predicts: the new arm fires
only on a NON-readonly `ByteString` state property reached through an
`add_output` node, and none of these 8 anchors has one — they are EC / field
/ Merkle fixtures whose work is emitted by the crypto codegen modules. The
wider evidence is the full non-crypto sweep: of the 52 fixtures compiled
live on both sides, exactly ONE (`branched-readonly-len`) changed hex, and
it changed from divergent to byte-exact.

RE-DERIVED 2026-08-16 to `v1:63f:7070503b:ddd116534cbeacb4` (issue #100 —
`lowerMethod`'s `_codePart` provisioning gate grew the
`bindingsReadVarLenState` disjunct TS has at `05-stack-lower.ts:6036-6040`;
that moved the model fingerprint). NOT a re-attest: all 8 live anchors were
re-derived by the model on disk via sharded live regen
(`RUNAR_VERIFICATION_REGEN=1 RUNAR_VERIFICATION_SHARD=n
RUNAR_VERIFICATION_SHARDS=20`, shards 1, 2, 7, 8, 9, 10, 11, 20 — one anchor
per shard, none shared with an SLH-DSA fixture). Every one came back
`[fresh]` AND `byte-exact=true`. No constant changed. Slowest was
`p384-wallet` at 461 ms.

That the bytes did not move is what the change predicts: the new disjunct
can only ADD `_codePart` to a method that (a) calls `check_preimage` and
(b) reads a NON-readonly `ByteString` property. All 8 anchors fail (b) —
none declares a mutable `ByteString` — so their initial stack maps are
untouched. The wider evidence is the full non-crypto sweep: of the 52
fixtures compiled live on both sides, exactly ONE (`terminal-varlen-read`)
changed hex, and it changed from divergent to byte-exact.

RE-DERIVED 2026-08-16 to `v1:63f:7077368b:414dcb1119c8b710` (issue #99
Bug 1 — `lowerValueP`'s `.ifVal` arm grew the N ≥ 2 empty-else copy pad
`ifWithoutElseCopyPad` and its post-`OP_ENDIF` reconcile, and
`shadowRebind` grew the `singleResult` gate; that moved the model
fingerprint). NOT a re-attest: all 8 live anchors were re-derived by the
model on disk via sharded live regen (`RUNAR_VERIFICATION_REGEN=1
RUNAR_VERIFICATION_SHARD=n RUNAR_VERIFICATION_SHARDS=20`, shards 1, 2, 7,
8, 9, 10, 11, 20 — one anchor per shard, none shared with an SLH-DSA
fixture). Every one came back `[fresh]` AND `byte-exact=true`. No constant
changed. Slowest was `p384-wallet` at 455 ms.

That the bytes did not move is what the change predicts: both halves are
reached only from the `els = []`, `results = []` corner of the `.ifVal`
arm, and these 8 anchors reach their work through the crypto codegen
modules, which emit StackOps directly. The wider evidence is the full
non-crypto sweep: of the 52 fixtures compiled live on both sides, exactly
ONE (`cond-write-multi-field`) changed hex, and it changed from divergent
to byte-exact.

RE-DERIVED 2026-08-16 to `v1:63f:7083209b:e17200ad3d884482` (BUG-010 —
`lowerVerifyRabinSigOpsLive` grew the 5-opcode `OP_WITHIN` padding gate and
`Stack/Rabin` was re-modelled on the 15-opcode body; that moved the model
fingerprint). NOT a re-attest: all 8 live anchors were re-derived by the
model on disk via sharded live regen (`RUNAR_VERIFICATION_REGEN=1
RUNAR_VERIFICATION_SHARD=n RUNAR_VERIFICATION_SHARDS=20`, shards 1, 2, 7,
8, 9, 10, 11, 20 — one anchor per shard, none shared with an SLH-DSA
fixture). Every one came back `[fresh]` AND `byte-exact=true`. No constant
changed. Slowest was `p384-wallet` at 471 ms.

That the bytes did not move is what the change predicts: the new ops are
emitted only by the `func = "verifyRabinSig"` dispatch arm, and none of
these 8 anchors calls it. The wider evidence is the full non-crypto sweep:
of the 52 fixtures compiled live on both sides, exactly ONE
(`oracle-price`) changed hex, and it changed from divergent to byte-exact.

Re-derived again on 2026-08-16 after the `arrayElems` thread landed in
`Stack/Lower.lean` (`arrayElemsOf` + the trailing threaded parameter on
`lowerValueP` / `lowerLoopItersP` / `lowerBindingsP`, plumbed from
`lowerMethod`). The parameter is collected and threaded but not yet READ by
any arm, so the change is byte-neutral by construction; the fingerprint moved
only because it digests the model's SOURCES. All 8 live anchors were re-run
through sharded live regen (shards 1, 2, 7, 8, 9, 10, 11, 20 of 20) and every
one came back `[fresh]` AND `byte-exact=true`. No constant changed, so none is
pasted and none rests on a re-attest. Slowest was `p384-wallet` at 452 ms.
The wider evidence is the default sweep: byte-exact stayed at 59/72 with the
`baselineMatches` set unchanged (no regression notice, no new promotion).

Re-derived once more on 2026-08-16 after the `arrayElems` table was WIRED UP:
`.arrayLiteral` became metadata-only and `checkMultiSig` now pulls the real
elements (see `multisig` in `baselineMatches`). All 8 live anchors were re-run
through the same sharded live regen and every one came back `[fresh]` AND
`byte-exact=true`; the slowest was `p384-wallet` at 462 ms. That the bytes did
not move is what the change predicts: both edited arms are reachable only from
an `array_literal` binding or a `checkMultiSig` call, and none of these 8
anchors contains either. The wider evidence is the default sweep: byte-exact
moved 59 → 60 and the ONLY fixture that changed is `multisig`, which changed
from divergent to byte-exact.
Re-derived again after NEW-018 landed in `Stack/Lower.lean`: `lowerIf`'s three
name-set sites now reconcile by MULTIPLICITY (`consumedNamesMulti`,
`lostNamesMulti`, `consumedCount`, and `removeConsumedAtDepths` routed through
the new `dropDepthsFor`), mirroring the reference compiler, which had already
moved. This is a semantic change, not a threading one, so it is NOT byte-neutral
by construction and a re-attest would have been a claim rather than evidence.

The full live regen was run instead (`RUNAR_VERIFICATION_REGEN=1`): all 20
anchors came back `[fresh]` — the stored constants still equal live `compileHex`
under the new model — and the sweep held at 57/72 byte-exact with the bucket
split unchanged (49 `baselineMatches`, 20 `cryptoAxiomPending`, 3
`lowerDivergencePending`). No constant changed, so none is pasted and none rests
on a re-attest.

That the bytes did not move is what the change predicts: counting differs from
set-membership only where a parent stack holds ONE NAME IN SEVERAL SLOTS, which
needs a loop that rebinds a local under an enclosing conditional. No anchor
fixture has that shape — which is exactly why the golden corpus missed the
defect in the reference compiler for as long as it did.

RE-ATTESTED for the Any-S OP_PUSH_TX construction (PR #161). The model's
`Stack.Lower.checkPreimageBindingBytes` went 760 -> 428 bytes, which moves the
fingerprint and so puts every stored crypto byte anchor back under review.
Re-attestation adds no evidence by itself, so here is the argument, checked
rather than asserted:

* 19 of the 20 `cryptoAxiomPending` fixtures are STATELESS. A stateless
  contract emits no `check_preimage`, so the binding blob never appears in its
  script and a change to that constant cannot move its hex. Verified by
  scanning each fixture's `expected-ir.json` for a `check_preimage` node
  rather than inferring it from the names.

* The one stateful fixture, `state-covenant`, DID move -- and its `.regenLive`
  anchor was regenerated for the new construction, not carried over. Its
  stored constant is 864 bytes, is byte-identical to
  `conformance/tests/state-covenant/expected-script.hex`, and CONTAINS the
  428-byte Any-S blob verbatim. That golden is independently justified:
  reproduced by all seven tiers (conformance runner 72/72) and pinned in
  `conformance/golden-provenance-allowlist.json`.

So the fingerprint literal was the only stale thing; no anchor is re-blessed
without having been re-derived under the model it now names.

RE-ATTESTED AGAIN 2026-09-08, for the post-Genesis operand-width repair in
`Stack.Eval.asNum?` (it used to reject byte vectors wider than 4 bytes -- the
PRE-Genesis CScriptNum limit -- which is not the chain this project targets).

This one is structural rather than per-fixture, and therefore stronger than
the argument above. `asNum?` is an EVALUATOR-side operand coercion. The
stored crypto byte anchors record LOWERED hex, and lowering cannot reach the
evaluator: `RunarVerification/Stack/Lower.lean` does not import
`Stack/Eval.lean` and contains zero references to `asNum?`. There is no path
from this change to any lowered byte, for any fixture, so no anchor can have
moved -- rather than 20 separate claims about 20 fixtures, this is one claim
about the dependency graph, and it is checkable with grep.

Corroborated by the run (historical counts, at that change): the byte-exact count was 58/74 both before and after
the change, and every bucket size is unchanged.
-/
def modelFingerprintAdopted : String := "v1:63f:7123098b:67ec0d0f674afeaa"

/--
Provenance for every stored `cryptoAxiomPendingExpected` constant, in
`cryptoAxiomPending` order. `main` enforces (default mode):

  * the table covers `cryptoAxiomPending` EXACTLY (no missing / extra / duplicate
    entry — a new crypto fixture cannot arrive without a provenance decision);
  * `origin = .inert` holds for exactly the fixtures in `cryptoAnchorGaps`, which
    the finding-#6 gate has already checked against the LIVE inert set, so an
    anchor cannot hide a stale constant behind an `.inert` label; and
  * every non-inert entry's `modelFingerprint` equals the fingerprint of the
    model on disk — otherwise the constant was derived under a different model
    and is no longer evidence. This is the finding-#24 gate.

Re-derived on 2026-08-16 at the current `modelFingerprintAdopted`
(`v1:63f:7006451b:…`) after the NEW-004 `rawSlots` thread landed in
`Stack/Lower.lean` and moved the model fingerprint. All 8 live anchors were
re-run through sharded live regen (shards 1, 2, 7, 8, 9, 10, 11, 20 of 20 —
each of the 8 sits alone in its shard, none shares one with an SLH-DSA
fixture) and every one came back `[fresh]` AND `byte-exact=true`: the CURRENT
model's live `compileHex` reproduces both the stored constant and
`expected-script.hex`. No constant changed, so none is pasted and none rests
on a re-attest. Slowest was `p384-wallet` at 454 ms.

That the bytes did not move is what the rawSlots design predicts: markers are
collected from ANF `binOp`/`unaryOp` nodes carrying `& | ^ << >> ~`, and these
fixtures reach their byte-array work through the crypto codegen modules, which
emit StackOps directly and never pass through the `rawSlots` gate.

Origins were originally established on 2026-07-28, at the then-current
`modelFingerprintAdopted`, by sharded live regens (`RUNAR_VERIFICATION_REGEN=1 RUNAR_VERIFICATION_SHARD=n
RUNAR_VERIFICATION_SHARDS=20`) against the model on disk. ALL 8 live anchors
came back `[fresh]` — the model's LIVE `compileHex` reproduced the stored
constant, and the same run reported the live hex byte-exact against
`expected-script.hex`. Every one is therefore `.regenLive`: genuine re-derived
evidence at a recorded fingerprint, with no anchor resting on a re-attest.
Contrary to the header docstring's "multi-hour" warning (written when this
bucket was all SLH-DSA / EC fixtures), the slowest of these live-compiles in
650 ms.

`p256-wallet` and `p384-wallet` were `.inherited` until 2026-07-28 because live
`compileHex` ABORTED THE PROCESS on both (SIGABRT, exit 134, "Stack overflow
detected"), which meant the anti-paste regen backstop died on exactly the two
anchors a paste could hide behind. Root cause: `Stack/Peephole.lean`'s Phase 7.1
`applyPushOneAdd` / `applyPushOneSub` and the `postFoldList` / `applyRollPickFold`
traversals never got the tail-recursive runtime twins the other 19 peephole rules
have, so `peepholePostFold` recursed once per op. Both wallets are
single-public-method contracts, so their whole ~1.9 MB / ~3.9 MB script sits in
ONE op list and blew the 8 MB main-thread stack; the `*-primitives` fixtures emit
the same total volume across three method bodies and stayed under it, which is
why only the wallets crashed. It was deep-but-finite recursion, not a bad
algorithm: at `ulimit -s 65520` both compiled in well under a second and produced
byte-identical output. Adding the missing `.tr` twins made both re-derive at the
stock 8 MB stack, and the re-derived bytes matched the stored constants exactly —
the constants had been honest all along.
-/
-- 2026-09-30 (N-007): the model fingerprint moved to
-- v1:63f:7159999b:211b18f0409da6ba (Stack/Lower.lean gained the parameter
-- shadow-rename). The three `.regenLive` anchors (babybear, merkle-proof,
-- state-covenant) were re-derived by a live `compileHexSafe` of their
-- expected-ir.json under the new model; each byte-equals both its stored
-- constant and its expected-script.hex, so only their fingerprints move.
-- 2026-09-30 (N-044): the model fingerprint moved to
-- v1:63f:7162272b:46a43d6821584ba4 (Stack/Lower.lean reads PUSHDATA state
-- lengths unsigned, whitelists the header, asserts exact consumption, gains
-- the PUSHDATA4 writer arm, and ports R-074's `_codePart` read gate). The
-- three `.regenLive` anchors were re-derived by sharded live regens
-- (`RUNAR_VERIFICATION_REGEN=1 RUNAR_VERIFICATION_SHARD=1|7
-- RUNAR_VERIFICATION_SHARDS=20`): babybear and merkle-proof came back
-- `[fresh]`; state-covenant's golden moved under N-044, its stored constant
-- came back `[stale]`, and it was replaced by the live hex, which byte-equals
-- the new expected-script.hex.
-- 2026-10-04 (N-045): the model fingerprint moved to
-- v1:63f:7163483b:5f384193249e469a (Stack/Lower.lean's continuation writers
-- assert OP_SIZE <width> OP_NUMEQUALVERIFY before committing a fixed-width
-- state field). The three `.regenLive` anchors were re-derived by sharded
-- live regens (`RUNAR_VERIFICATION_REGEN=1 RUNAR_VERIFICATION_SHARD=1|7
-- RUNAR_VERIFICATION_SHARDS=20`): all three came back `[fresh]` (none has a
-- fixed-width mutable field) and each byte-equals its expected-script.hex, so
-- only their fingerprints move.
-- 2026-10-04 (N-051): the model fingerprint moved to
-- v1:63f:7163874b:1beab047b1f48147 (Pipeline.lean's patchCodePartLenPins
-- writes OP_NUMEQUAL for every SIZE(_codePart) pin; a lower bound accepted a
-- truncated `_codePart`). The three `.regenLive` anchors were re-derived by
-- sharded live regens (shards 1 and 7 of 20): babybear and merkle-proof came
-- back `[fresh]`; state-covenant's golden moved under N-051 (one byte, a2 ->
-- 9c), its stored constant came back `[stale]`, and it was replaced by the
-- live hex, which byte-equals the new expected-script.hex.
-- 2026-10-04 (F-034): the model fingerprint moved to
-- v1:63f:7164411b:4cf2cd284cfca657 (Stack/SlhDsa.lean + ANF/Eval.lean: the
-- SLH-DSA-SHA2-256f FORS height is FIPS 205's a=9, and the 256f emitter writes
-- its 64-bit first tree address with 9 OP_NUM2BIN 8 OP_SPLIT OP_DROP). The
-- three `.regenLive` anchors were re-derived by a full live regen
-- (`RUNAR_VERIFICATION_REGEN=1`): all three came back `[fresh]` and each
-- byte-equals its expected-script.hex (none uses SLH-DSA), so only their
-- fingerprints move.
-- 2026-10-06 (F-047 / R63): the model fingerprint moved to
-- v1:63f:7166825b:6208f82c15850ef6 (Stack/Lower.lean + Stack/Rabin.lean +
-- Crypto/Spec.lean: verifyRabinSig reduces SHA256(msg) mod pubKey on-chain, a
-- 20-op body). The three `.regenLive` anchors were re-derived by a full live
-- regen (`RUNAR_VERIFICATION_REGEN=1`): all three came back `[fresh]` and each
-- byte-equals its expected-script.hex (none calls verifyRabinSig), so only
-- their fingerprints move.
-- 2026-10-06 (F-144 / R46): the model fingerprint moved to
-- v1:63f:7172593b:14349def5c7b5ac0 (Stack/Lower.lean + Stack/Rabin.lean:
-- verifyRabinSig reads pubKey, padding and sig as unsigned LE integers, a
-- 29-op body). A full live regen (`RUNAR_VERIFICATION_REGEN=1`) returned all
-- three `.regenLive` anchors `[fresh]` and byte-exact against their
-- expected-script.hex (none calls verifyRabinSig), so only their fingerprints
-- move.
-- 2026-10-06 (F-114 / R30): the model fingerprint moved to
-- v1:63f:7174080b:1ed9436cc61db5df (Stack/Blake3.lean + Stack/Lower.lean:
-- blake3Compress and sha256Compress abort unless the block is 64 bytes and the
-- chaining value / state 32 bytes; sha256Finalize checks its state). A full
-- live regen (`RUNAR_VERIFICATION_REGEN=1`) returned all three `.regenLive`
-- anchors `[fresh]` and byte-exact against their expected-script.hex (none
-- calls these builtins), so only their fingerprints move.
-- 2026-10-11 (F-148): the model fingerprint moved to
-- v1:63f:7182931b:eca9f759e35528bb (Stack/Lower.lean: a public method's terminal
-- if/else with assert-ended arms lowers in TS's terminal mode). A full live
-- regen (`RUNAR_VERIFICATION_REGEN=1`) returned all three `.regenLive` anchors
-- `[fresh]` and byte-exact against their expected-script.hex (none ends in a
-- terminal if), so only their fingerprints move.
-- 2026-10-13 (N-178 / R68(c)): the model fingerprint moved to
-- v1:64f:7190485b:9c7afe8458fd361c (ANF/Syntax.lean + ANF/Json.lean +
-- Stack/Lower.lean: `check_preimage` carries its optional `sighashFlag`, which
-- the OP_PUSH_TX binding blob appends at byte 391; new guard module
-- Stack/SighashFlagGuard.lean). A full live regen (`RUNAR_VERIFICATION_REGEN=1`)
-- returned all three `.regenLive` anchors `[fresh]` and byte-exact against their
-- expected-script.hex (no fixture sets `sighashFlag`), so only their
-- fingerprints move.
-- 2026-10-20 (F-249 / R134): the model fingerprint moved to
-- v1:64f:7188528b:4c90ea1700b05002 (Stack/Merkle.lean: mLevel no longer emits
-- the identity `.rot, .rot, .rot` before the direction `.ifOp`, matching the
-- six compiler tiers). A full live regen (`RUNAR_VERIFICATION_REGEN=1`)
-- returned babybear `[fresh]`; merkle-proof and state-covenant came back
-- `[stale]` (their goldens moved under F-249: 219 -> 195 and 1033 -> 1021
-- bytes) and their constants were replaced by the live hex, which byte-equals
-- the new expected-script.hex. All three stay `.regenLive`.
-- 2026-10-21 (F-368 / R90 + R138): the model fingerprint moved to
-- v1:64f:7192832b:e8f34623d11e5414 (Stack/Lower.lean + Stack/Rabin.lean:
-- verifyRabinSig asserts sig < pubKey with `OP_DUP <3> OP_PICK OP_LESSTHAN
-- OP_VERIFY` after the F-144 sig normalization, a 34-op body). A full live regen
-- (`RUNAR_VERIFICATION_REGEN=1`) returned all three `.regenLive` anchors
-- `[fresh]` and byte-exact against their expected-script.hex (none calls
-- verifyRabinSig), so only their fingerprints move.
-- 2026-10-21 (N-103 / R86 + R139): the model fingerprint moved to
-- v1:64f:7194500b:7b2f5d8035a4b362 (Stack/Lower.lean: log2 is the exact,
-- branch-free read of the operand's minimal encoding — OP_BIN2NUM, an n > 0
-- guard, OP_SIZE OP_1SUB OP_TUCK OP_SPLIT OP_NIP OP_BIN2NUM, OP_SWAP OP_8
-- OP_MUL OP_1SUB, 7 x [OP_OVER <c> OP_GREATERTHANOREQUAL OP_ADD], OP_NIP —
-- replacing the 64-iteration halving loop; Stack/AgreesA4.lean gains a doc
-- note only). Sharded live regens (`RUNAR_VERIFICATION_REGEN=1
-- RUNAR_VERIFICATION_SHARD=1|8|2 RUNAR_VERIFICATION_SHARDS=20`) returned all
-- three `.regenLive` anchors `[fresh]` and byte-exact against their
-- expected-script.hex (none calls log2), so only their fingerprints move.
-- 2026-10-21 (N-216 + N-231 / R83 + R140 + R141): the model fingerprint moved to
-- v1:64f:7196050b:94d9890d3fb4a377 (Stack/Lower.lean: the post-ENDIF reconcile
-- rolls — adoptDeclaredResults, sinkResultBlock, removePropEntryAux and the
-- shadowRebind / ifWithoutElseCopy cleanups — emit `reconcileRoll d`, i.e. the
-- reference's folded `[]` / OP_SWAP / OP_ROT at d = 0 / 1 / 2, now that the
-- compiler tiers tag those rolls with depth d instead of d + 1). A full live
-- regen (`RUNAR_VERIFICATION_REGEN=1`) returned babybear and merkle-proof
-- `[fresh]`; state-covenant came back `[stale]` (its golden moved under N-216:
-- 1021 -> 1019 bytes, two `OP_2 OP_ROLL` -> OP_ROT) and its constant was
-- replaced by the live hex, which byte-equals the new expected-script.hex. All
-- three stay `.regenLive`.
-- 2026-10-25 (N-376 / R158 + R159 + R160): the model fingerprint moved to
-- v1:64f:7209652b:07c0e2efaa106437 (Stack/Peephole.lean: the roll/pick pass
-- now also deletes `[rot, rot, rot]`, the ROT ROT ROT -> [] rule all seven
-- tiers gained; Pipeline.lean's statefulFull identity proof adapted).
-- Sharded live regens (`RUNAR_VERIFICATION_REGEN=1
-- RUNAR_VERIFICATION_SHARD=1|8|22 RUNAR_VERIFICATION_SHARDS=22`) returned
-- babybear `[fresh]`; merkle-proof (195 -> 183 bytes) and state-covenant
-- (1019 -> 1016 bytes) came back `[stale]` and their constants were replaced by
-- the live hex, which byte-equals the new expected-script.hex. All three stay
-- `.regenLive`.
-- 2026-10-30 (N-455 / R180): the model fingerprint moved to
-- v1:64f:7210026b:a92fa5e196ca7c90 (Crypto/Spec.lean + Stack/Rabin.lean:
-- comment-only edits under N-382; the fingerprint hashes raw module bytes).
-- Sharded live regens (`RUNAR_VERIFICATION_REGEN=1
-- RUNAR_VERIFICATION_SHARD=1|8|22 RUNAR_VERIFICATION_SHARDS=22`) returned all
-- three `.regenLive` anchors `[fresh]` and byte-exact against their
-- expected-script.hex, so only their fingerprints move.
-- 2026-10-30 (N-457 / R182): the model fingerprint moved to
-- v1:64f:7219499b:9eddf410ce2933de (Stack/Peephole.lean wires
-- checkMultiSigVerifyFuse into the executed peephole chain; Pipeline.lean
-- gains its #guard). Sharded live regens (shards 1, 8, 22 of 22) returned
-- all three `.regenLive` anchors `[fresh]` and byte-equal to their
-- expected-script.hex, so only their fingerprints move.
-- 2026-11-02 (N-384 / R197-R198): the model fingerprint moved to
-- v1:64f:7217808b:349a47748fb13a49. Stack/Eval.lean gains asBytesNum?
-- (OP_SIZE / OP_SPLIT read a numeric element as its minimal encoding;
-- OP_BIN2NUM is identity on a non-zero number), and the AgreesA4 log2
-- isSome theorem is re-proved against the N-103 lowering. Sharded live
-- regens (shards 1, 8, 22 of 22) returned all three `.regenLive` anchors
-- `[fresh]` and byte-equal to their expected-script.hex, so only their
-- fingerprints move.
-- 2026-11-04 (ports #170, C=1 Any-S binding): the OP_PUSH_TX binding blob in
-- Stack/Lower.lean moved 428 -> 422 bytes, so the model fingerprint moved to
-- v1:64f:7217879b:25de0c4a4b16ba82. Sharded live regens (shards 1, 8, 22 of
-- 22) returned babybear and merkle-proof `[fresh]` and re-derived
-- state-covenant (it carries the blob); all three live hex values are
-- byte-equal to their expected-script.hex.
-- 2026-11-12 (#187, `@bindingVariant all`): the model fingerprint moved to
-- v1:65f:7257050b:203784dbf8f91f50 (ANF/Syntax.lean + ANF/Json.lean +
-- Stack/Lower.lean: `check_preimage` carries a `BindingVariant`, and `.all`
-- lowers to the 376-byte blob; Stack/AgreesStateful.lean gains the `all`
-- lowering / parse facts; new guard module Stack/BindingVariantGuard.lean; the
-- other edits are the mechanical third constructor argument). Sharded live
-- regens (shards 1, 8, 22 of 22) returned all three `.regenLive` anchors
-- `[fresh]` and byte-equal to their expected-script.hex (no fixture sets
-- `bindingVariant`; state-covenant keeps the lowS blob), so only their
-- fingerprints move. The fingerprint above was re-taken after the
-- two `nVersion != 1` -> `nVersion > 1` doc-comment edits (-2 bytes); the
-- same three shards were re-run on that model and again returned `[fresh]`,
-- byte-exact.
-- 2026-11-16 (GK-BUG-013): the model fingerprint moved to
-- v1:65f:7257276b:05651e2f45016f76 (Stack/Lower.lean: `shaEmitFinalize`
-- checks the 9th byte of msgBitLen's 9-byte OP_NUM2BIN form with
-- `<00> OP_EQUALVERIFY` instead of dropping it, so sha256Finalize refuses a
-- msgBitLen outside [0, 2^64), as all seven compiler tiers now do). Sharded
-- live regens (`RUNAR_VERIFICATION_REGEN=1 RUNAR_VERIFICATION_SHARD=1|8|22
-- RUNAR_VERIFICATION_SHARDS=22`) returned all three `.regenLive` anchors
-- `[fresh]` and byte-equal to their expected-script.hex (none calls
-- sha256Finalize), so only their fingerprints move. The same runs
-- live-compiled every `baselineMatches` fixture byte-exact, including the
-- moved sha256-finalize golden (69509 B) and the new ternary-expression.
-- 2026-11-17 (PR B, #180/#213): the model fingerprint moved to
-- v1:65f:7263423b:e7ddc5a3662b73e2 (Pipeline.lean: `applyParamGates`
-- prepends the public-method entry width gate -- `<copy> OP_SIZE <w>
-- OP_NUMEQUALVERIFY OP_DROP` -- for every fixed-width parameter, the
-- injected `_changePKH` included, with the D13 PubKey use-site exemption
-- `paramWidthGate?`; Stack/BindingVariantGuard.lean's two TS-captured
-- stateful hexes re-pinned with the `_changePKH` gate). Sharded live regens (`RUNAR_VERIFICATION_REGEN=1
-- RUNAR_VERIFICATION_SHARD=1|8|22 RUNAR_VERIFICATION_SHARDS=22`) returned
-- babybear and merkle-proof `[fresh]` (no gated parameter) and
-- state-covenant `[stale]`: its golden moved by one `_changePKH` gate plus
-- the R-095 `_codePart` length pin (1010 -> 1017 B), and the live hex, which
-- byte-equals the new expected-script.hex, replaces the stored constant. No
-- `baselineMatches` fixture was reported demoted: the model live-compiles
-- every moved baseline golden byte-exact.
-- 2026-11-19 (D12 BM-F3): the model fingerprint moved to
-- v1:65f:7263601b:ba4bd7e1f4d01a93 (Stack/Lower.lean: `reverseBytes` ends
-- with `OP_0 OP_EQUALVERIFY` instead of dropping the remainder, so an input
-- over 520 bytes aborts, as all seven compiler tiers now do). A full live
-- regen (`RUNAR_VERIFICATION_REGEN=1`) returned all three `.regenLive`
-- anchors `[fresh]` and byte-equal to their expected-script.hex (none calls
-- reverseBytes), so only their fingerprints move. The same run live-compiled
-- the moved byte-builtins golden byte-exact (80/100).
-- 2026-11-19 (D25 twin-input binding): the model fingerprint moved to
-- v1:65f:7264444b:b0fad7397e444530 (ANF/WF.lean: a private helper of a
-- stateful program may reference the caller's implicit `txPreimage`, which
-- `this.txPreimage` and D25's addOutput outpoint binding lower to; the
-- private-helper-outputs golden is the first to carry it). state-covenant's golden moved 1017 -> 975
-- bytes: its only continuation method is mutate-only, so it now commits under
-- SIGHASH_SINGLE|FORKID (no change output, no `_changePKH` gate). A full live
-- regen (`RUNAR_VERIFICATION_REGEN=1`) returned babybear and merkle-proof
-- `[fresh]`; state-covenant came back `[stale]` and its constant was replaced
-- by the live hex, which byte-equals the new expected-script.hex. A second
-- full live regen under the WF change returned all three `[fresh]`. All three
-- stay `.regenLive`. Every moved baseline golden live-compiles byte-exact
-- (80/100, the baseline).
-- 2026-11-22: the model fingerprint moved to v1:65f:7264702b:197fbfa4017aa1dd
-- (ANF/Eval.lean: `reverseBytes` over 520 bytes is an evaluation error, as the
-- lowered script aborts there). Eval is not on the compile path; a full live
-- regen returned all three `.regenLive` anchors `[fresh]` and byte-equal to
-- their expected-script.hex, so only their fingerprints move (80/100).
-- 2026-11-22 (merge of the reverseBytes Eval fix with D25): ANF/Eval.lean
-- (`reverseBytes` over 520 bytes is an evaluation error, as the lowered script
-- aborts there) on top of D25's ANF/WF.lean change moves the fingerprint to
-- v1:65f:7265545b:740cdff55a73544a. Eval is not on the compile path; a full live regen of the merged
-- model returned all three `.regenLive` anchors `[fresh]` and byte-equal to
-- their expected-script.hex, so only their fingerprints move (80/100).
-- 2026-11-23: ANF/WF.lean admits the caller's implicit txPreimage in a stateful
-- private helper under `load_prop` too (`this.txPreimage` and
-- `currentBlockHeight()` in a helper lower to it in every tier), moving the
-- fingerprint to v1:65f:7265823b:a0b6499a8b856f41. WF is not on the compile
-- path; a live regen of the three `.regenLive` anchors (shards 1, 8, 22 of 22)
-- returned each `[fresh]` and byte-equal to its expected-script.hex, so only
-- their fingerprints move (81/101).
def cryptoAxiomPendingProvenance : List AnchorProvenance := [
-- 2026-12-08 (WOTS+ formal verification): added Crypto/WotsPlusSpec.lean,
-- Stack/WotsPlusProof.lean, Stack/WotsPlusEndToEnd.lean, Stack/WotsPlusCompile.lean,
-- kernel-checked encodeScriptNumber_* lemmas in Script/Emit.lean, 4 general
-- .ifOp-fixed peephole bridge lemmas in Stack/Peephole.lean, Stack/Eval.lean
-- OP_TOALTSTACK/OP_FROMALTSTACK/OP_2SWAP/OP_SIZE/OP_XOR/OP_BIN2NUM/OP_NUM2BIN
-- semantics, and concrete verifyWOTSPlus dispatch in ANF/Eval.lean, moving the
-- model fingerprint to v1:70f:7650792b:392e0946e93eb4e2. All three `.regenLive`
-- anchors (shards 1, 8, 22 of 22 via RUNAR_VERIFICATION_REGEN=1) were re-derived
-- LIVE under the new model and returned `[fresh]` and `byte-exact=true` (0–1ms),
-- so the stored constants are unchanged and only their fingerprints move.
-- 2026-12-08 (Wave 0 perf & executable fingerprint v2): externalized 26.6 MB
-- stored hex anchors into tests/golden-anchors/*.hex, scoped modelFingerprint
-- strictly to the 28-file executable Defs closure (v2:28f:1081499b:de05338f6f6b2b6e),
-- and ran live RUNAR_VERIFICATION_REGEN=1 across all 22 crypto fixtures (~14s).
-- All 4 live-matching anchors (`babybear`, `ec-chained-rewrite`, `merkle-proof`,
-- `state-covenant`) are `.regenLive` under the current v2 fingerprint; all 22
-- stored anchors in tests/golden-anchors/*.hex are `[fresh]`.
-- 2026-12-08 (Wave 1a compositional straight-line simulation): added missing
-- `"!=="` arm to `ANF.Eval.evalBinOp` and wired `"checkSig"` into
-- `ANF.Eval.callBuiltin?` (routing through existing shared `Crypto.checkSig`,
-- zero new axioms), moving the executable model fingerprint to
-- v2:28f:1082469b:53d92919528ac03d. Eval is not on the compile path; a full live
-- RUNAR_VERIFICATION_REGEN=1 across all 22 crypto fixtures returned all 22
-- stored anchors `[fresh]` and all 4 live anchors (`babybear`,
-- `ec-chained-rewrite`, `merkle-proof`, `state-covenant`) `byte-exact=true`
-- (0–1ms), so only their recorded fingerprints move.
-- 2026-12-09 (Wave 1b control flow, method inlining, pure builtins, WOTS+ hook):
-- aligned `ANF.Eval.runLoopP` iteration index to ascending `0, 1, ..., count-1`
-- (matching `Stack.Lower.lowerLoopItersP` and TS `anf-interpreter.ts`), moving
-- the executable model fingerprint to v2:28f:1082376b:90dfc11756dbd760. Eval is
-- not on the compile path; a full live RUNAR_VERIFICATION_REGEN=1 across all 22
-- crypto fixtures returned all 22 stored anchors `[fresh]` and all 4 live anchors
-- (`babybear`, `ec-chained-rewrite`, `merkle-proof`, `state-covenant`)
-- `byte-exact=true` (0–1ms), so only their recorded fingerprints move.
-- 2026-12-10 (Wave 2a Bitcoin-faithful eval, pure byte builtins, Merkle/multisig,
-- multi-method dispatch): aligned `ANF.Eval`/`Stack.Eval` numeric coercion
-- (`asNum?`/`liftIntBinNum`), `OP_LSHIFTNUM`/`OP_RSHIFTNUM` and `reverseBytes`
-- accumulator push (`.push (.bytes ByteArray.empty)`, wire-identical `0x00`),
-- moving the executable model fingerprint to v2:28f:1087277b:02b699ad7c5b0d26.
-- A full live RUNAR_VERIFICATION_REGEN=1 across all 22 crypto fixtures returned
-- all 22 stored anchors `[fresh]` and all 4 live anchors (`babybear`,
-- `ec-chained-rewrite`, `merkle-proof`, `state-covenant`) `byte-exact=true`
-- (0–1ms), so only their recorded fingerprints move.
-- 2026-12-10 (Wave 2b stateless completion: empty-else multi-result ifVal,
-- bigint bitwise `&`/`|`/`^`/`~` + numeric `===`/`!==`, zero-axiom
-- `verifyRabinSig`, F-148 terminal `if/else`): updated `ANF/Eval/Defs.lean`
-- and `Stack/Eval/Defs.lean`, moving the executable model fingerprint to
-- v2:28f:1090448b:e4969a8c8c4bfee7. A full live RUNAR_VERIFICATION_REGEN=1
-- across all 22 crypto fixtures returned all 22 stored anchors `[fresh]` and
-- all 4 live anchors (`babybear`, `ec-chained-rewrite`, `merkle-proof`,
-- `state-covenant`) `byte-exact=true` (0ms), so only their recorded
-- fingerprints move.
-- 2026-12-12 (`OP_LSHIFT`/`OP_RSHIFT`/`OP_LSHIFTNUM`/`OP_RSHIFTNUM` bigint
-- coercion fix): switched shift opcodes in `Stack/Eval/Defs.lean` from
-- `liftIntBin` to `liftIntBinNum` (matching Bitcoin Script CScriptNum coercion
-- for oversize pushed bigints > 16 such as `oversize-bigint-shift`), moving
-- the executable model fingerprint to v2:28f:1090466b:ad93cc811e53844d. A full
-- live RUNAR_VERIFICATION_REGEN=1 across all 22 crypto fixtures returned all
-- 22 stored anchors `[fresh]` and all 4 live anchors (`babybear`,
-- `ec-chained-rewrite`, `merkle-proof`, `state-covenant`) `byte-exact=true`
-- (0ms), so only their recorded fingerprints move.
-- 2026-12-12 (Wave 4b — BabyBear base + ext4 & Stateful Merkle): added concrete
-- `bbFieldAdd`/`Sub`/`Mul`/`Inv`, `bbExt4Mul0..3`, and `bbExt4Inv0..3` semantics
-- (with R-119 `[0, p)` range checks) to `ANF/Eval/Defs.lean`, moving the
-- executable model fingerprint to v2:28f:1096359b:07d80179fc455be0. A full live
-- RUNAR_VERIFICATION_REGEN=1 across all 22 crypto fixtures returned all 22
-- stored anchors `[fresh]` and all 4 live anchors (`babybear`,
-- `ec-chained-rewrite`, `merkle-proof`, `state-covenant`) `byte-exact=true`
-- (0-1ms), so only their recorded fingerprints move.
-- Wave 4e-2 (2026-12-12): aligned `Crypto/NistEC.lean` and `ANF/Eval/Defs.lean`
-- to exact runtime semantics for all 14 NIST P-256 & P-384 EC/ECDSA builtins,
-- converted 4 kernel-opaque loops in `Stack/P256P384.lean` to structural recursion
-- (retiring all 14 axioms), and widened `Peephole/Core.lean` `boolOrIntAndInt`
-- for branchless `OP_SUB`/`OP_MUL`, moving the executable model fingerprint to
-- v2:28f:1113540b:99fdd66dcae5dbf4. Full live `RUNAR_VERIFICATION_REGEN=1`
-- confirmed all 22 stored anchors `[fresh]` and 84/103 fixtures byte-exact.
-- Wave 4e-3 (2026-12-12): ported BUG-011 (`OP_SIZE <expectedSigLen> OP_EQUALVERIFY`),
-- Audit #2 (3-byte `forsExtractIdx` + `hmsgMultiBlock` final `OP_CAT`), and
-- Issue #137 (`SLH_WOTS_PK` `keypair4` + `R || pkSeed` MGF1 prefix) to
-- `Stack/SlhDsa.lean`, converted all 5 `Id.run` helpers to structural recursion
-- (retiring all 6 SLH-DSA axioms), and wired exact `slhDsaVerifyEval?` semantics
-- in `ANF/Eval/Defs.lean`, moving the executable model fingerprint to
-- v2:28f:1125246b:162929c8e4047961. Full live `RUNAR_VERIFICATION_REGEN=1`
-- confirmed all 7 SLH-DSA fixtures (`post-quantum-slhdsa`, `-128f`, `-192s`,
-- `-192f`, `-256s`, `-256f`, `sphincs-wallet`) compile byte-exact (50–218ms)
-- and all 15 remaining stored anchors `[fresh]`, promoting all 7 SLH-DSA
-- fixtures from `.inert` to `.regenLive` (84 → 91/103 byte-exact).
-- Wave 5a-1 (2026-12-12): ported R-119 canonical range checks (`emitCanonVerify`)
-- to the 8 BabyBear ext4 entry points (`emitBBExt4Mul0..3`, `emitBBExt4Inv0..3`)
-- in `Stack/BabyBear.lean`, matching guards in `ANF/Eval/Defs.lean`, and updated
-- `Stack/CompSim/BabyBearProof.lean`, moving the executable model fingerprint to
-- v2:28f:1128470b:5bae403a4e511025. Full live `RUNAR_VERIFICATION_REGEN=1`
-- confirmed `babybear-ext4` compiles byte-exact (2ms) and all 11 remaining
-- live anchors `[fresh]`, promoting `babybear-ext4` from `.inert` to `.regenLive`
-- (91 → 92/103 byte-exact).
-- Wave 5a-2 (2026-12-12): ported CL-BUG-096 (`cEmitAffineInfinitySelect`),
-- N-252 (`abortOnY0Tangent`), R-117 (`cEmitCoordCanonVerify` on `pNNNAdd`),
-- CL-BUG-095 (`cEmitLengthGate` on `pNNNOnCurve`), and R-157 (`cEmitPointGate`
-- on `pNNNMul`) into `Stack/P256P384.lean`, matching specs in `Crypto/NistEC.lean`
-- and `ANF/Eval/Defs.lean`, and proofs in `Stack/CompSim/NistEcProof.lean`,
-- moving the executable model fingerprint to v2:28f:1134246b:b210fe7bcf978727.
-- Full live `RUNAR_VERIFICATION_REGEN=1` confirmed all 5 NIST EC fixtures
-- (`p256-primitives`, `p256-wallet`, `p384-primitives`, `p384-wallet`,
-- `r1-k1-wallet`) compile byte-exact (190–459ms) and all 12 prior live anchors
-- `[fresh]`, promoting all 5 from `.inert` to `.regenLive` (92 → 97/103).
-- Wave 5a-3 (2026-12-12): ported all secp256k1 hardening deltas (`emitScalarReduce`,
-- `emitPointLenVerify`, `emitPointLengthGate`, `emitCoordCanonVerify`,
-- `emitAffineInfinitySelect`, `affineAdd` chord/tangent + N-110 guard,
-- `buildJacobianAddOrDoubleBody` on `bit = 0`, `emitEcOnCurve` total + GAP-301,
-- `emitPointGate` R-157 on `emitEcMul`/`emitEcMulGen`, R-156 `emitFieldElementVerify`,
-- CL-BUG-095 width gates on `ecPointX`/`ecPointY`/`ecEncodeCompressed`) into
-- `Stack/Ec.lean`, matching specs in `Crypto/Secp256k1.lean` and
-- `ANF/Eval/Defs.lean`, and proofs in `Stack/CompSim/EcProof.lean`, moving the
-- executable model fingerprint to v2:28f:1147765b:a7d685b185948902. Full live
-- `RUNAR_VERIFICATION_REGEN=1` confirmed all 5 secp256k1 fixtures
-- (`convergence-proof`, `ec-demo`, `ec-primitives`, `ec-unit`, `schnorr-zkp`)
-- compile byte-exact (90–344ms) and all 17 prior live anchors `[fresh]`,
-- promoting all 5 from `.inert` to `.regenLive` (97 → 102/103, 0 `.inert` anchors!).
-- Wave 15 (2026-12-16): aligned Lean's trusted VM (`Stack/Eval/Defs.lean`,
-- `ANF/Eval/Defs.lean`, `Script/Parse.lean`, `Crypto/Secp256k1.lean`) with BSV
-- consensus (`CastToBool`, truncating `Int.tdiv`/`Int.tmod`, negative shift
-- rejection, structured `OP_NOTIF` `0x64` parsing — 110/110 exact matches vs
-- `@bsv/sdk` `Spend`, 0 drifts), moving the executable model fingerprint to
-- v2:28f:1149283b:fa34fb4aa369fb0e. Full live `RUNAR_VERIFICATION_REGEN=1`
-- confirmed all 22 crypto anchors `[fresh]` and 102/103 byte-exact.
-- Wave 16 (2026-12-17): added pure-Lean FIPS 180-4 SHA-256 and ISO 10118-3
-- RIPEMD-160 in `Crypto/HashBackend.lean` (wired into `ANF/Eval/Defs.lean`'s
-- `executableHashBackend`) and kernel-proved `@[csimp] fieldInv_eq_fieldInvFast`
-- in `Crypto/Secp256k1.lean`, validating 1,408 external crypto spec KATs in
-- `tests/CryptoSpecKat.lean` and 120/120 VM differential checks, moving the
-- executable model fingerprint to v2:28f:1158401b:1d6aeb37063d15a6. Full live
-- `RUNAR_VERIFICATION_REGEN=1` confirmed all 22 crypto anchors `[fresh]` and
-- 102/103 byte-exact.
-- Waves 20a + 22 (2026-12-17): aligned F-001 peephole rules in
-- `Stack/Peephole/Defs.lean` (removed `applyAddZero`/`applySubZero`/
-- `applyDoubleNegate`, gated `applyGuardedDoubleNot` on `producesCanonicalBool`)
-- and retired `axiom hashBackend` + unsound `axiom sha256_compose` in
-- `ANF/Eval/Defs.lean` (total axioms 40 → 38, 0 compiler axioms), moving the
-- executable model fingerprint to v2:28f:1163196b:4b2af5e890f848e0. Full live
-- `RUNAR_VERIFICATION_REGEN=1` confirmed all 22 crypto anchors `[fresh]` and
-- 102/103 byte-exact.
--
-- Wave 29 fixed two VM-fidelity drifts in `Stack/Eval/Defs.lean` caught by the
-- new 2,400-program randomized `@bsv/sdk` Spend differential fuzzer
-- (`OP_BOOLAND`/`OP_BOOLOR` using `liftIntBinNum` and `OP_SHA256`/`OP_HASH160`/
-- `OP_HASH256`/`OP_RIPEMD160` using `liftBytesNumUnary`), moving the executable
-- Wave 32–35: executable model fingerprint moved to
-- v2:28f:1161996b:fa6d9e3e9809a311. Full live `RUNAR_VERIFICATION_REGEN=1`
-- confirmed all 22 crypto anchors `[fresh]` and 102/103 byte-exact.
-- Wave 47c (2026-12-19): replaced deprecated `String.dropRight 1` with
-- `(s.dropEnd 1).toString` in `ANF/Json.lean`, moving the executable model
-- fingerprint to v2:28f:1162003b:a971b8e6709c790e. Full live
-- `RUNAR_VERIFICATION_REGEN=1` confirmed all 22 crypto anchors `[fresh]`
-- and 102/103 byte-exact.
-- Wave 52 (2026-12-19): migrated all 33 `@[implemented_by]` compiler twins
-- (`Stack/Peephole/Defs.lean` ×28, `Script/Emit/Defs.lean` ×2,
-- `Pipeline/Defs.lean` ×3) to kernel-proved `@[csimp]` theorems and aligned
-- `liftIntUnary` (`asNum?`), `OP_2DIV`/`OP_RSHIFTNUM` (`Int.tdiv`), and
-- stateless `pow`/`sqrt` R-169 upper bounds, moving the executable model
-- fingerprint to v2:28f:1192693b:0e68837211e9fdf0. Full live
-- `RUNAR_VERIFICATION_REGEN=1` confirmed all 22 crypto anchors `[fresh]`
-- (141ms–441ms) and 102/103 byte-exact.
-- Wave 53b (2026-12-20): aligned `OP_LSHIFTNUM`/`OP_RSHIFTNUM` in
-- `Stack/Eval/Defs.lean` to reject negative shift counts (`b < 0`), matching
-- `@bsv/sdk` `Spend` consensus (caught while adding 36 adversarial unary/shift
-- VM differential vectors and the 15th `unary_shift_edge` fuzzer family),
-- moving the executable model fingerprint to v2:28f:1193490b:5df31dd944865c1f.
-- Full live `RUNAR_VERIFICATION_REGEN=1` confirmed all 22 crypto anchors
-- `[fresh]` (0ms–439ms) and 102/103 byte-exact.
-- Wave 55a (2026-12-20): aligned `OP_0NOTEQUAL` in `Stack/Eval/Defs.lean` to
-- use `asNum?` (matching `@bsv/sdk` `Spend` on `01 11 92` and all 175/175 VM
-- differential vectors, Audit Finding F3), moving the executable model
-- fingerprint to v2:28f:1193983b:eecdfe627f4de6df. Full live
-- `RUNAR_VERIFICATION_REGEN=1` confirmed all 22 crypto anchors `[fresh]`
-- (0ms–575ms) and 102/103 byte-exact.
-- Wave 65 (2026-12-20): fixed `sinkBelow` Bugs A & B in `adoptDeclaredResults`
-- across all 7 compiler tiers + `Stack/Lower.lean`, and ported Issue #178
-- `alignInheritedLayout` (`reconcileAndAlignArm`) into `Stack/Lower.lean`,
-- moving the executable model fingerprint to v2:28f:1198245b:f49eb636f4ae625d.
-- Full live `RUNAR_VERIFICATION_REGEN=1` confirmed all 22 crypto anchors
-- `[fresh]` (0ms–525ms) and 102/103 byte-exact.
-- Waves 66–67 (2026-12-22): strict BSV VM parity in `Stack/Eval/Defs.lean`
-- (`OP_EQUAL`/`OP_EQUALVERIFY` canonical byte comparison, `OP_CAT`/`OP_SPLIT`/
-- `OP_SIZE` canonicalization) and tx-indexed `authBackend`/`preimageBackend`
-- (`txCtx` propagation in `ANF/Eval/Defs.lean` and `Stack/Eval/Defs.lean`),
-- moving the executable model fingerprint to v2:28f:1199200b:f0b70d58523827db.
-- Full live `RUNAR_VERIFICATION_REGEN=1` confirmed all 22 crypto anchors
-- `[fresh]` (0ms–454ms) and 102/103 byte-exact.
-- Wave 81 (2026-12-28): mirrored PR #312 stack-lowerer remediation fixes
-- (`F-0166` empty-arm branch trim, `F-0052` outer-ref `loop` consumption +
-- `drainBranchPrivateResidue`, `F-0173` `if` cond/arm residue ordering,
-- `F-0048` `addOutput` state-field sizing) in `Stack/Lower.lean`, moving the
-- executable model fingerprint to v2:28f:1205705b:a6f9f8093a266d9b.
-- Full live `RUNAR_VERIFICATION_REGEN=1` confirmed all 22 crypto anchors
-- `[fresh]` (0ms–446ms) and 103/104 byte-exact.
-- Wave 82 (2026-12-28): mirrored the remaining PR #312 stack-lowerer
-- remediation fixes (`F-0165`/`R-186`/`R-292` helper outer reads + last-use
-- extension + `iterVarCleanup` at any depth with `inInlinedHelper`/`shadowed`,
-- `X-0004`/`X-0005` placeholder arg binding + `hideCallerSlots` + caller
-- protection + `renameHelperResidue` + `unhideCallerSlots` + surplus-arg
-- sentinel, `F-0130` `DeclaredArm` + `dropRebindPredecessors`, and
-- `drainBranchPrivateResidue` on `if` arms) in `Stack/Lower.lean` and proved
-- all four in zero-axiom `CompSim`, moving the executable model fingerprint
-- to v2:28f:1221907b:5035c6e70fbb6317. Full live `RUNAR_VERIFICATION_REGEN=1`
-- confirmed all 22 crypto anchors `[fresh]` (0ms–763ms) and 103/104 byte-exact.
--
-- Waves 83–86 (PR #312 residual sync, F-0052/F-0048/X-0005 CompSim closure,
-- Pass-4 F-0169/F-0027/F-0167/F-0131 parity) updated `ANF/Eval/Stateful.lean`
-- and `Frontend/Stateful.lean`, moving the executable model fingerprint to
-- v2:28f:1238970b:7aee1ba3c336f7b7. Full live `RUNAR_VERIFICATION_REGEN=1`
-- confirmed all 22 crypto anchors `[fresh]` (0ms–695ms) and 103/104 byte-exact.
-- 2026-12-30 (#320): `pack` lowers to `OP_BIN2NUM OP_SIZE OP_NUM2BIN` and
-- `unpack` to `OP_BIN2NUM` in `Stack/Lower.lean`, moving the executable model
-- fingerprint to v2:28f:1241123b:0132c1e5789780d9. Full live
-- `RUNAR_VERIFICATION_REGEN=1` confirmed all 22 crypto anchors `[fresh]`
-- (0ms–553ms) and 104/105 byte-exact.
-- 2026-12-31 (Waves 94–97 audit remediation): aligned `OP_BIN2NUM` on `.vBool`
-- in `Stack/Eval/Defs.lean` (F6 `bsvs` parity; eval is not on the compile path),
-- moving the executable model fingerprint to v2:28f:1243669b:f01412e628c8fdda.
-- Full live `RUNAR_VERIFICATION_REGEN=1` confirmed all 22 crypto anchors
-- `[fresh]` (0ms–691ms) and 104/105 byte-exact.
-- 2027-01-01 (PR #329 delta sync): synced F-0044 (EC + NIST P-256/P-384
-- canonicalization guards in `Stack/Ec.lean` & `Stack/P256P384.lean`), F-0389
-- (`sha256Finalize` alignment guard in `Stack/Lower.lean`), F-0049 (`lowerGcd`
-- `OP_NOT OP_VERIFY` convergence check), and F-0032 (`localBindings` restore
-- across `.methodCall`), moving the executable model fingerprint to
-- v2:28f:1246729b:786e5b7d7b4f5feb. Full live `RUNAR_VERIFICATION_REGEN=1`
-- regenerated the 6 moved anchors (`convergence-proof`, `ec-demo`,
-- `ec-primitives`, `ec-unit`, `schnorr-zkp`, `state-covenant`), confirmed the
-- other 16 `[fresh]`, and verified 105/106 byte-exact (0ms–3410ms).
-- 2027-01-01 (issue #280): `Lower.armDeclaredOf` gives each arm of an `if` with an
-- else-arm a declared-arm context, moving the executable model fingerprint to
-- v2:28f:1246822b:cf93d64d54e651fa. Full live `RUNAR_VERIFICATION_REGEN=1`
-- re-derived all 22 anchors: every one `[fresh]` and byte-identical to the stored
-- constant, 105/106 byte-exact. Only the fingerprints move.
-- 2027-01-02 (Wave 106, Audit F4): `ANF/WF.lean` restricts `checkPreimage` sighash
-- flags to the 6 legal BSV modes `{0x41, 0x42, 0x43, 0xc1, 0xc2, 0xc3}`, moving the
-- executable model fingerprint to v2:28f:1248082b:955cfcf3b725ec81. Full live
-- `RUNAR_VERIFICATION_REGEN=1` re-derived all 22 anchors: every one `[fresh]` and
-- byte-identical to the stored constant, 105/106 byte-exact.
-- 2027-01-02 (Wave 110, Audit F5): `ANF/{Syntax,Json,WF}.lean` adds optional
-- `ANFMethod.sigHashType` and fail-closed `scanBindingsSighashAux` /
-- `hasStateContinuationInBody` (`Option`, fuel 100000), moving the executable
-- model fingerprint to v2:28f:1249691b:6b23d9fe7448ed4d. Full live
-- `RUNAR_VERIFICATION_REGEN=1` re-derived all 22 anchors (0ms–489ms): every one
-- `[fresh]` and byte-identical to the stored constant, 105/106 byte-exact.
  ⟨"babybear",           .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"babybear-ext4",      .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"convergence-proof",  .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"ec-chained-rewrite", .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"ec-demo",            .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"ec-primitives",      .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"ec-unit",            .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"merkle-proof",       .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"p256-primitives",    .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"p256-wallet",        .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"p384-primitives",    .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"p384-wallet",        .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"r1-k1-wallet",       .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"post-quantum-slhdsa",      .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"post-quantum-slhdsa-128f", .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"post-quantum-slhdsa-192f", .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"post-quantum-slhdsa-192s", .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"post-quantum-slhdsa-256f", .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"post-quantum-slhdsa-256s", .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"schnorr-zkp",              .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"sphincs-wallet",           .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
  ⟨"state-covenant",     .regenLive, "v2:28f:1249691b:6b23d9fe7448ed4d"⟩,
]

/--
Phase 3 baseline: fixtures that compile byte-exact through the verified Lean
pipeline. Any of these fixtures regressing (dropping out of byte-exact match)
MUST fail CI. New fixtures becoming byte-exact bumps the count past the
threshold but does not fail.

`expectedByteExact` locks the count of fixtures the Lean pipeline produces
byte-identical hex for; ratchet it upward (and append the new fixture name to
`baselineMatches`) when progress lands. The remaining fixtures are tracked in
the categorized buckets below for triage; they don't gate CI but document why
each is still pending.

Step-6 triage (this commit) also surfaced two fixtures (`sha256-compress`,
`sha256-finalize`) that the Phase 3 final summary listed as "out of scope"
yet which now compile byte-exact through the verified pipeline. They have
been promoted into `baselineMatches` and the count bumped from 25 → 27.

Step-6 follow-up (Item 3): the `math-demo` fixture became byte-exact after
adding `pow`/`sqrt`/`gcd`/`log2`/`sign` arms to `Stack/Lower.lean` (mirroring
the existing TS / Go / etc. reference lowerings — no new opaque axioms).
The count moved from 27 → 28 and `mathBuiltinsPending` is now empty.

Step-6 follow-up (Item 4): the `blake3` fixture became byte-exact after
porting `blake3-codegen.ts` to `RunarVerification/Stack/Blake3.lean` and
adding `blake3Compress` / `blake3Hash` dispatch arms to `Stack/Lower.lean`.
The count moved from 28 → 29.

Step-6 follow-up (Item 5): the `post-quantum-wots` and `post-quantum-wallet`
fixtures became byte-exact after porting `lowerVerifyWOTS` / `emitWOTSOneChain`
(TS `05-stack-lower.ts:3951-4175`) to `RunarVerification/Stack/Wots.lean`
and adding a `verifyWOTS` dispatch arm to `Stack/Lower.lean`. The count
moved from 29 → 31.

Phase 4-K (this commit): the `merkle-proof` and `state-covenant` fixtures
became byte-exact after porting `merkle-codegen.ts` to
`RunarVerification/Stack/Merkle.lean` and adding `merkleRootSha256` /
`merkleRootHash256` dispatch arms to `Stack/Lower.lean`. The new
`constInts` thread (mirroring Go's `constValues` map) lets the dispatch
extract the compile-time depth literal that becomes the unrolled-loop
bound. Both fixtures were previously listed under `goOnlyFixtures` (the
Merkle codegen ships only in the Go reference compiler for non-Lean
tiers); the Lean port now closes them. The count moved from 44 → 46.

Phase 4-J (this commit): the `babybear` and `babybear-ext4` fixtures
became byte-exact after porting `babybear-codegen.ts` to
`RunarVerification/Stack/BabyBear.lean` and adding the
`bbField{Add,Sub,Mul,Inv}` and `bbExt4{Mul,Inv}{0..3}` dispatch arms
to `Stack/Lower.lean`. Both fixtures were previously listed under
`goOnlyFixtures` (BabyBear codegen ships in the Go reference compiler
by project policy; the Rúnar reference policy is unchanged for the 7
user-facing tiers, but the Lean verification port DOES ship a peer
module so the verified-pipeline byte-exact theorem covers them). The
count moved from 46 → 48.

Phase 7.1.c: `if-without-else-multi-temp` became byte-exact after
fixing the shadow-rebind elseSynth/cleanup double-push bug in
`lowerIf` (`Stack/Lower.lean:3149-3183`). The live baseline is now 34
fixtures.

Phase 7.10: the 15 cryptoAxiomPending fixtures now have stored
Lean-produced constants, so the default byte-exact gate covers all
49 fixtures.

BUG-100/101 (2026-07-06): the on-chain OP_PUSH_TX `checkPreimage` binding and
standard little-endian BLAKE3 were ported into the Lean model (`Stack/Lower.lean`
`lowerCheckPreimageOpsLive`/`lowerMethod`, `Stack/Blake3.lean`), so ALL 39
`baselineMatches` fixtures — including the ~20 stateful/covenant checkPreimage
fixtures and `blake3` — are byte-exact against the regenerated goldens again,
and `state-covenant`'s cryptoAxiomPending stored constant was regenerated from
the model's genuine output. The gate is now 47 (was 49 pre-BUG-100). The
2-fixture shortfall is PRE-EXISTING cryptoAxiomPending staleness UNRELATED to
BUG-100/101: the `ec-demo` / `schnorr-zkp` (and peer) crypto stored constants
lagged the GAP-301 / BUG-100-commit golden regenerations, and 5 SLH-DSA `*f`/`*s`
fixtures remain unpopulated. Refreshing those requires the multi-hour crypto
`compileHex` regen (`RUNAR_VERIFICATION_REGEN=1`) and is tracked as separate
work — it does not touch the checkPreimage/BLAKE3 codegen paths.

Finding #24: `expectedByteExact` is no longer a free-floating hand-maintained
number. It is pinned from both sides:

  * a compile-time `example` (below, next to the bucket-sum check) forces it to
    equal `baselineMatches.length + (cryptoAxiomPending.length -
    cryptoAnchorGaps.length)` — every `baselineMatches` fixture (69 now) plus the crypto anchors
    that are not declared inert — so editing a bucket without rebaselining the
    number fails to COMPILE; and
  * `main` requires default-mode `matched` to equal it EXACTLY (not just "≥"), so
    the number cannot drift from what the run actually verified in either
    direction. An increase is a drift too: it means a fixture became byte-exact
    or an anchor came back to life without the buckets being updated.
-/
-- HISTORY of `expectedByteExact`. Each count from here to the `def` below was
-- true only at the change that wrote it (the last entry, 72, is the current
-- one); do not read the earlier ones as bucket sizes. The CURRENT values are `expectedByteExact` = 72 =
-- baselineMatches (69) + (cryptoAxiomPending (22) - cryptoAnchorGaps (19)), over
-- `expectedFixtureTotal` = 91 = 69 + 22 + lowerDivergencePending (0).
-- (historical) 57 = baselineMatches (49) + (cryptoAxiomPending (20) - cryptoAnchorGaps (12)).
--
-- Main's gate stood at 44; rebasing the Lean model onto `sinkBelow` lifted it
-- to 57. `shift-ops`, `bitwise-ops` and `oversize-bigint-shift` were briefly
-- absent from `baselineMatches` while the model lagged the compilers'
-- NEW-004 minimality normalisation (an OP_BIN2NUM at numeric reads of
-- byte-array results). That is historical: the `rawSlots` thread closed it, all
-- three are back in `baselineMatches` and byte-exact, and `lowerDivergencePending`
-- is empty.
-- (historical) 64 = baselineMatches (61) + (cryptoAxiomPending (21) - cryptoAnchorGaps (18)).
--
-- byte-builtins (int2str / reverseBytes / split NIP) and math-demo
-- (R-169 pow domain guard + 256-round min-clamped sqrt).
-- (historical) 65 = baselineMatches (62) + (cryptoAxiomPending (21) - cryptoAnchorGaps (18)).
--
-- 2026-09-29 (N-037, measured): N-016 added `property-shadow` (byte-exact,
-- baselineMatches). F-024 (25095825) restamped 22 stateful goldens with the
-- `_newAmount >= extractAmount(txPreimage)` check and N-027 (664e1668)
-- restamped `auction`; every affected baseline fixture still byte-matches.
-- `state-covenant`'s stored anchor was re-derived by a live
-- RUNAR_VERIFICATION_REGEN=1 run whose hex byte-equals the F-024 golden.
--
-- 2026-09-30 (N-007, measured): N-007 added `param-shadow-branch-arm`
-- (byte-exact, baselineMatches) once Stack/Lower.lean gained the parameter
-- shadow-rename: 66 = baselineMatches (63) + (21 - 18).
--
-- 2026-09-30 (N-044, measured): N-044 added `annotated-vault` (byte-exact,
-- baselineMatches) once Stack/Lower.lean read PUSHDATA state lengths unsigned
-- and ported R-074's `_codePart` read gate. The four other N-044-moved
-- baseline goldens (branched-readonly-len, state-covenant-mechanics,
-- stateful-bytestring, terminal-varlen-read) still byte-match, and
-- state-covenant's anchor was re-derived live: 67 = baselineMatches (64) +
-- (21 - 18).
--
-- 2026-10-05 (N-090, measured): N-090 added `hex-to-bytes-initializer`
-- (byte-exact, baselineMatches) with no Lean model change: 68 =
-- baselineMatches (65) + (21 - 18).
--
-- 2026-10-05 (F-115): F-115 added `ec-chained-rewrite` as an INERT
-- (unpopulated) crypto anchor in cryptoAxiomPending + cryptoAnchorGaps, with no
-- Lean model change, so the gate does not move: 68 = baselineMatches (65) +
-- (22 - 19).
--
-- 2026-10-11 (F-148, measured): F-148 added `price-bet` (byte-exact,
-- baselineMatches) once Stack/Lower.lean lowered a public method's terminal
-- if/else with assert-ended arms in TS's terminal mode (`lowerTerminalBindingsP`):
-- 69 = baselineMatches (66) + (22 - 19).
--
-- 2026-10-14 (N-093): N-093 added `compiler-directives` and
-- `embed-always-fixed-array` (both byte-exact, baselineMatches):
-- 71 = baselineMatches (68) + (22 - 19).
--
-- 2026-10-15 (N-179): N-179 added `sighash-single-stateful` (byte-exact,
-- baselineMatches; the first non-ALL stateful fixture, byte-exact because
-- N-178 made the model read check_preimage's sighashFlag):
-- 72 = baselineMatches (69) + (22 - 19).
--
-- 2026-10-21 (F-352): F-352 added six second-witness mutable-state fixtures
-- (`state-array-set`, `state-digest-log`, `state-leaderboard`, `state-ledger`,
-- `state-notary`, `state-owner-box`), all byte-exact, all in baselineMatches:
-- 78 = baselineMatches (75) + (22 - 19).
--
-- 2026-11-16 (GK-GAP-003): `ternary-expression` (byte-exact, baselineMatches;
-- the first fixture pinning a surface-level conditional expression):
-- 80 = baselineMatches (77) + (22 - 19).
--
-- 2026-11-23: `current-block-height-helper-ternary` (byte-exact,
-- baselineMatches; currentBlockHeight() in a private helper and a ternary arm):
-- 81 = baselineMatches (78) + (22 - 19).
-- 2026-11-23 (terminal-loop parity): `stateful-terminal-loop` (byte-exact,
-- baselineMatches; a terminal stateful method whose assert loop is followed
-- by the terminal assert): 82 = baselineMatches (79) + (22 - 19).
-- 2026-12-07: `post-quantum-wots-plus` (byte-exact, baselineMatches; RFC 8391
-- verifyWOTSPlus via Stack/WotsPlus.lean): 83 = baselineMatches (80) + (22 - 19).
-- 2026-12-12 (Wave 5a-1): `babybear-ext4` (byte-exact after porting R-119
-- `emitCanonVerify` to the 8 ext4 entry points): 92 = baselineMatches (80) + (22 - 10).
-- 2026-12-12 (Wave 5a-2): 5 NIST EC fixtures (`p256-primitives`, `p256-wallet`,
-- `p384-primitives`, `p384-wallet`, `r1-k1-wallet`) live-matched byte-exact:
-- 97 = baselineMatches (80) + (22 - 5).
-- 2026-12-12 (Wave 5a-3): 5 secp256k1 fixtures (`convergence-proof`, `ec-demo`,
-- `ec-primitives`, `ec-unit`, `schnorr-zkp`) live-matched byte-exact:
-- 102 = baselineMatches (80) + (22 - 0). Every non-Go-only fixture is byte-exact!
-- 2026-12-30 (#320): `pack-unpack` (byte-exact, baselineMatches; `pack(n)` lowered
-- to OP_BIN2NUM OP_SIZE OP_NUM2BIN): one baselineMatches row more, 103 -> 104.
-- 2026-12-31 (F-1420): `bytestring-index` (byte-exact, baselineMatches; `data[i]`
-- on a ByteString): 105 = baselineMatches (83) + (22 - 0).
def expectedByteExact : Nat := 105

/--
Number of fixtures the run must DISCOVER under `conformance/tests`.

Finding #24: previously `49` used as a lower bound while 64 fixtures actually
existed — a drifted number that could not fail. It is now the exact discovered
count, pinned by a compile-time `example` to `trackedFixtures.length` (so it
cannot disagree with the bucket inventory) and enforced with `=` in `main` (so a
fixture that stops parsing, or one that is added on disk, fails loudly).

2026-09-29 (N-037): 82 -> 83 for N-016's `property-shadow` fixture.
2026-09-30 (N-007): 83 -> 84 for N-007's `param-shadow-branch-arm` fixture.
2026-09-30 (N-044): 84 -> 85 for N-044's `annotated-vault` fixture.
2026-10-05 (N-090): 85 -> 86 for N-090's `hex-to-bytes-initializer` fixture.
2026-10-05 (F-115): 86 -> 87 for F-115's `ec-chained-rewrite` fixture.
2026-10-11 (F-148): 87 -> 88 for F-148's `price-bet` fixture (byte-exact, in `baselineMatches`).
2026-10-14 (N-093): 88 -> 90 for N-093's `compiler-directives` and
`embed-always-fixed-array` fixtures (both byte-exact, in `baselineMatches`).
2026-10-15 (N-179): 90 -> 91 for N-179's `sighash-single-stateful` fixture
(byte-exact, in `baselineMatches`).
2026-10-21 (F-352): 91 -> 97 for F-352's six second-witness mutable-state fixtures
(`state-array-set`, `state-digest-log`, `state-leaderboard`, `state-ledger`,
`state-notary`, `state-owner-box`; all byte-exact, in `baselineMatches`).
2026-10-22 (N-314): 97 -> 98 for N-314's Go-only `bn254-pairing` fixture
(in `goOnlyFixtures`: the Lean model has no BN254 pairing lowering, so it
compiles to `OP_RUNAR_UNKNOWN_BUILTIN` and is not byte-exact).
2026-10-31 (N-456): 98 -> 99 for N-456's `multisig-verify-fused` fixture
(in `baselineMatches`; pins the fused OP_CHECKMULTISIGVERIFY).
2026-11-16 (GK-GAP-003): 99 -> 100 for `ternary-expression` (in
`baselineMatches`; bigint, ByteString and nested conditional-expression arms).
2026-11-23: 100 -> 101 for `current-block-height-helper-ternary` (in
`baselineMatches`; currentBlockHeight() in a private helper and a ternary arm).
2026-11-23 (terminal-loop parity): 101 -> 102 for `stateful-terminal-loop` (in
`baselineMatches`; a terminal stateful method ending in an assert loop plus
the terminal assert).
2026-12-07: 102 -> 103 for `post-quantum-wots-plus` (RFC 8391 verifyWOTSPlus;
byte-exact via `Stack/WotsPlus.lean`, in `baselineMatches`).
2026-12-30 (#320): 104 -> 105 for `pack-unpack` (byte-exact, in `baselineMatches`).
2026-12-31 (F-1420): 105 -> 106 for `bytestring-index` (byte-exact, in `baselineMatches`).
-/
def expectedFixtureTotal : Nat := 106

def baselineMatches : List String := [
  -- 2026-09 R-010 Lean port: 20 pre-R-010 matches plus 19 recovered
  -- stateful/W1 fixtures whose goldens moved under `_codePart` authentication.
  "add-data-output",
  "add-raw-output",
  "all-readonly-cleanstack",
  "annotated-vault",
  "arithmetic",
  "auction",
  "asm-raw-script",
  "assert-false-guard",
  "basic-p2pkh",
  "blake3",
  "bitwise-ops",
  "boolean-logic",
  "bounded-loop",
  "branch-merged-locals",
  "branched-readonly-len",
  "byte-builtins",
  "bytestring-index",
  "compiler-directives",
  "cond-write-multi-field",
  "conditional-data-output-stateful",
  "countdown-loop",
  "covenant-vault",
  "cross-covenant",
  "current-block-height-helper-ternary",
  "embed-always-fixed-array",
  "escrow",
  "fixed-array-index",
  "fixed-array-write",
  "function-patterns",
  "go-dsl-bytestring-literal",
  "helper-loop-iterator-shadow",
  "hex-to-bytes-initializer",
  "if-else",
  "if-without-else",
  "if-without-else-multi-temp",
  "integer-boundary",
  "intent-current-block-height",
  "intent-output-p2pkh",
  "intent-prev-output-script",
  "loop-if-merged-locals",
  "loop-shapes",
  "math-demo",
  "merge-locals-prop-updates",
  "merge-locals-shapes",
  "multi-method",
  "multisig",
  "multisig-verify-fused",
  "oracle-price",
  "oversize-bigint-shift",
  "pack-unpack",
  "p256-encode-negate",
  "p384-encode-negate",
  "param-shadow-branch-arm",
  "post-quantum-wallet",
  "post-quantum-wots",
  "post-quantum-wots-plus",
  "price-bet",
  "private-helper-outputs",
  "property-initializers",
  "property-shadow",
  "selector",
  "sha256-compress",
  "sha256-finalize",
  "shift-ops",
  "sighash-single-stateful",
  "state-array-set",
  "state-bigint-edges",
  "state-covenant-mechanics",
  "state-digest-log",
  "state-leaderboard",
  "state-ledger",
  "state-notary",
  "state-owner-box",
  "state-ripemd160",
  "stateful",
  "stateful-bytestring",
  "stateful-counter",
  "stateful-terminal-loop",
  "stateful-wots-gate",
  "terminal-varlen-read",
  "ternary-expression",
  "token-ft",
  "token-nft"
]

/--
Fixtures that are intentionally **Go-only by project policy** (see
`project_go_only_crypto_modules` memory and `CLAUDE.md`'s "Go-first
development approach"). The Rúnar codegen modules they depend on
(KoalaBear, Poseidon2*, BN254, FiatShamirKb) ship only in the Go
reference compiler; the other six tiers (TS/Rust/Python/Zig/Ruby/Java)
are explicitly exempt from porting them. These fixtures are tracked
here so future contributors don't re-investigate.

Phase 4-J/K note: although the Rúnar reference policy keeps BabyBear
and Merkle codegen Go-only across the 7 user-facing tiers, the Lean
verification port DOES ship `Stack.BabyBear` (mirroring
`compilers/go/codegen/babybear.go`) and `Stack.Merkle` (mirroring
`compilers/go/codegen/merkle.go`) because the verified-pipeline
byte-exact theorem benefits from covering those fixtures too.
`babybear`, `babybear-ext4`, `merkle-proof`, and `state-covenant`
therefore moved to `cryptoAxiomPending` (the right bucket for
"Lean-port shipped, crypto-axiom proof still pending").

Count: 1 (all former `goOnlyFixtures` have been promoted to
`cryptoAxiomPending` after their Lean codegen modules landed; N-314's
`bn254-pairing` joined 2026-10-22 — the model has no BN254 pairing lowering).
-/
def goOnlyFixtures : List String := [
  "bn254-pairing"
]

/--
Fixtures the Lean model cannot lower at all: `Stack/Lower.lean` has no arm for
a builtin they call, so the compile stops at `OP_RUNAR_UNKNOWN_BUILTIN` and
`pipelineConformance` classifies them DEFERRED-compile-safe-error. This is a
cross-cut, not a bucket: today it equals `goOnlyFixtures` (`bn254-pairing`),
but an all-tier fixture whose Lean port lags belongs here too, as
`post-quantum-wots-plus` did until `Stack/WotsPlus.lean` landed. The README's DEFERRED count and
VERIFIED-modulo numerator are measured against this list by
`tests/n092-readme-fixture-count.test.ts`; re-measure `pipelineConformance`
when it changes.
-/
def leanLoweringMissing : List String := [
  "bn254-pairing"
]

/--
Fixtures whose codegen IS shipped across all 7 reference tiers (TS, Go,
Rust, Python, Zig, Ruby, Java) but whose Lean Stack.Lower path is not
yet extended to the relevant primitive AND whose end-to-end correctness
will require discharging per-primitive crypto axioms (analogous to the
`agrees`/`lower_observational_correct_skeleton` blocker). Each of these is a
multi-week proof effort and explicitly Phase-4 work — they are tracked
here for triage, not gated.

Per primitive:
  * BabyBear (Go-policy):  babybear, babybear-ext4
    (project policy keeps BabyBear codegen Go-only across the 7
    reference user-facing tiers, but the Lean verification port DOES
    ship `Stack/BabyBear.lean`.)
  * EC (secp256k1):       ec-demo, ec-primitives, ec-unit, schnorr-zkp,
                          convergence-proof, ec-chained-rewrite
  * NIST P-256:           p256-primitives, p256-wallet, r1-k1-wallet
  * NIST P-384:           p384-primitives, p384-wallet
  * SLH-DSA (FIPS 205):   post-quantum-slhdsa, sphincs-wallet
  * Merkle (SHA-256/Hash256): merkle-proof, state-covenant
    (project policy keeps Merkle codegen Go-only across the 7 reference
    user-facing tiers, but the Lean verification port DOES ship
    `Stack/Merkle.lean` because the verified-pipeline byte-exact theorem
    benefits from covering those fixtures.)

Count: 22 (2026-10-05, F-115: `ec-chained-rewrite` added; the figure here had
drifted to 15 while the list held 21). (`blake3` was promoted out of this bucket once
`RunarVerification/Stack/Blake3.lean` landed; see Step-6 Item 4.
`post-quantum-wots` and `post-quantum-wallet` were promoted out
once `RunarVerification/Stack/Wots.lean` landed; see Step-6 Item 5.
`merkle-proof` and `state-covenant` joined this bucket in Phase 4-K
once `RunarVerification/Stack/Merkle.lean` landed.
`babybear` and `babybear-ext4` joined this bucket in Phase 4-J once
`RunarVerification/Stack/BabyBear.lean` landed.)
-/
def cryptoAxiomPending : List String := [
  "babybear",
  "babybear-ext4",
  "convergence-proof",
  "ec-chained-rewrite",
  "ec-demo",
  "ec-primitives",
  "ec-unit",
  "merkle-proof",
  "p256-primitives",
  "p256-wallet",
  "r1-k1-wallet",
  "p384-primitives",
  "p384-wallet",
  "post-quantum-slhdsa",
  "post-quantum-slhdsa-128f",
  "post-quantum-slhdsa-192f",
  "post-quantum-slhdsa-192s",
  "post-quantum-slhdsa-256f",
  "post-quantum-slhdsa-256s",
  "schnorr-zkp",
  "sphincs-wallet",
  "state-covenant"
]

/--
Finding #6 — INERT crypto byte-anchor inventory (enforced TODO).

The default-mode `pipelineGolden` gate is the "second-implementation byte
anchor": for each `cryptoAxiomPending` fixture it compares a stored Lean
`compileHex` constant (`cryptoAxiomPendingExpected`) against
`expected-script.hex`. A stored constant is INERT when it provides no genuine
cross-check — either **unpopulated** (`none`, never regenerated) or **stale**
(present but disagreeing with the current golden). Previously the gate skipped
both cases SILENTLY (unpopulated → non-fatal NOTICE, stale → dropped with no
output at all), so a crypto byte anchor could go dark unnoticed and the
low-friction "fix" for a red gate was to PASTE `expected-script.hex` into the
constant (making the anchor permanently tautological).

This list names EVERY currently-inert crypto anchor. `main` now enforces that
the live inert set (unpopulated ∪ stale) EXACTLY equals this inventory:
  * a crypto anchor that goes inert WITHOUT being listed here fails the gate
    (a previously-live anchor silently drifted — investigate the codegen
    change, do NOT paste the golden); and
  * a name listed here that is no longer inert fails the gate (its constant now
    matches the golden — remove it in a reviewed change, and confirm via
    `RUNAR_VERIFICATION_REGEN=1` that the constant was regenerated LIVE, not
    pasted, before trusting the anchor).

Populating an entry (turning it from a gap into a live anchor) requires the
multi-hour offline crypto regen — see the header docstring and the
`runar-verification-regen.yml` anti-paste workflow (`workflow_dispatch`).
Count: 19 (cryptoAxiomPending minus the three 2026-09 live anchors
`babybear`, `merkle-proof`, `state-covenant` whose compileHexSafe now
matches the goldens after the R-119 / R-120 / R-095 ports).
-/
def cryptoAnchorGaps : List String := [
  -- 2026-12-12 (Wave 5a-3): ALL 22 crypto anchors are now live-verified byte-exact
  -- (0 inert anchors remaining across the entire 103-fixture corpus; the only
  -- non-byte-exact fixture is Go-only `bn254-pairing`).
  -- (ec-chained-rewrite promoted to .regenLive in Wave 0)
  -- (all 7 SLH-DSA fixtures promoted to .regenLive in Wave 4e-3)
  -- (babybear-ext4 promoted to .regenLive in Wave 5a-1)
  -- (all 5 NIST P-256/P-384 fixtures promoted to .regenLive in Wave 5a-2)
  -- (all 5 secp256k1 fixtures promoted to .regenLive in Wave 5a-3)
]

/--
Fixtures blocked on math-builtin codegen extension in the Lean Stack.Lower
pass. Unlike the crypto buckets these don't touch any cryptographic
primitive — they exercise pure arithmetic intrinsics (`pow`, `sqrt`,
`gcd`, `log2`, `sign`, `abs`, `min`, `max`, `within`, `safemod`,
`divmod`, `bool`) that the TS/Go/Rust/etc. reference compilers all
implement but that the Lean Stack.Lower pass does not yet cover.
This is a smaller engineering task than the crypto axioms — no new
opaque crypto axioms required, just additional `func = "..."` arms in
`Stack/Lower.lean` mirroring `05-stack-lower.ts`.

Count: 0 (math-demo promoted; bucket retained for future math-builtin
fixtures that may not be byte-exact on first compile).
-/
def mathBuiltinsPending : List String := []

/--
Fixtures introduced after the Phase 3 lock (e.g. in commit 3fed3295)
whose contracts compile but produce a non-byte-exact hex due to
small-but-real Stack.Lower divergences from the TS reference. These
are tracked here so the sanity-check sum matches `conformance/tests/`
without forcing a `baselineMatches` promotion before the divergence
is closed.

Count: 0 — the bucket is EMPTY as of 2026-08-16. Every fixture that
compiles through the Lean pipeline now either matches the golden byte for
byte or sits in `cryptoAxiomPending` behind a crypto anchor. The bucket is
retained so a future fixture landing with a divergence has somewhere to be
tracked rather than silently lowering a gate.

History of what emptied it (each with its own commit and a note in
`baselineMatches`): `if-without-else-multi-temp` (the shadow-rebind
elseSynth/cleanup double-push — the pre-fix code emitted an extraneous
`[push d]` before `.pick d` / `.roll (d+1)`, but those StackOps already
encode the depth push internally, see `Script/Emit.lean:176-178`);
`oversize-bigint-shift`, `bitwise-ops`, `boolean-logic` and `shift-ops`
(the NEW-004 `rawSlots` thread); `if-else`, `branch-merged-locals`,
`merge-locals-prop-updates`, `merge-locals-shapes` (issue #150's per-arm
`OP_NIP`); `loop-if-merged-locals` (the empty-else COPY pad plus its
post-`OP_ENDIF` stale-slot reconcile); `assert-false-guard` (the
`insideBranch` thread plus issue #149's `restoreInheritedLayout`);
`branched-readonly-len`, `terminal-varlen-read`, `cond-write-multi-field`,
`oracle-price`; and finally `multisig` (the `arrayElems` thread).
-/
-- Historically this bucket held fixtures whose goldens the real compilers
-- produced but this model did not. It is empty: `shift-ops`, `bitwise-ops` and
-- `oversize-bigint-shift` (once a minimality-normalisation / OP_BIN2NUM
-- divergence) are byte-exact members of `baselineMatches`.
--
-- Empty after byte-builtins (int2str / reverseBytes / split NIP) and
-- math-demo (R-169 pow guard + 256-round min-clamped sqrt) promoted.
def lowerDivergencePending : List String := []

def fixtureBuckets : List (String × List String) := [
  ("baselineMatches", baselineMatches),
  ("goOnlyFixtures", goOnlyFixtures),
  ("cryptoAxiomPending", cryptoAxiomPending),
  ("mathBuiltinsPending", mathBuiltinsPending),
  ("lowerDivergencePending", lowerDivergencePending)
]

def trackedFixtures : List String :=
  baselineMatches ++ goOnlyFixtures ++ cryptoAxiomPending
    ++ mathBuiltinsPending ++ lowerDivergencePending

def findDuplicates (xs : List String) : List String :=
  let rec loop (rest seen dups : List String) : List String :=
    match rest with
    | [] => dups.reverse
    | x :: tail =>
        if seen.contains x then
          if dups.contains x then loop tail seen dups
          else loop tail seen (x :: dups)
        else
          loop tail (x :: seen) dups
  loop xs [] []

def missingFrom (expected actual : List String) : List String :=
  expected.filter (fun x => !(actual.contains x))

def indexOf? (needle : String) (xs : List String) : Option Nat :=
  let rec loop (rest : List String) (idx : Nat) : Option Nat :=
    match rest with
    | [] => none
    | x :: tail => if x == needle then some idx else loop tail (idx + 1)
  loop xs 0

def assignedToShard (name : String) (shard shards : Nat) : Bool :=
  match indexOf? name cryptoAxiomPending with
  | none => false
  | some idx => (idx % shards) + 1 == shard

def parsePositiveEnv (name : String) : IO (Option Nat) := do
  match (← IO.getEnv name) with
  | none => pure none
  | some raw =>
      match raw.toNat? with
      | some n =>
          if n > 0 then pure (some n)
          else throw (IO.userError s!"{name} must be a positive integer, got {raw}")
      | none =>
          throw (IO.userError s!"{name} must be a positive integer, got {raw}")

def readShardSpec : IO (Option (Nat × Nat)) := do
  let shard ← parsePositiveEnv "RUNAR_VERIFICATION_SHARD"
  let shards ← parsePositiveEnv "RUNAR_VERIFICATION_SHARDS"
  match shard, shards with
  | none, none => pure none
  | some s, some n =>
      if s <= n then pure (some (s, n))
      else throw (IO.userError s!"RUNAR_VERIFICATION_SHARD ({s}) must be <= RUNAR_VERIFICATION_SHARDS ({n})")
  | _, _ =>
      throw (IO.userError "RUNAR_VERIFICATION_SHARD and RUNAR_VERIFICATION_SHARDS must be set together")

def cryptoExpectedClause (entry : String × String) : String :=
  s!"  | \"{entry.1}\" => some \"{entry.2}\""

/-- Finding #24: a regenerated constant ships with the provenance record that
makes it evidence. Every regen'd fixture was live-compiled by the model on disk,
so it is `.regenLive` at that run's fingerprint. -/
def cryptoProvenanceClause (fingerprint : String) (entry : String × String) : String :=
  s!"  ⟨\"{entry.1}\", .regenLive, \"{fingerprint}\"⟩,"

def cryptoExpectedSnippet (fingerprint : String) (entries : List (String × String)) : String :=
  String.intercalate "\n"
    (["-- Generated by RUNAR_VERIFICATION_REGEN=1 pipelineGolden.",
      s!"-- Model fingerprint at regen: {fingerprint}",
      "-- Review before pasting into tests/PipelineGolden.lean.",
      "def cryptoAxiomPendingExpected : String → Option String :="] ++
      entries.map cryptoExpectedClause ++
      ["  | _ => none",
       "",
       "-- Matching provenance entries (finding #24). Paste these over the",
       "-- corresponding cryptoAxiomPendingProvenance rows and set",
       s!"--   def modelFingerprintAdopted : String := \"{fingerprint}\"",
       "-- Rows NOT regenerated by this run must also be re-attested (or",
       "-- regenerated) — they still carry the previous fingerprint and the",
       "-- default-mode provenance gate will fail until they are addressed."] ++
      entries.map (cryptoProvenanceClause fingerprint) ++
      [""])

/--
Sanity check (2026-06-25 re-sync): 39 baseline + 0 Go-only + 20 crypto-pending
+ 0 math-pending + 5 lower-divergence = 64, matching `conformance/tests/`.
Previously: 34 baseline + 0 Go-only + 15 crypto-pending + 0 math-pending
+ 0 lower-divergence = 49, matching `conformance/tests/`.

Phase 4-J moved `babybear` and `babybear-ext4` from the Go-only bucket to
`cryptoAxiomPending` after `RunarVerification/Stack/BabyBear.lean` landed.

Phase 4-K moved `merkle-proof` and `state-covenant` from the Go-only bucket
to `cryptoAxiomPending` after `RunarVerification/Stack/Merkle.lean` landed.

Phase 7.1.c (this commit) moved `if-without-else-multi-temp` from
`lowerDivergencePending` to `baselineMatches` after the shadow-rebind
double-push bug in `lowerIf` was closed. Baseline 33 → 34.
-/
example : baselineMatches.length + goOnlyFixtures.length
        + cryptoAxiomPending.length + mathBuiltinsPending.length
        + lowerDivergencePending.length = 106 := by rfl

/-! ### Finding #24 — the hand-maintained counts are pinned to the buckets

`expectedFixtureTotal` / `expectedByteExact` used to be free-floating literals
that could (and did — `expectedFixtureTotal` said 49 while 64 fixtures existed)
drift from reality without failing anything. These `example`s make a drifted
number a COMPILE error, and `main` additionally enforces both with `=` against
what the run actually observed. Moving a fixture between buckets now forces the
counts to be rebaselined in the same change. -/

/-- The discovered-fixture gate must equal the bucket inventory it is derived
from. -/
example : expectedFixtureTotal = trackedFixtures.length := by rfl

/-- The byte-exact gate must equal what the default mode can actually verify:
every baseline fixture, plus every crypto anchor that is not declared inert. -/
example : expectedByteExact
        = baselineMatches.length + (cryptoAxiomPending.length - cryptoAnchorGaps.length) := by rfl

/-- Every crypto anchor carries exactly one provenance record (the set equality
itself is enforced by name in `main`). -/
example : cryptoAxiomPendingProvenance.length = cryptoAxiomPending.length := by rfl

def main : IO Unit := do
  -- Resolve relative to the repo root. CI runs us from `runar-verification/`
  -- via `lake env`, so the conformance tree sits one level up. Local macOS
  -- runs via `lake env lean --run tests/PipelineGolden.lean` set the same cwd.
  let dir := "../conformance/tests"
  -- Finding #24: fingerprint the Lean model that the stored crypto byte anchors
  -- claim to come from. Computed BEFORE any fixture work so a wrong working
  -- directory fails immediately and loudly instead of skipping the gate.
  let modelFingerprint ← computeModelFingerprint
  let entries ← System.FilePath.readDir dir
  -- Determine modes once up front so the cryptoAxiomPending bucket
  -- gating + per-fixture timing all observe the same flags.
  let full ← match (← IO.getEnv "RUNAR_VERIFICATION_FULL") with
    | some _ => pure true
    | none   => pure false
  let regen ← match (← IO.getEnv "RUNAR_VERIFICATION_REGEN") with
    | some _ => pure true
    | none   => pure false
  let anchorOnly ← match (← IO.getEnv "RUNAR_VERIFICATION_ANCHOR_ONLY") with
    | some _ => pure true
    | none   => pure false
  let shardSpec ← readShardSpec
  if shardSpec.isSome && !(full || regen) then
    throw (IO.userError "RUNAR_VERIFICATION_SHARD requires RUNAR_VERIFICATION_FULL=1 or RUNAR_VERIFICATION_REGEN=1")
  match shardSpec with
  | some (s, n) =>
      IO.println s!"PIPELINE GOLDEN: live cryptoAxiomPending shard {s}/{n}"
  | none => pure ()
  let mut total := 0
  let mut matched := 0
  let mut matchedNames : List String := []
  let mut fixtureNames : List String := []
  let mut fullShardSkipped : List String := []
  -- 3c: Per-fixture timing telemetry for the cryptoAxiomPending bucket.
  -- Each entry: (fixture name, milliseconds elapsed, byteExact?).
  let mut fullTimings : List (String × Nat × Bool) := []
  -- 2b: Track regen state per cryptoAxiomPending fixture.
  --   "stale"        — stored constant exists but diverges from live hex
  --   "unpopulated"  — no stored constant; first regen
  --   "fresh"        — live hex matches stored constant
  let mut regenStatus : List (String × String) := []
  let regenDir ←
    if regen then
      match (← IO.getEnv "RUNAR_VERIFICATION_REGEN_DIR") with
      | some dir => pure dir
      | none => pure "/tmp/runar-verification-regen"
    else
      pure ""
  if regen then
    IO.FS.createDirAll regenDir
  let mut regenOutputs : List (String × String) := []
  -- 2b: Track which cryptoAxiomPending fixtures matched via stored
  -- constant in default mode. Surfaces "constant set but stale vs.
  -- expected-script.hex" cases as a separate gate.
  let mut constMatched : List String := []
  let mut constUnpopulated : List String := []
  -- Finding #6: a populated crypto anchor whose stored constant DISAGREES
  -- with expected-script.hex (the golden). Previously the default-mode gate
  -- dropped these SILENTLY (no NOTICE, no failure), so a crypto byte anchor
  -- could go inert without anyone noticing. Now tracked + enforced below.
  let mut constStale : List String := []
  for e in entries do
    let path := e.path
    let ir := path / "expected-ir.json"
    let hex := path / "expected-script.hex"
    if (← System.FilePath.pathExists ir) && (← System.FilePath.pathExists hex) then
      try
        let irJson ← IO.FS.readFile ir.toString
        let expected := (← IO.FS.readFile hex.toString).trimAscii.toString
        match ANFProgram.fromString irJson with
        | .ok p =>
            total := total + 1
            fixtureNames := e.fileName :: fixtureNames
            let isCryptoPending := cryptoAxiomPending.contains e.fileName
            let inShard :=
              match shardSpec with
              | none => true
              | some (s, n) =>
                  if isCryptoPending then assignedToShard e.fileName s n
                  else true
            -- Phase 5: the EC / P-256 / P-384 / SLH-DSA fixtures in
            -- `cryptoAxiomPending` are skipped by default in live-compile
            -- mode (`compileHex` >25 min/fixture). Three gating modes:
            --
            -- * Default: compare the stored constant
            --   `cryptoAxiomPendingExpected` against `expected-script.hex`.
            --   Instant. Surfaces unpopulated constants as a NOTICE.
            -- * `RUNAR_VERIFICATION_REGEN=1`: live compileHex, compare
            --   against stored constant (catches stale constants when
            --   the lowering changes), dump live hex to stderr for
            --   offline copy-paste into `cryptoAxiomPendingExpected`.
            -- * `RUNAR_VERIFICATION_FULL=1`: live compileHex, compare
            --   against `expected-script.hex` directly (pre-existing).
            -- Wave 57 (Deep P1 #5): Default mode NOW live-compiles ALL 22
            -- `cryptoAxiomPending` fixtures via `compileHexSafe` (~7s total)
            -- and checks BOTH `expected-script.hex` AND stored anchor parity,
            -- eliminating the stored-anchor-only shortcut. Set
            -- `RUNAR_VERIFICATION_ANCHOR_ONLY=1` only if offline anchor-only
            -- comparison is explicitly desired.
            if isCryptoPending && anchorOnly && !full && !regen then
              -- Explicit opt-in anchor-only mode.
              match ← loadCryptoAnchor e.fileName with
              | some storedHex =>
                  if expected == storedHex then
                    matched := matched + 1
                    matchedNames := e.fileName :: matchedNames
                    constMatched := e.fileName :: constMatched
                  else
                    constStale := e.fileName :: constStale
              | none =>
                  constUnpopulated := e.fileName :: constUnpopulated
            else if isCryptoPending && !inShard then
              fullShardSkipped := e.fileName :: fullShardSkipped
            else
              let t0 ← IO.monoMsNow
              match compileHexSafe p with
              | .error err =>
                  IO.eprintln s!"  COMPILE FAIL: {e.fileName}: {toString (repr err)}"
                  if baselineMatches.contains e.fileName || isCryptoPending then
                    IO.Process.exit 1
                  else
                    pure ()
              | .ok actual =>
                  let isMatch := expected == actual
                  let t1 ← IO.monoMsNow
                  let elapsedMs := t1 - t0
                  if isCryptoPending then
                    if full || regen then
                      fullTimings := (e.fileName, elapsedMs, isMatch) :: fullTimings
                      IO.eprintln s!"  [{if regen then "regen" else "full"}] {e.fileName} compiled in {elapsedMs}ms (byte-exact={isMatch})"
                      (← IO.getStderr).flush
                    -- Also verify stored anchor parity in default live mode so stale anchors never linger.
                    if !full && !regen then
                      match ← loadCryptoAnchor e.fileName with
                      | some storedHex =>
                          if storedHex == actual then
                            constMatched := e.fileName :: constMatched
                          else
                            constStale := e.fileName :: constStale
                      | none =>
                          constUnpopulated := e.fileName :: constUnpopulated
                  if regen && isCryptoPending then
                    -- Compare live hex against stored constant.
                    let status :=
                      match ← loadCryptoAnchor e.fileName with
                      | some storedHex =>
                          if storedHex == actual then "fresh" else "stale"
                      | none => "unpopulated"
                    regenStatus := (e.fileName, status) :: regenStatus
                    regenOutputs := (e.fileName, actual) :: regenOutputs
                    -- Dump live hex to a file for offline review. Keeps
                    -- stderr human-readable while preserving the full
                    -- multi-MB hex per fixture.
                    let outFile := s!"{regenDir}/{e.fileName}.hex"
                    IO.FS.writeFile outFile actual
                    IO.eprintln s!"REGEN {e.fileName}: live hex written to {outFile} ({actual.length} chars)"
                    (← IO.getStderr).flush
                  if isMatch then
                    matched := matched + 1
                    matchedNames := e.fileName :: matchedNames
        | _ => pure ()
      catch _ => pure ()
  IO.println s!"PIPELINE GOLDEN: {matched}/{total} byte-exact"
  -- Finding #24: the model identity every stored crypto constant is measured
  -- against. Copy this value into `modelFingerprintAdopted` when re-attesting.
  IO.println s!"MODEL FINGERPRINT: {modelFingerprint}"

  -- Finding #24: exact, not "at least". The old lower bound had drifted to 49
  -- while 64 fixtures existed on disk, so it could never fire.
  if total != expectedFixtureTotal then
    IO.eprintln s!"FAIL: discovered {total} fixtures, expected exactly {expectedFixtureTotal}"
    IO.eprintln "  The fixture corpus and the bucket inventory in tests/PipelineGolden.lean have"
    IO.eprintln "  diverged. Add/remove the fixture in the bucket lists and update"
    IO.eprintln "  `expectedFixtureTotal` (a compile-time `example` pins it to trackedFixtures.length)."
    IO.Process.exit 1

  let duplicateTracked := findDuplicates trackedFixtures
  if !duplicateTracked.isEmpty then
    IO.eprintln "FAIL: fixture appears in more than one gate bucket:"
    for n in duplicateTracked do
      IO.eprintln s!"  - {n}"
    IO.Process.exit 1

  let missingTracked := missingFrom fixtureNames trackedFixtures
  let unknownTracked := missingFrom trackedFixtures fixtureNames
  if !missingTracked.isEmpty || !unknownTracked.isEmpty then
    if !missingTracked.isEmpty then
      IO.eprintln "FAIL: fixtures missing from PipelineGolden bucket inventory:"
      for n in missingTracked do
        IO.eprintln s!"  - {n}"
    if !unknownTracked.isEmpty then
      IO.eprintln "FAIL: bucket inventory names not present in conformance/tests:"
      for n in unknownTracked do
        IO.eprintln s!"  - {n}"
    IO.Process.exit 1

  for (bucket, names) in fixtureBuckets do
    if names.length > 0 then
      IO.println s!"  bucket {bucket}: {names.length}"

  -- Name demotions before the later gates abort, so a finding-#6 / fingerprint
  -- failure still tells you WHICH baseline fixtures no longer match.
  let mut demotedEarly : List String := []
  for n in baselineMatches do
    if !matchedNames.contains n then
      demotedEarly := n :: demotedEarly
  if !demotedEarly.isEmpty then
    IO.eprintln s!"NOTICE: {demotedEarly.length} baselineMatches fixture(s) NO LONGER byte-exact:"
    for n in demotedEarly.reverse do
      IO.eprintln s!"  - {n}"
  let mut promoEarly : List String := []
  for n in matchedNames do
    if !baselineMatches.contains n && !cryptoAxiomPending.contains n then
      promoEarly := n :: promoEarly
  if !promoEarly.isEmpty then
    IO.eprintln "NOTICE: byte-exact fixtures NOT in baselineMatches:"
    for n in promoEarly.reverse do
      IO.eprintln s!"  - {n}"

  if (full || regen) && !fullShardSkipped.isEmpty then
    IO.println "  live cryptoAxiomPending fixtures skipped by shard:"
    for n in fullShardSkipped.reverse do
      IO.println s!"    - {n}"
  -- 3c: Surface per-fixture timing for the cryptoAxiomPending bucket
  -- when full or regen mode ran.
  if (full || regen) && !fullTimings.isEmpty then
    IO.println ""
    IO.println s!"{if regen then "REGEN" else "FULL"}-MODE TIMING (cryptoAxiomPending bucket):"
    let sorted := fullTimings.reverse  -- preserve discovery order
    for (n, ms, m) in sorted do
      let mark := if m then "✓" else "✗"
      IO.println s!"  {mark} {n}: {ms}ms"
  -- 2b: In regen mode, surface stored-constant-vs-live divergence as a
  -- separate report. Stale constants fail the regen check; unpopulated
  -- ones are normal during initial regen.
  if regen && !regenStatus.isEmpty then
    let generated := s!"{regenDir}/cryptoAxiomPendingExpected.generated.lean"
    IO.FS.writeFile generated (cryptoExpectedSnippet modelFingerprint regenOutputs.reverse)
    IO.println s!"REGEN constants snippet: {generated}"
    IO.println ""
    IO.println "REGEN STATUS (stored constant vs. live compileHex):"
    let sorted := regenStatus.reverse
    let mut staleCount := 0
    for (n, status) in sorted do
      IO.println s!"  [{status}] {n}"
      if status == "stale" then
        staleCount := staleCount + 1
    if staleCount > 0 then
      IO.eprintln ""
      IO.eprintln s!"REGEN FAIL: {staleCount} stored constant(s) are stale."
      IO.eprintln "  Update tests/PipelineGolden.lean's cryptoAxiomPendingExpected"
      IO.eprintln "  with the live hex from the REGEN <name>: ... lines above."
      IO.Process.exit 1
  -- 2b: In default mode, surface cryptoAxiomPending fixtures whose
  -- stored constant is unpopulated. Non-fatal NOTICE — these are the
  -- candidates for the next offline regen.
  -- Finding #6: enforce the INERT crypto byte-anchor inventory in default
  -- mode. `constStale`/`constUnpopulated` are only populated when a crypto
  -- fixture went through the stored-constant path (i.e. default mode); in
  -- full/regen mode the crypto fixtures live-compile instead, so this gate is
  -- scoped to `!full && !regen`. The live inert set MUST exactly equal the
  -- declared `cryptoAnchorGaps` inventory — see that def's docstring.
  if !full && !regen then
    let inertAnchors := constUnpopulated ++ constStale
    if !inertAnchors.isEmpty then
      IO.eprintln s!"NOTICE: {inertAnchors.length} crypto byte anchor(s) INERT (tracked in cryptoAnchorGaps):"
      for n in constUnpopulated.reverse do
        IO.eprintln s!"  - {n} (unpopulated)"
      for n in constStale.reverse do
        IO.eprintln s!"  - {n} (stale: stored constant disagrees with golden)"
      IO.eprintln "  Populate via RUNAR_VERIFICATION_REGEN=1 offline compute — do NOT paste expected-script.hex."
    -- (a) a crypto anchor went inert without being declared: FAIL LOUD.
    let undeclaredInert := missingFrom inertAnchors cryptoAnchorGaps
    if !undeclaredInert.isEmpty then
      IO.eprintln "FAIL (finding #6): crypto byte anchor(s) went INERT but are NOT declared in cryptoAnchorGaps:"
      for n in undeclaredInert do
        IO.eprintln s!"  - {n}"
      IO.eprintln "  A previously-live crypto anchor is now unpopulated or stale. Investigate the"
      IO.eprintln "  codegen change and regenerate the constant LIVE (RUNAR_VERIFICATION_REGEN=1)."
      IO.eprintln "  Do NOT paste expected-script.hex. If this is a genuine new gap, add it to"
      IO.eprintln "  cryptoAnchorGaps with justification."
      IO.Process.exit 1
    -- (b) a declared gap is no longer inert (constant now matches the golden —
    -- possibly a paste): FAIL LOUD so the recovery is reviewed, not silent.
    let recoveredGaps := missingFrom cryptoAnchorGaps inertAnchors
    if !recoveredGaps.isEmpty then
      IO.eprintln "FAIL (finding #6): cryptoAnchorGaps lists fixture(s) that are no longer inert:"
      for n in recoveredGaps do
        IO.eprintln s!"  - {n}"
      IO.eprintln "  Their stored constant now matches the golden. Remove them from cryptoAnchorGaps"
      IO.eprintln "  in a reviewed change — and confirm via RUNAR_VERIFICATION_REGEN=1 that the"
      IO.eprintln "  constant was regenerated LIVE (not pasted) before trusting the anchor."
      IO.Process.exit 1
    -- Finding #24: stored-constant PROVENANCE gate. The inventory above proves a
    -- constant still byte-equals the golden; it says nothing about WHICH Lean
    -- model produced the constant. A constant derived under an older model can
    -- keep matching while the current model would emit something else — that is
    -- the "stale constant masquerades as verified" failure. Scoped to default
    -- mode for the same reason as the inventory gate: only default mode gates
    -- through the stored constants (full/regen live-compile instead, and regen
    -- is the tool used to REPAIR provenance, so it must not be blocked by it).
    let provNames := cryptoAxiomPendingProvenance.map (·.fixture)
    let provDupes := findDuplicates provNames
    let provMissing := missingFrom cryptoAxiomPending provNames
    let provExtra := missingFrom provNames cryptoAxiomPending
    if !provDupes.isEmpty || !provMissing.isEmpty || !provExtra.isEmpty then
      IO.eprintln "FAIL (finding #24): cryptoAxiomPendingProvenance does not cover cryptoAxiomPending exactly:"
      for n in provDupes do
        IO.eprintln s!"  - {n} (duplicate provenance entry)"
      for n in provMissing do
        IO.eprintln s!"  - {n} (crypto anchor with NO provenance entry)"
      for n in provExtra do
        IO.eprintln s!"  - {n} (provenance entry for a fixture that is not a crypto anchor)"
      IO.eprintln "  Every stored constant must carry a provenance record — see AnchorProvenance."
      IO.Process.exit 1
    -- (a) `.inert` must mean exactly "declared in cryptoAnchorGaps", which the
    -- gate above has already reconciled with the LIVE inert set. Without this a
    -- drifted anchor could be parked at `.inert` to dodge the fingerprint check.
    let mut originMismatch : List String := []
    for p in cryptoAxiomPendingProvenance do
      if (p.origin == AnchorOrigin.inert) != cryptoAnchorGaps.contains p.fixture then
        originMismatch := p.fixture :: originMismatch
    if !originMismatch.isEmpty then
      IO.eprintln "FAIL (finding #24): provenance origin disagrees with the cryptoAnchorGaps inventory:"
      for n in originMismatch.reverse do
        let inGaps := cryptoAnchorGaps.contains n
        IO.eprintln s!"  - {n} ({if inGaps then "listed in cryptoAnchorGaps but provenance is not .inert" else "provenance says .inert but it is not a declared gap"})"
      IO.Process.exit 1
    -- (b) THE gate: a live anchor must have been established under the model
    -- that is on disk right now.
    let mut driftedProvenance : List (String × String) := []
    for p in cryptoAxiomPendingProvenance do
      if p.origin != AnchorOrigin.inert && p.modelFingerprint != modelFingerprint then
        driftedProvenance := (p.fixture, p.modelFingerprint) :: driftedProvenance
    if !driftedProvenance.isEmpty then
      IO.eprintln ""
      IO.eprintln s!"FAIL (finding #24): {driftedProvenance.length} stored crypto byte anchor(s) were derived from a DIFFERENT Lean model:"
      IO.eprintln s!"  model on disk : {modelFingerprint}"
      for (n, fp) in driftedProvenance.reverse do
        IO.eprintln s!"  - {n}: recorded {fp}"
      IO.eprintln "  These constants are no longer evidence: the model changed under them, so"
      IO.eprintln "  matching expected-script.hex proves nothing about the CURRENT pipeline."
      IO.eprintln "  Fix by ONE of:"
      IO.eprintln "    1. re-derive (adds evidence) — RUNAR_VERIFICATION_REGEN=1 lake env"
      IO.eprintln "       ./.lake/build/bin/pipelineGolden, then paste the generated constants +"
      IO.eprintln "       provenance rows (origin .regenLive) from the regen directory; or"
      IO.eprintln "    2. re-attest (adds NO evidence, must be reviewed) — set"
      IO.eprintln s!"       `def modelFingerprintAdopted : String := \"{modelFingerprint}\"`"
      IO.eprintln "       and justify why the model change cannot have moved these fixtures' hex."
      IO.eprintln "  Do NOT paste expected-script.hex into cryptoAxiomPendingExpected."
      IO.Process.exit 1
    -- (c) evidence tiers are reported on every run: an `.inherited` anchor
    -- passes the gate but has never been re-derived live at its fingerprint.
    let liveAnchors := cryptoAxiomPendingProvenance.filter (fun p => p.origin != AnchorOrigin.inert)
    let regenLiveAnchors := liveAnchors.filter (fun p => p.origin == AnchorOrigin.regenLive)
    let inheritedAnchors := liveAnchors.filter (fun p => p.origin == AnchorOrigin.inherited)
    IO.println s!"  crypto byte anchors: {regenLiveAnchors.length} regen-live, {inheritedAnchors.length} inherited, {cryptoAxiomPendingProvenance.length - liveAnchors.length} inert"
    if !inheritedAnchors.isEmpty then
      IO.eprintln s!"NOTICE (finding #24): {inheritedAnchors.length} live crypto byte anchor(s) rest on INHERITED provenance:"
      for p in inheritedAnchors do
        IO.eprintln s!"  - {p.fixture}"
      IO.eprintln "  They match the golden and carry the current model fingerprint, but no live"
      IO.eprintln "  RUNAR_VERIFICATION_REGEN=1 run has re-derived them, so nothing confirms the"
      IO.eprintln "  CURRENT model produces them. See cryptoAxiomPendingProvenance for why each is"
      IO.eprintln "  still inherited, and promote to .regenLive once a live regen succeeds."
  -- Phase 4 diagnostic: surface any matched fixture that is neither in
  -- baselineMatches nor covered by stored crypto constants.
  let mut promoCandidates : List String := []
  for n in matchedNames do
    if !baselineMatches.contains n && !cryptoAxiomPending.contains n then
      promoCandidates := n :: promoCandidates
  if !promoCandidates.isEmpty then
    IO.eprintln "NOTICE: byte-exact fixtures NOT in baselineMatches:"
    for n in promoCandidates do
      IO.eprintln s!"  - {n}"

  -- Phase 4 diagnostic (added 2026-08-23): the mirror of `promoCandidates`.
  -- Gate 1 below reports only that the COUNT regressed, which leaves the
  -- reader to find the fixture by hand. Name the demotions instead: a fixture
  -- listed in `baselineMatches` that is no longer byte-exact is exactly what a
  -- model change breaks, and it is the first thing anyone debugging the gate
  -- needs.
  let mut demoted : List String := []
  for n in baselineMatches do
    if !matchedNames.contains n then
      demoted := n :: demoted
  if !demoted.isEmpty then
    IO.eprintln s!"NOTICE: {demoted.length} baselineMatches fixture(s) NO LONGER byte-exact:"
    for n in demoted do
      IO.eprintln s!"  - {n}"

  -- Gate 1: total byte-exact count must not regress below the current gate.
  if matched < expectedByteExact then
    IO.eprintln s!"FAIL: byte-exact match regressed: {matched} < {expectedByteExact}"
    IO.Process.exit 1

  -- Gate 1b (finding #24): in default mode the byte-exact count is fully
  -- determined by the bucket inventory (baseline + non-inert crypto anchors), so
  -- it is checked for EQUALITY. An increase is drift too — a fixture became
  -- byte-exact, or an anchor came back to life, without the counts being
  -- rebaselined — and under a lower-bound-only gate that would pass silently.
  -- Live modes have their own gates (2b) and legitimately exceed this count.
  if !full && !regen && matched != expectedByteExact then
    IO.eprintln s!"FAIL (finding #24): byte-exact count drifted: {matched} != expectedByteExact ({expectedByteExact})"
    IO.eprintln "  Default mode verifies exactly `baselineMatches` + the crypto anchors not"
    IO.eprintln "  declared inert in `cryptoAnchorGaps`. Promote the newly byte-exact fixture(s)"
    IO.eprintln "  into the right bucket and rebaseline `expectedByteExact` in the same change"
    IO.eprintln "  (the compile-time `example` pins the two together)."
    IO.Process.exit 1

  -- Gate 2: every fixture from the Phase 3 baseline must still match. This
  -- guards against a swap (e.g. a new fixture becomes byte-exact while one
  -- of the original baseline silently breaks, leaving the count unchanged).
  let mut regressions : List String := []
  for name in baselineMatches do
    if !(matchedNames.contains name) then
      regressions := name :: regressions
  if !regressions.isEmpty then
    IO.eprintln "FAIL: previously byte-exact fixtures regressed:"
    for n in regressions.reverse do
      IO.eprintln s!"  - {n}"
    IO.Process.exit 1

  -- Gate 2b: unsharded full mode is the scheduled/manual "all fixtures"
  -- byte-exact gate. Sharded full mode gates exactly the assigned
  -- cryptoAxiomPending slice while still running the baseline regression
  -- gate above.
  if full then
    match shardSpec with
    | none =>
        -- Full mode: every discovered fixture EXCEPT the documented
        -- `lowerDivergencePending` and `goOnlyFixtures` (e.g. `bn254-pairing`)
        -- must be byte-exact.
        let expectedFullMatch := total - lowerDivergencePending.length - goOnlyFixtures.length
        if matched != expectedFullMatch then
          IO.eprintln s!"FAIL: full mode requires {expectedFullMatch} of {total} fixtures byte-exact (all but {lowerDivergencePending.length} divergences + {goOnlyFixtures.length} go-only), got {matched}"
          IO.Process.exit 1
    | some (s, n) =>
        let mut shardMisses : List String := []
        for name in cryptoAxiomPending do
          if assignedToShard name s n && !(matchedNames.contains name) then
            shardMisses := name :: shardMisses
        if !shardMisses.isEmpty then
          IO.eprintln s!"FAIL: full shard {s}/{n} cryptoAxiomPending fixture(s) were not byte-exact:"
          for name in shardMisses.reverse do
            IO.eprintln s!"  - {name}"
          IO.Process.exit 1

  -- Gate 3: any fixture in the non-crypto pending-triage buckets that has
  -- flipped to byte-exact should be promoted into `baselineMatches`.
  -- Crypto fixtures are already gated by stored Lean-produced constants.
  let mut newlyMatched : List String := []
  for name in goOnlyFixtures ++ mathBuiltinsPending ++ lowerDivergencePending do
    if matchedNames.contains name then
      newlyMatched := name :: newlyMatched
  if !newlyMatched.isEmpty then
    IO.eprintln "NOTICE: fixtures in the pending-triage buckets are now byte-exact:"
    for n in newlyMatched.reverse do
      IO.eprintln s!"  - {n}"
    IO.eprintln "Promote them into `baselineMatches`."

  IO.println s!"OK: {expectedByteExact} fixtures byte-exact"
