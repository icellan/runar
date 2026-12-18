import RunarVerification.ANF.Eval.Defs
import RunarVerification.Stack.Eval.Defs
import RunarVerification.Stack.Ec
import RunarVerification.Stack.NumEncoding

/-!
# Crypto Specifications & Concrete Verifier Models (Zero Axioms — Wave 24)

This module collects the concrete Lean specifications and linking theorems
for Rúnar's cryptographic primitives (`hash160`, `hash256`, BabyBear/Ext4,
WOTS+, Rabin, SLH-DSA, P-256/P-384 negation).

## Wave 24 Axiom Retirement (36 → 0 axioms in this module)

Originally (Tier 5.1, 2026-05), `Crypto.ec*`, `Crypto.p256*`, `Crypto.p384*`,
`Crypto.verifyWOTS`, `Crypto.verifySLHDSA_*`, and `Crypto.verifyRabinSig` were
bare `axiom` declarations without bodies, so this file carried 36 companion
axioms (20 unconditional EC group-law axioms, 5 key-derivation symbols, and 11
EUF-CMA companions) to rule out trivial "specialize-to-true" interpretations.

Every one of those primitives has since been replaced by a **concrete executable
`def`** (Waves 4c–4e, 16, 22) validated against **1,408 external KAT vectors**
(`tests/CryptoSpecKat.lean`), and **zero** compiler or soundness theorems in
`RunarVerification/` or `tests/` depended on any of the 36 axioms. Worse, the
20 unconditional EC group-law axioms (e.g. `ecPointX_makePoint` for arbitrary
`x : Int`, `ecAdd_zero` / `ecMul_one` for arbitrary `p : ByteArray`) became
**provably inconsistent (`False` derivable)** once the underlying EC primitives
became concrete `def`s (e.g. `x = -1` or `p = ByteArray.empty`).

Wave 24 retires all 36 obsolete/inconsistent axioms from this module, leaving
**0 axioms** here and **2 axioms** across the entire repository (`authBackend`
and `preimageBackend` in `ANF/Eval/Defs.lean`).
-/

namespace RunarVerification.Crypto.Spec

open RunarVerification.ANF.Eval

/-! ## 1. Hash linking theorems

`Crypto.hash160` and `Crypto.hash256` are concrete `def`s in
`ANF/Eval.lean` (Tier 5.3, 2026-05-10):

```
def hash160 (b : ByteArray) : ByteArray := ripemd160 (sha256 b)
def hash256 (b : ByteArray) : ByteArray := sha256  (sha256 b)
```

so the consensus identities are now provable by `rfl`. The two
named lemmas are retained here for one-stop discovery; they contribute
no axiom to the TCB.
-/

/-- `OP_HASH160` consensus definition: RIPEMD-160 ∘ SHA-256.
Provable by `rfl` because `Crypto.hash160` unfolds to
`Crypto.ripemd160 (Crypto.sha256 b)`. -/
theorem hash160_eq_ripemd160_sha256 (b : ByteArray) :
    Crypto.hash160 b = Crypto.ripemd160 (Crypto.sha256 b) := rfl

/-- `OP_HASH256` consensus definition: SHA-256 ∘ SHA-256.
Provable by `rfl` because `Crypto.hash256` unfolds to
`Crypto.sha256 (Crypto.sha256 b)`. -/
theorem hash256_eq_double_sha256 (b : ByteArray) :
    Crypto.hash256 b = Crypto.sha256 (Crypto.sha256 b) := rfl

/-! ## 2. NIST P-256 / P-384 concrete negation helpers (FIPS 186-4)

(Wave 24 retired the 10 unconditional secp256k1 group-law axioms formerly in §2,
the 10 unconditional NIST P-256 / P-384 group-law axioms formerly in §2.5, the 5
key-derivation symbols formerly in §3, and the 11 EUF-CMA companions formerly in
§4 — 36 axioms total. All underlying primitives are concrete executable `def`s
validated against 1,408 external KATs in `tests/CryptoSpecKat.lean`, and zero
theorems depended on any of those 36 axioms.)

Negation is implemented concretely below as `(x, y) → (x, p − y mod p)`
over the uncompressed 64-byte (P-256) / 96-byte (P-384) coordinate
encoding used by `Stack.P256P384`: the input is `x_be ‖ y_be` with each
coordinate a fixed-width big-endian unsigned integer (32 bytes for
P-256, 48 bytes for P-384).
-/

/-- P-256 field prime (FIPS 186-5 §D.1.2.3 / FIPS 186-4 §D.1.2.3):
`p = 2^256 − 2^224 + 2^192 + 2^96 − 1`. -/
def p256FieldP : Int :=
  0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff

/-- P-384 field prime (FIPS 186-5 §D.1.2.4 / FIPS 186-4 §D.1.2.4):
`p = 2^384 − 2^128 − 2^96 + 2^32 − 1`. -/
def p384FieldP : Int :=
  0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff

/-- Decode `n` big-endian bytes of `b` starting at offset `start` as a
non-negative `Int`. Out-of-bounds bytes read as zero (total function). -/
def bytesToIntBE (b : ByteArray) (start n : Nat) : Int := Id.run do
  let mut acc : Int := 0
  for i in [0:n] do
    let idx := start + i
    let byte : Nat := if idx < b.size then (b.get! idx).toNat else 0
    acc := acc * 256 + Int.ofNat byte
  pure acc

/-- Encode a non-negative `Int` as `n` big-endian bytes (low-order byte
last; negative inputs wrap mod 256 per byte, matching the canonical
two's-complement big-endian truncation). Mirrors
`Stack.P256P384.bigintToBytes`. -/
def intToBytesBE (v : Int) (n : Nat) : ByteArray := Id.run do
  let mut bytes : Array UInt8 := Array.replicate n 0
  let mut x : Int := v
  let mut i : Nat := n
  while i > 0 do
    i := i - 1
    let lo : Nat := (x % 256).toNat
    bytes := bytes.set! i (UInt8.ofNat lo)
    x := x / 256
  pure (ByteArray.mk bytes)

/-- Concrete point negation `(x, y) → (x, (p − y) mod p)` over the
uncompressed `x_be ‖ y_be` encoding with `coordBytes`-wide coordinates. -/
def pXNegateImpl (coordBytes : Nat) (fieldP : Int) (b : ByteArray) : ByteArray :=
  let x := bytesToIntBE b 0 coordBytes
  let y := bytesToIntBE b coordBytes coordBytes
  let yNeg := ((fieldP - y) % fieldP + fieldP) % fieldP
  intToBytesBE x coordBytes ++ intToBytesBE yNeg coordBytes

/-- P-256 negation: `(x, y) → (x, (p256FieldP − y) mod p256FieldP)` over
the 64-byte uncompressed encoding (`x[32] ‖ y[32]`, big-endian unsigned,
no prefix byte). -/
def p256Negate (b : ByteArray) : ByteArray :=
  pXNegateImpl 32 p256FieldP b

/-- P-384 negation: `(x, y) → (x, (p384FieldP − y) mod p384FieldP)` over
the 96-byte uncompressed encoding (`x[48] ‖ y[48]`, big-endian unsigned,
no prefix byte). -/
def p384Negate (b : ByteArray) : ByteArray :=
  pXNegateImpl 48 p384FieldP b

/-! ## 6. Merkle root — concrete tree-fold spec (Phase B7)

The codegen module `RunarVerification.Stack.Merkle` emits a Bitcoin Script
fragment that *verifies a Merkle-path opening*: given a `leaf`, a `proof`
(a `depth*32`-byte ByteArray of sibling hashes), and an `index` selecting
the leaf's position, it climbs the tree computing the implied root.

Two related spec functions live here:

* `merkleRootD h d leaves` — the tree-fold spec.  Given a hash function
  `h` and `2^d` leaves, recursively pair-and-hash the leaves up `d`
  levels and return the resulting 32-byte root.  This is what the
  on-chain root *should equal* if the prover constructed `proof` against
  a tree built from `leaves`.

* `merkleVerifyPath h d leaf proof index` — the path-verifier spec.
  Iterates `d` levels: extract the next 32-byte sibling from `proof`,
  read the direction bit `(index >> i) & 1`, concatenate sibling and
  running hash in the right order, and hash via `h`.  This is the
  *operational* spec that mirrors the Stack-IR fragment one level at a
  time, and is the natural target for the runOps equivalence theorem in
  `Stack/Merkle.lean`.

Both functions are concrete recursive `def`s and contribute zero axioms
to the TCB.  Linking them — i.e. that `merkleVerifyPath` returns
`merkleRootD` when `proof` is the canonical opening of `leaf` at
position `index` — is a separate theorem that requires choosing
`leaves` consistent with `(leaf, proof, index)`; it is left as a future
refinement.
-/

/-- Pair up consecutive elements and hash each pair via `h`.  Trailing
odd elements (length-1 / empty inputs) are returned unchanged, matching
the "duplicate-last-leaf" convention used at the tree-builder boundary
when `leaves.length` is not a power of two. -/
def pairUp (h : ByteArray → ByteArray) : List ByteArray → List ByteArray
  | a :: b :: rest => h (a ++ b) :: pairUp h rest
  | xs => xs

/-- Tree-fold Merkle root, depth-indexed.

* `d = 0`: the input must be a single leaf; return it (or `ByteArray.empty`
  for malformed empty inputs — this matches the Bitcoin Script behaviour
  where an empty stack produces an error rather than a fixed sentinel).
* `d + 1`: pair-and-hash one level, recurse with depth `d`.

`merkleRootD h d leaves` is the concrete tree-fold over `leaves`; for
well-formed inputs (`leaves.length = 2 ^ d`) it returns the canonical
32-byte Merkle root. -/
def merkleRootD (h : ByteArray → ByteArray) : Nat → List ByteArray → ByteArray
  | 0,      leaves => leaves.headD ByteArray.empty
  | d + 1,  leaves => merkleRootD h d (pairUp h leaves)

/-- Reduction lemma for `merkleRootD`'s base case. -/
theorem merkleRootD_zero (h : ByteArray → ByteArray) (leaves : List ByteArray) :
    merkleRootD h 0 leaves = leaves.headD ByteArray.empty := rfl

/-- Reduction lemma for `merkleRootD`'s successor case. -/
theorem merkleRootD_succ (h : ByteArray → ByteArray)
    (d : Nat) (leaves : List ByteArray) :
    merkleRootD h (d + 1) leaves = merkleRootD h d (pairUp h leaves) := rfl

/-- One level of the Merkle path verifier.  Given the running
`current` hash, the remaining `proof` bytes, and the `index`, extract
the next 32-byte sibling, compute the direction bit, concatenate and
hash via `h`, returning the new `current` and the rest of the proof. -/
def merkleVerifyStep (h : ByteArray → ByteArray)
    (current : ByteArray) (proof : ByteArray) (index : Int) (level : Nat) :
    ByteArray × ByteArray :=
  let sibling := proof.extract 0 32
  let rest    := proof.extract 32 proof.size
  -- Direction bit: (index >> level) & 1.  We compute the shifted
  -- magnitude on the natAbs to mirror the on-chain `OP_RSHIFT` /
  -- `OP_MOD` sequence; negative indices are not produced by the
  -- compiler and the bit-extraction would diverge from Bitcoin Script
  -- semantics in that regime.
  let shifted : Nat := index.natAbs / (2 ^ level)
  let dir     : Nat := shifted % 2
  let combined : ByteArray :=
    if dir = 0 then current ++ sibling
              else sibling ++ current
  (h combined, rest)

/-- Path-verifier Merkle root spec.  Climbs `d` levels from the leaf
starting at `startLevel`, using `proof` as the source of sibling
hashes (32 bytes per level) and `index` as the source of direction
bits.  `startLevel` lets `merkleVerifyPath h leaf proof index 0 d`
denote the full climb from level 0 up to (excluding) level `d`. -/
def merkleVerifyPathFrom (h : ByteArray → ByteArray)
    (leaf : ByteArray) (proof : ByteArray) (index : Int)
    (startLevel : Nat) : Nat → ByteArray
  | 0     => leaf
  | d + 1 =>
      let (current', proof') := merkleVerifyStep h leaf proof index startLevel
      merkleVerifyPathFrom h current' proof' index (startLevel + 1) d

/-- Top-level entry: climb the full `d`-level path starting from level 0. -/
def merkleVerifyPath (h : ByteArray → ByteArray)
    (leaf : ByteArray) (proof : ByteArray) (index : Int) (d : Nat) : ByteArray :=
  merkleVerifyPathFrom h leaf proof index 0 d

/-- Base-case reduction: zero levels return the leaf unchanged. -/
theorem merkleVerifyPathFrom_zero (h : ByteArray → ByteArray)
    (leaf proof : ByteArray) (index : Int) (startLevel : Nat) :
    merkleVerifyPathFrom h leaf proof index startLevel 0 = leaf := rfl

/-- Base-case reduction for the top-level entry. -/
theorem merkleVerifyPath_zero (h : ByteArray → ByteArray)
    (leaf proof : ByteArray) (index : Int) :
    merkleVerifyPath h leaf proof index 0 = leaf := rfl

/-! ## 7. secp256k1 EC emit / runOps codegen-to-spec axioms (Phase B4)

Each axiom below links one of the 10 `Stack.Ec.emitEc*` op-list
builders to the abstract spec primitive in `ANF.Eval.Crypto`. The
shape mirrors the plan template:

```text
runOps Stack.Ec.emitEcAdd stkSt =
  .ok { stkSt with stack := .vBytes (Crypto.ecAdd p1 p2) :: rest }
```

These are **codegen-soundness axioms**, not group-law axioms — they
are pure compiler-correctness assumptions:

* The TS reference codegen in
  `packages/runar-compiler/src/passes/ec-codegen.ts` implements the
  same secp256k1 EC primitives this Lean module ports.
* The 7 cross-compiler conformance gate
  (`conformance/runner/runner.ts`) enforces byte-identical emitted
  Bitcoin Script for these emit families across all 7 tiers
  (TS, Go, Rust, Python, Zig, Ruby, Java) on every fixture without an
  opt-out allowlist.
* Each axiom shape mirrors the same `runOps stkSt = .ok stkSt'`
  pattern used for the SHA-256, BLAKE3 and WOTS+/SLH-DSA codegen
  families elsewhere in `Stack/`.

Proving these by direct opcode-by-opcode reduction is impractical:
`emitEcMul` alone unfolds into a 257-iteration MSB-first double-and-add
loop whose body is a 6-IF-deep Jacobian mixed-addition formula
(~500 ops per iteration; 50k+ ops total before peephole). The proof
obligation would dwarf the rest of the verification corpus. We accept
the codegen-to-spec link as 10 narrow axioms in this section, each
citing the corresponding TS reference function.

### Stack convention

`Stack.Eval.StackState.stack` is a `List Value` with **head = top**.
The emit functions expect inputs in TS-reference order — the
deepest input is the *leftmost* arg of the spec function. E.g. for
`emitEcAdd` the TS tracker is initialised with
`[some "_pa", some "_pb"]` (bottom→top), so on `StackState.stack`
the top is `_pb`, i.e. the pattern is `vBytes pb :: vBytes pa :: rest`
and the output is `vBytes (Crypto.ecAdd pa pb) :: rest`.

### TCB impact

This section carries **2** axioms (one per still-axiomatized emit builder):

* `emitEcMul_runOps_eq`
* `emitEcMulGen_runOps_eq`

**Discharged** (moved to theorems in `Stack/AgreesEC.lean`, no longer axioms):

* `emitEcModReduce_runOps_eq` — `Stack.AgreesEC.emitEcModReduce_runOps_eq`
  (added `m ≠ 0`).
* `emitEcEncodeCompressed_runOps_eq` —
  `Stack.AgreesEC.emitEcEncodeCompressed_runOps_eq` (added split-range + canonical
  -encoding wf hypotheses).
* `emitEcPointX_runOps_eq` — `Stack.AgreesEC.emitEcPointX_runOps_eq`
  (split-range `32 ≤ p.size` + canonical-decode bridge `hDec`).
* `emitEcPointY_runOps_eq` — `Stack.AgreesEC.emitEcPointY_runOps_eq`
  (split-range `64 ≤ p.size` + canonical-decode bridge `hDec`).
* `emitEcMakePoint_runOps_eq` — `Stack.AgreesEC.emitEcMakePoint_runOps_eq`
  (two `num2binEncode? · 33` hypotheses + size guards + the BE-encoding bridges
  `hBeX`/`hBeY`).
* `emitEcOnCurve_runOps_eq` — `Stack.AgreesEC.emitEcOnCurve_runOps_eq`
  (split-range `64 ≤ pt.size` + the two canonical-decode bridges `hDecX`/`hDecY`).
  The whole-program discharge: op-list-equals-determined-concatenation
  (`emitEcOnCurve_ops`, folding the codegen `findDepth`s via the wave-77 bridge) +
  runtime threading through the tail-general `TrackerSim` per-field-helper composed
  sims off the `decomposePoint_runOps` base.
* `emitEcNegate_runOps_eq` — `Stack.AgreesEC.emitEcNegate_runOps_eq`
  (the SAME `decomposePoint` decode bridges `hDecX`/`hDecY` + `64 ≤ pt.size`, PLUS the
  two `composePoint` `num2binEncode? · 33` + size + BE-encode bridges `hBeX`/`hBeNegY`
  the build-back needs, at the coordinates `pointX pt` / `fieldSub FIELD_P (pointY pt)`).
  The whole-program discharge (Part 14): op-list-equals-determined-concatenation
  (`emitEcNegate_ops`, the `decomposePoint` → `pushFieldP` → `fieldSub` → `composePoint`
  chain) + runtime threading `decomposePoint_runOps_neg` → `fieldSub_runOps_sim` →
  `composePoint_runOps_sim`, reduced to `Crypto.Secp256k1.ecNegate` via the spec bridge
  `ecNegate_eq_makePoint` (`fieldSub p y ≡ fieldSub 0 y` under the canonical `fieldMod`
  `intToBE32` applies).
* `emitEcAdd_runOps_eq` — `Stack.AgreesEC.emitEcAdd_runOps_eq` (Part 18 + Part 19).  The
  whole-program discharge: op-list-equals-determined-concatenation (`emitEcAdd_ops` =
  `ecaDp2.ops ++ affineAddInc ++ composeRxRyInc`) + runtime threading the two `decomposePoint`
  bases (`ecaDp2_runOps`) → the 24-step affineAdd field chain (`affineAddInc_runOps`, via the
  depth-general `fieldBinop_runOps_simT` / `fieldSqr_runOps_simT` sims + the proven
  `fieldInv_runOps_sim` at the modular-inverse step) → `composePoint_runOps_sim`, reduced to
  `Crypto.Secp256k1.ecAdd`'s non-degenerate branch via `aaRx_aaRy_eq_affineAdd`.  Carries the
  four `decomposePoint` decode bridges + the two `composePoint` encode/BE bridges + the two
  non-sentinel guards + the non-degenerate case split `fieldMod (pointX pa) ≠ fieldMod (pointX pb)`.

**Still axiomatized** — `emitEcMul_runOps_eq` / `emitEcMulGen_runOps_eq` remain axioms.
`emitEcMul`/`emitEcMulGen` need the 257-iteration Jacobian double-and-add loop sim (out of
scope for the EC straight-line ops).  See `Stack/AgreesEC.lean` Part 18-19.
-/

open RunarVerification.Stack
open RunarVerification.Stack.Eval (StackState runOps)
open RunarVerification.ANF.Eval (Value)

/- `Stack.Ec.emitEcAdd`: stack in `[pa, pb]` (pb on TOS) → `[ecAdd pa pb]`.
**DISCHARGED** (no longer an axiom): proved as a theorem in `Stack/AgreesEC.lean` as
`RunarVerification.Stack.AgreesEC.emitEcAdd_runOps_eq` (Part 18 + Part 19).  The codegen
op-list is `expectedEcAdd = ecaDp2.ops ++ affineAddInc ++ composeRxRyInc`; the discharge
(a) proves the op-list equals that determined concatenation (`emitEcAdd_ops`), then (b) threads
the runtime through the two `decomposePoint` bases (`ecaDp2_runOps`), the 24-step affineAdd field
chain (`affineAddInc_runOps`, via the depth-general `fieldBinop_runOps_simT` /
`fieldSqr_runOps_simT` sims + the proven `fieldInv_runOps_sim` at the `_s_den` site), and the
`composePoint_runOps_sim` build-back, reduced to `Crypto.Secp256k1.ecAdd`'s non-degenerate branch
via `aaRx_aaRy_eq_affineAdd`.  Carries INPUT-side wf hypotheses the bare axiom lacked: both points
64-byte + the four `decomposePoint` decode bridges, the two `composePoint` `num2binEncode? · 33` +
BE bridges at the result coords, the two non-sentinel guards, and the non-degenerate case split
`fieldMod (pointX pa) ≠ fieldMod (pointX pb)` (the `pxm ≠ qxm` branch; the `P = ±Q` / doubling case
routes through `Crypto.Secp256k1.affineDouble`, a separate codegen path NOT exercised by
`emitEcAdd`'s straight-line affine-add).  `#print axioms` confirms: `propext` / `Classical.choice`
/ `Quot.sound` + the inherited backend opaques only — no `sorryAx`, no `Lean.ofReduceBool`, no new
axiom.  Mirrors `emitEcAdd` in `ec-codegen.ts:583-591`. -/

/- `Stack.Ec.emitEcMul` and `Stack.Ec.emitEcMulGen`: **DISCHARGED (Wave 4e-1)** —
both codegen-to-spec axioms (`emitEcMul_runOps_eq`, `emitEcMulGen_runOps_eq`) are
retired and replaced by zero-axiom, kernel-checked theorems in
`RunarVerification/Stack/CompSim/EcProof.lean` (`CompSim.EcProof.emitEcMul_runOps_eq`
and `CompSim.EcProof.emitEcMulGen_runOps_eq`). -/

/- `Stack.Ec.emitEcNegate`: `(x, y) → (x, p - y)`.  **DISCHARGED** (no longer an
axiom): proved as a theorem in `Stack/AgreesEC.lean` as
`RunarVerification.Stack.AgreesEC.emitEcNegate_runOps_eq`.  The codegen op-list is
`t.ops.toList` after the `decomposePoint "_nx" "_ny"` → `pushFieldP "_fp"` →
`fieldSub "_fp" "_ny" "_neg_y"` → `composePoint "_nx" "_neg_y" "_result"` Tracker
chain; the discharge threads `decomposePoint_runOps_neg` → `fieldSub_runOps_sim` →
`composePoint_runOps_sim` and reduces to `Crypto.Secp256k1.ecNegate` via
`ecNegate_eq_makePoint`.  Carries the `decomposePoint` decode bridges + the
`composePoint` encode/BE bridges as INPUT-side wf hypotheses. -/

/- `Stack.Ec.emitEcOnCurve`: check `y² ≡ x³ + 7 mod p`. Output is a
bool (the Stack VM models the boolean as `OP_EQUAL`'s `vBool` result).

**DISCHARGED** (no longer an axiom): proved as a theorem in
`Stack/AgreesEC.lean` as `RunarVerification.Stack.AgreesEC.emitEcOnCurve_runOps_eq`.
The codegen op-list is `t.ops.toList` after the 10-step `decomposePoint` →
`fieldSqr`/`fieldSqr`/`fieldMul`/`fieldAdd` → `OP_EQUAL` Tracker chain; the discharge
(a) proves the op-list equals a determined concatenation (`emitEcOnCurve_ops`, folding
the codegen `findDepth`s via the wave-77 bridge), then (b) threads the runtime through
the tail-general `TrackerSim` per-field-helper composed sims (`fieldSqr_runOps_sim`,
`fieldSqrX_runOps_sim`, `fieldMul_runOps_sim`, `fieldAdd_runOps_sim`) off the
`decomposePoint_runOps` base, reducing to `Crypto.Secp256k1.ecOnCurve`'s closed form.
It carries the SAME INPUT-side wf hypotheses the discharged `emitEcPointX/Y_runOps_eq`
carry (`64 ≤ pt.size` + the two canonical-decode bridges `hDecX`/`hDecY`), which the
bare axiom lacked.  `#print axioms` confirms: `propext` / `Classical.choice` /
`Quot.sound` + the inherited backend opaques only — no `sorryAx`, no `Lean.ofReduceBool`,
no new axiom.  Mirrors `emitEcOnCurve` in `ec-codegen.ts:687-703`. -/

/- `Stack.Ec.emitEcModReduce`: `((value % mod) + mod) % mod`.
Stack `[value, mod]` (mod on TOS) → `[result]`. Mirrors
`emitEcModReduce` in `ec-codegen.ts:705-715`.

**DISCHARGED** (no longer an axiom): proved as a theorem in
`Stack/AgreesEC.lean` as `RunarVerification.Stack.AgreesEC.emitEcModReduce_runOps_eq`,
off the wave-71 `ecModReduce_step_transport`.  The axiom was FALSE at `m = 0`
(Stack `OP_MOD` errors with `divByZero`; the spec returns `0`), so the discharged
theorem carries the honest extra hypothesis `m ≠ 0` (harmless: the axiom had no
consumers). -/

/- `Stack.Ec.emitEcEncodeCompressed`: 64-byte point → 33-byte
compressed pubkey. Mirrors `emitEcEncodeCompressed` in
`ec-codegen.ts:717-738`.

**DISCHARGED** (no longer an axiom): proved as a theorem in
`Stack/AgreesEC.lean` as
`RunarVerification.Stack.AgreesEC.emitEcEncodeCompressed_runOps_eq` by an honest
14-op step-chain (`ec_encode_op_transport`) lifted to the spec under input-level
canonical-encoding well-formedness (`hX` round-trips the x-half; `hPar` ties the
last y-byte parity to `pointY p % 2`) plus the two `OP_SPLIT` range guards
(`32 ≤ p.size`, `1 ≤ (p.extract 32 p.size).size`).  The bare axiom carried none
of these and was therefore not dischargeable verbatim. -/

/- `Stack.Ec.emitEcMakePoint`: `(x : Int, y : Int) → Point`. Stack
`[x, y]` (y on TOS) → `[point_bytes]`. Mirrors `emitEcMakePoint` in
`ec-codegen.ts:740-760`.

**DISCHARGED** (no longer an axiom): proved as a theorem in
`Stack/AgreesEC.lean` as
`RunarVerification.Stack.AgreesEC.emitEcMakePoint_runOps_eq` by an honest op-by-op
step-chain composing the wave-74 `reverse32_ops_transport` on each coordinate
half, under input-level well-formedness: both coordinates `OP_NUM2BIN`-encode at
width 33 (`num2binEncode? x 33 = some encX`, idem y), the encodings are ≥32 bytes,
and each byte-reversed low-32 half equals the spec's big-endian `intToBE32`
(`hBeX`/`hBeY`). The bare axiom carried none of these and was therefore not
dischargeable verbatim. -/

/- `Stack.Ec.emitEcPointX`: extract x-coordinate (Int) from Point.
Mirrors `emitEcPointX` in `ec-codegen.ts:762-770`.

**DISCHARGED** (no longer an axiom): proved as a theorem in
`Stack/AgreesEC.lean` as
`RunarVerification.Stack.AgreesEC.emitEcPointX_runOps_eq` (compose
`reverse32_ops_transport` on the 32-byte x-half + `OP_BIN2NUM`), under the
split-range guard `32 ≤ p.size` plus the canonical-decode bridge `hDec`
(the byte-reversed x-half decodes to `ecPointX p`). -/

/- `Stack.Ec.emitEcPointY`: extract y-coordinate (Int) from Point.
Mirrors `emitEcPointY` in `ec-codegen.ts:772-781`.

**DISCHARGED** (no longer an axiom): proved as a theorem in
`Stack/AgreesEC.lean` as
`RunarVerification.Stack.AgreesEC.emitEcPointY_runOps_eq` (compose
`reverse32_ops_transport` on the 32-byte y-half + `OP_BIN2NUM`), under the
split-range guard `64 ≤ p.size` plus the canonical-decode bridge `hDec`
(the byte-reversed y-half decodes to `ecPointY p`). -/

/-! ## 8. BabyBear prime field + degree-4 extension specifications
   (Phase B6, 2026-05-16)

BabyBear (`p = 2^31 - 2^27 + 1 = 2013265921`) is a small prime field
used by the SP1 / Plonky3 STARK stack. Per project policy (CLAUDE.md
"EVM/STARK proof-system primitives are Go-only by project policy"),
BabyBear codegen ships in the **Go tier only** and is not a
conformance target for the other six tiers. The Lean specs below
still advance the verification: they give the bare
`Crypto.bbFieldAdd / Sub / Mul / Inv` axioms (declared in
`ANF/Eval.lean` as unconstrained `Int → Int → Int` / `Int → Int`) a
concrete mathematical meaning, so that future codegen-equivalence
proofs in `Stack/BabyBear.lean` (`runOps_emitBBFieldMul_eq` etc.)
can target a stable spec rather than a bare axiom symbol.

### Why concrete `def`s instead of axioms (for the spec layer)

The BabyBear modulus is small enough that the spec functions are
trivially computable in Lean (`Int.emod` and `Int.gcd` are
implemented in the kernel). Concrete `def`s give us:

* **`rfl`/`decide`-friendly reasoning** for small ground-case
  evaluations.
* **Zero axiom cost** for the spec layer itself.
* A **single source of truth** that downstream `_correct` axioms
  reference — there is no opportunity for the spec and the axiom to
  drift.

### Field model

We represent field elements as `Int` (not `Fin BabyBearPrime`) for
two reasons:

1. `ANF/Eval.lean` exposes `bbFieldAdd / Sub / Mul / Inv` as
   `Int → Int → Int` (and `Int → Int`), matching the runtime
   integer representation used throughout the ANF evaluator. A
   `Fin` model would require explicit coercions at every call
   site.
2. The codegen-equivalence theorems compare scripts whose values
   live in Bitcoin Script's `bigint` arena (also `Int`-shaped, with
   bounded width). Keeping the spec in `Int` matches the codegen
   layer one-for-one.

The spec functions explicitly reduce by `% BabyBearPrime` so they
return canonical representatives in `[0, p-1]`.
-/

/-- BabyBear field prime: `p = 2^31 - 2^27 + 1 = 2013265921`. -/
def BabyBearPrime : Int := 2013265921

/-- Quadratic non-residue used by the degree-4 extension `F[X]/(X^4 - W)`.
For BabyBear, `W = 11` (matches `Stack/BabyBear.lean` and the TS /
Go reference codegen). -/
def BabyBearExt4W : Int := 11

/-! ### 8.1. Base-field spec functions

These are the canonical mathematical operations on `F_p` for
`p = BabyBearPrime`. They mirror the formulas that the codegen in
`Stack/BabyBear.lean` (and `compilers/go/codegen/babybear.go`)
compiles to Bitcoin Script.
-/

/-- Canonical reduction modulo `BabyBearPrime`. Mirrors the TS
`fieldMod` helper (`babybear-codegen.ts:136-147`): `(a % p + p) % p`
returns the canonical non-negative representative in `[0, p-1]`
even for negative `a`. -/
def bbMod (a : Int) : Int := ((a % BabyBearPrime) + BabyBearPrime) % BabyBearPrime

/-- `bbAdd a b = (a + b) mod p`. -/
def bbAdd (a b : Int) : Int := bbMod (a + b)

/-- `bbSub a b = (a - b) mod p`. -/
def bbSub (a b : Int) : Int := bbMod (a - b)

/-- `bbMul a b = (a * b) mod p`. -/
def bbMul (a b : Int) : Int := bbMod (a * b)

/-- `bbSqr a = (a * a) mod p`. Mirrors `Stack/BabyBear.lean#fieldSqr`. -/
def bbSqr (a : Int) : Int := bbMul a a

/-- `bbNeg a = (-a) mod p = (p - a mod p) mod p`. Useful as the
abstract spec for the `0 - x` patterns that appear in ext4 inverse
component 1 and 3 codegen. -/
def bbNeg (a : Int) : Int := bbMod (BabyBearPrime - bbMod a)

/-- Multiplication by a constant. Mirrors `Stack/BabyBear.lean#fieldMulConst`
(no `OP_2MUL` special-casing for `c = 2`). -/
def bbMulConst (a c : Int) : Int := bbMod (a * c)

/-- `bbPow a k` — modular exponentiation by a non-negative integer
exponent. Used by the spec for the Fermat-little-theorem inverse
and for any future static-exponent shortcuts. We define it
recursively on `Nat` to keep termination obvious. -/
def bbPowNat (a : Int) : Nat → Int
  | 0      => 1
  | n + 1  => bbMul a (bbPowNat a n)

/-- `bbInv a = a^(p - 2) mod p`. Defined as the closed-form Fermat-
little-theorem expression. Note that `bbInv 0 = 0^(p-2) = 0`, which
matches the codegen behaviour: `Stack/BabyBear.lean#fieldInv` does
not special-case zero, and the resulting script likewise produces
`0` for the zero input. Callers that require a true inverse must
ensure the operand is non-zero. -/
def bbInv (a : Int) : Int := bbPowNat (bbMod a) (BabyBearPrime - 2).toNat

/-! ### 8.2. Degree-4 extension spec functions `F[X]/(X^4 - W)`

We represent extension elements as 4-tuples `(c0, c1, c2, c3)`
encoding `c0 + c1*X + c2*X^2 + c3*X^3`. The multiplication and
inverse formulas mirror `Stack/BabyBear.lean#emitBBExt4Mul0..3` and
`emitBBExt4Inv0..3` one-for-one. Each per-component spec function
is named `bbExt4Mul0 / 1 / 2 / 3` and `bbExt4Inv0 / 1 / 2 / 3` and
takes the eight (resp. four) input field elements as separate
`Int` arguments.

These specs are pure `def`s — there is no bare axiom companion in
`ANF/Eval.lean` for ext4 ops, because the ANF level represents an
ext4 multiplication as a sequence of 4 component-level builtin
calls each of which already has a base-field axiom. The codegen
in `Stack/BabyBear.lean` matches this structure.
-/

/-- `r0 = a0*b0 + W*(a1*b3 + a2*b2 + a3*b1)`. Mirrors
`Stack/BabyBear.lean#emitBBExt4Mul0`. -/
def bbExt4Mul0 (a0 a1 a2 a3 b0 b1 b2 b3 : Int) : Int :=
  let t0 := bbMul a0 b0
  let t1 := bbMul a1 b3
  let t2 := bbMul a2 b2
  let t3 := bbMul a3 b1
  let cross := bbAdd (bbAdd t1 t2) t3
  let wcross := bbMulConst cross BabyBearExt4W
  bbAdd t0 wcross

/-- `r1 = a0*b1 + a1*b0 + W*(a2*b3 + a3*b2)`. Mirrors
`Stack/BabyBear.lean#emitBBExt4Mul1`. -/
def bbExt4Mul1 (a0 a1 a2 a3 b0 b1 b2 b3 : Int) : Int :=
  let t0 := bbMul a0 b1
  let t1 := bbMul a1 b0
  let direct := bbAdd t0 t1
  let t2 := bbMul a2 b3
  let t3 := bbMul a3 b2
  let cross := bbAdd t2 t3
  let wcross := bbMulConst cross BabyBearExt4W
  bbAdd direct wcross

/-- `r2 = a0*b2 + a1*b1 + a2*b0 + W*(a3*b3)`. Mirrors
`Stack/BabyBear.lean#emitBBExt4Mul2`. -/
def bbExt4Mul2 (a0 a1 a2 a3 b0 b1 b2 b3 : Int) : Int :=
  let t0 := bbMul a0 b2
  let t1 := bbMul a1 b1
  let sum01 := bbAdd t0 t1
  let t2 := bbMul a2 b0
  let direct := bbAdd sum01 t2
  let t3 := bbMul a3 b3
  let wcross := bbMulConst t3 BabyBearExt4W
  bbAdd direct wcross

/-- `r3 = a0*b3 + a1*b2 + a2*b1 + a3*b0`. Mirrors
`Stack/BabyBear.lean#emitBBExt4Mul3`. -/
def bbExt4Mul3 (a0 a1 a2 a3 b0 b1 b2 b3 : Int) : Int :=
  let t0 := bbMul a0 b3
  let t1 := bbMul a1 b2
  let sum01 := bbAdd t0 t1
  let t2 := bbMul a2 b1
  let sum012 := bbAdd sum01 t2
  let t3 := bbMul a3 b0
  bbAdd sum012 t3

/-- Shared "norm0" intermediate for ext4 inverse:
`norm0 = a0² + W*a2² - 2*W*a1*a3`. -/
def bbExt4Norm0 (a0 a1 a2 a3 : Int) : Int :=
  let a0sq := bbSqr a0
  let a2sq := bbSqr a2
  let wa2sq := bbMulConst a2sq BabyBearExt4W
  let n0a := bbAdd a0sq wa2sq
  let a1a3 := bbMul a1 a3
  let twoW := bbMod (BabyBearExt4W * 2)
  let twoWa1a3 := bbMulConst a1a3 twoW
  bbSub n0a twoWa1a3

/-- Shared "norm1" intermediate for ext4 inverse:
`norm1 = 2*a0*a2 - a1² - W*a3²`. -/
def bbExt4Norm1 (a0 a1 a2 a3 : Int) : Int :=
  let a0a2 := bbMul a0 a2
  let twoA0a2 := bbMulConst a0a2 2
  let a1sq := bbSqr a1
  let n1a := bbSub twoA0a2 a1sq
  let a3sq := bbSqr a3
  let wa3sq := bbMulConst a3sq BabyBearExt4W
  bbSub n1a wa3sq

/-- Determinant of the "even/odd" decomposition used by the ext4
inverse: `det = norm0² - W * norm1²`. -/
def bbExt4Det (a0 a1 a2 a3 : Int) : Int :=
  let n0 := bbExt4Norm0 a0 a1 a2 a3
  let n1 := bbExt4Norm1 a0 a1 a2 a3
  let n0sq := bbSqr n0
  let n1sq := bbSqr n1
  let wn1sq := bbMulConst n1sq BabyBearExt4W
  bbSub n0sq wn1sq

/-- Shared scalar for the ext4 inverse: `scalar = inv(det)`. -/
def bbExt4Scalar (a0 a1 a2 a3 : Int) : Int :=
  bbInv (bbExt4Det a0 a1 a2 a3)

/-- `inv_n0 = norm0 * scalar`. -/
def bbExt4InvN0 (a0 a1 a2 a3 : Int) : Int :=
  bbMul (bbExt4Norm0 a0 a1 a2 a3) (bbExt4Scalar a0 a1 a2 a3)

/-- `inv_n1 = -norm1 * scalar = ((p - norm1 mod p) mod p) * scalar`. -/
def bbExt4InvN1 (a0 a1 a2 a3 : Int) : Int :=
  bbMul (bbNeg (bbExt4Norm1 a0 a1 a2 a3)) (bbExt4Scalar a0 a1 a2 a3)

/-- Component 0 of the ext4 inverse:
`r0 = a0*inv_n0 + W*a2*inv_n1`. Mirrors
`Stack/BabyBear.lean#emitBBExt4Inv0`. -/
def bbExt4Inv0 (a0 a1 a2 a3 : Int) : Int :=
  let inv_n0 := bbExt4InvN0 a0 a1 a2 a3
  let inv_n1 := bbExt4InvN1 a0 a1 a2 a3
  let p0 := bbMul a0 inv_n0
  let p1 := bbMul a2 inv_n1
  let wp1 := bbMulConst p1 BabyBearExt4W
  bbAdd p0 wp1

/-- Component 1 of the ext4 inverse:
`r1 = -(a1*inv_n0 + W*a3*inv_n1)`. Mirrors
`Stack/BabyBear.lean#emitBBExt4Inv1`. -/
def bbExt4Inv1 (a0 a1 a2 a3 : Int) : Int :=
  let inv_n0 := bbExt4InvN0 a0 a1 a2 a3
  let inv_n1 := bbExt4InvN1 a0 a1 a2 a3
  let p0 := bbMul a1 inv_n0
  let p1 := bbMul a3 inv_n1
  let wp1 := bbMulConst p1 BabyBearExt4W
  let odd0 := bbAdd p0 wp1
  bbSub 0 odd0

/-- Component 2 of the ext4 inverse:
`r2 = a0*inv_n1 + a2*inv_n0`. Mirrors
`Stack/BabyBear.lean#emitBBExt4Inv2`. -/
def bbExt4Inv2 (a0 a1 a2 a3 : Int) : Int :=
  let inv_n0 := bbExt4InvN0 a0 a1 a2 a3
  let inv_n1 := bbExt4InvN1 a0 a1 a2 a3
  let p0 := bbMul a0 inv_n1
  let p1 := bbMul a2 inv_n0
  bbAdd p0 p1

/-- Component 3 of the ext4 inverse:
`r3 = -(a1*inv_n1 + a3*inv_n0)`. Mirrors
`Stack/BabyBear.lean#emitBBExt4Inv3`. -/
def bbExt4Inv3 (a0 a1 a2 a3 : Int) : Int :=
  let inv_n0 := bbExt4InvN0 a0 a1 a2 a3
  let inv_n1 := bbExt4InvN1 a0 a1 a2 a3
  let p0 := bbMul a1 inv_n1
  let p1 := bbMul a3 inv_n0
  let odd1 := bbAdd p0 p1
  bbSub 0 odd1

/-! ### 8.3. Functional-correctness companions for the base-field symbols

The `Crypto.bbFieldAdd / Sub / Mul / Inv` symbols (declared in
`ANF/Eval.lean`) were bare `axiom`s in Tier 5.1; in Phase B6
(2026-05-17) they were converted to concrete `def`s that mirror the
specs in §8.1 one-for-one. The four companion lemmas below are
therefore *theorems* (was: axioms): each is discharged by
`rfl`-style reduction after unfolding both the bare-side def
(`bbFieldAdd` etc.) and the spec-side def (`bbAdd` etc.) to the same
underlying `bbMod`/`bbFieldMod` canonical reduction.

The side-conditions `0 ≤ a < BabyBearPrime` (and likewise for `b`)
are retained for backward compatibility with downstream code that
quotes the original axiom signature, but they are not used in the
proofs — both sides reduce to the same canonical representative
regardless of the input range. Downstream callers requiring
inputs already in `[0, p-1]` are unaffected.

**Citation.** The semantics of BabyBear prime-field arithmetic is
standard (see e.g. Plonky3 `koala-bear/src/baby_bear.rs` and the
SP1 v6.0.2 specification, which the Go reference compiler
implements byte-for-byte). The Lean specs and the `ANF/Eval`
companion `def`s mirror those formulas one-for-one.
-/

/-- Internal: the spec-side `bbMod` and the ANF-side `Crypto.bbFieldMod`
both reduce a (possibly-negative) `Int` to its canonical representative
in `[0, p-1]`. They share the same `((a % p) + p) % p` formula with the
same modulus (`BabyBearPrime = bbFieldPrime = 2013265921`), so equality
holds by reduction. -/
private theorem bbMod_eq_bbFieldMod (a : Int) :
    bbMod a = Crypto.bbFieldMod a := by
  unfold bbMod Crypto.bbFieldMod
  rfl

/-- `Crypto.bbFieldAdd` is `bbAdd` on every input (the side-conditions
are vacuous — both sides apply the same canonical reduction). -/
theorem bbFieldAdd_correct (a b : Int)
    (ha : 0 ≤ a) (ha' : a < BabyBearPrime)
    (hb : 0 ≤ b) (hb' : b < BabyBearPrime) :
    Crypto.bbFieldAdd a b = bbAdd a b := by
  -- Suppress unused-hypothesis lints; the args are kept for signature
  -- compatibility with the previous axiom declaration.
  let _ := ha; let _ := ha'; let _ := hb; let _ := hb'
  unfold bbAdd Crypto.bbFieldAdd
  exact (bbMod_eq_bbFieldMod (a + b)).symm

/-- `Crypto.bbFieldSub` is `bbSub` on every input. -/
theorem bbFieldSub_correct (a b : Int)
    (ha : 0 ≤ a) (ha' : a < BabyBearPrime)
    (hb : 0 ≤ b) (hb' : b < BabyBearPrime) :
    Crypto.bbFieldSub a b = bbSub a b := by
  let _ := ha; let _ := ha'; let _ := hb; let _ := hb'
  unfold bbSub Crypto.bbFieldSub
  exact (bbMod_eq_bbFieldMod (a - b)).symm

/-- `Crypto.bbFieldMul` is `bbMul` on every input. -/
theorem bbFieldMul_correct (a b : Int)
    (ha : 0 ≤ a) (ha' : a < BabyBearPrime)
    (hb : 0 ≤ b) (hb' : b < BabyBearPrime) :
    Crypto.bbFieldMul a b = bbMul a b := by
  let _ := ha; let _ := ha'; let _ := hb; let _ := hb'
  unfold bbMul Crypto.bbFieldMul
  exact (bbMod_eq_bbFieldMod (a * b)).symm

/-- `Crypto.bbFieldInv` is `bbInv` on every input.
`bbInv 0 = 0^(p-2) = 0` by the Fermat-little-theorem definition;
this matches the codegen behaviour (`Stack/BabyBear.lean#fieldInv`
does not special-case `a = 0`). -/
theorem bbFieldInv_correct (a : Int)
    (ha : 0 ≤ a) (ha' : a < BabyBearPrime) :
    Crypto.bbFieldInv a = bbInv a := by
  let _ := ha; let _ := ha'
  unfold bbInv Crypto.bbFieldInv
  -- Both sides apply `bbFieldPowNat`/`bbPowNat` to the canonical
  -- reduction of `a` raised to `p - 2`. Reduce the two recursive
  -- definitions and the two `bbMod`/`bbFieldMod` canonical reducers
  -- to the same underlying computation.
  have hMod : Crypto.bbFieldMod a = bbMod a := (bbMod_eq_bbFieldMod a).symm
  rw [hMod]
  -- Reduce `Crypto.bbFieldPowNat` to `bbPowNat` pointwise. The two
  -- helpers share the same recursion shape; the only difference is
  -- the multiplication backend (`Crypto.bbFieldMul` vs `bbMul`),
  -- which are pointwise equal by `bbMod_eq_bbFieldMod` on the
  -- product. Discharge via induction on the exponent.
  have hPow : ∀ (x : Int) (n : Nat),
      Crypto.bbFieldPowNat x n = bbPowNat x n := by
    intro x n
    induction n with
    | zero => rfl
    | succ k ih =>
      unfold Crypto.bbFieldPowNat bbPowNat
      rw [ih]
      unfold Crypto.bbFieldMul bbMul
      exact bbMod_eq_bbFieldMod _
  -- `Crypto.bbFieldPrime - 2 = BabyBearPrime - 2 = 2013265919` by
  -- definitional unfolding of both constants.
  exact hPow _ _

/-! ### 8.4. Sanity lemmas for the spec layer (provable, no axioms)

These small `decide`-friendly lemmas confirm the spec defs reduce
to small-integer ground truth. They give downstream proofs a
canonical entry point that does not depend on the bare axioms.
-/

/-- `bbMod` always returns a canonical non-negative representative
strictly less than `p` (for `p > 0`, which holds here). Stated as a
ground-case sanity check on the constant `BabyBearPrime`. -/
theorem bbMod_zero : bbMod 0 = 0 := by decide

/-- `bbAdd` is well-defined on the canonical zero. -/
theorem bbAdd_zero_zero : bbAdd 0 0 = 0 := by decide

/-- `bbMul` annihilates with zero on the left. -/
theorem bbMul_zero_left (a : Int) : bbMul 0 a = bbMod 0 := by
  unfold bbMul
  simp

/-- `bbSub` of equals on the canonical representative is zero. -/
theorem bbSub_self_zero : bbSub 0 0 = 0 := by decide

/-! ## 9. WOTS+ verification — concrete spec (Phase B8)

The bare `Crypto.verifyWOTS` axiom in `ANF/Eval.lean` is a 3-arg
`ByteArray → ByteArray → ByteArray → Bool` symbol with no semantics
attached. This section adds a **concrete `def`**
`Crypto.Spec.verifyWOTS` that implements the WOTS+ verifier
(Winternitz one-time signature, parameters `w = 16`, `n = 32`,
`len₁ = 64`, `len₂ = 3`, `len = 67`) over `Crypto.HashBackend.sha256`.

The concrete `def` advances verification regardless of whether the
companion theorem `runOps_wotsBodyOps_eq` is discharged: it grounds
the meaning of "WOTS+ verifies" in a closed-form computation, so
downstream theorems quoting `Crypto.Spec.verifyWOTS` are no longer
quoting an opaque assumption.

## Algorithm (mirroring `packages/runar-compiler/src/passes/wots-codegen.ts`):

1. Split `pk` (64 bytes) into `pubSeed` (`pk[0..32]`) and `pkRoot`
   (`pk[32..64]`).
2. Compute `msgHash = sha256(msg)` (32 bytes).
3. Decompose `msgHash` into 64 nibbles `d₀ … d₆₃` (high nibble first
   per byte).
4. Compute checksum `csum = Σᵢ (15 − dᵢ)` (a value in `[0, 64·15]`).
5. Decompose `csum` into 3 base-16 digits `[csum/256 mod 16,
   csum/16 mod 16, csum mod 16]` → `d₆₄, d₆₅, d₆₆`.
6. For each chain `i ∈ 0..66`, take `sigᵢ = sig[i·32 .. (i+1)·32]`
   and compute `endpointᵢ` by applying the chain function
   `F(pubSeed, i, j, X) = sha256(pubSeed ‖ byte(i) ‖ byte(j) ‖ X)`
   for `j = dᵢ, dᵢ+1, …, 14`, starting from `X = sigᵢ`.
7. Concatenate all 67 endpoints, hash once with SHA-256, and compare
   to `pkRoot`.

## Trust footprint

Adds **zero** axioms (purely a concrete `def` over the existing
`Crypto.HashBackend.sha256` backend assumption). The existential
companion `verifyWOTS_correct` remains attached to the bare
`Crypto.verifyWOTS` axiom; the codegen-to-spec equivalence between
the bare axiom and this concrete spec is left as the
`runOps_wotsBodyOps_eq` obligation in `Stack/Wots.lean` (currently
an assumption — see §B8 of TRUST_MANIFEST.md).
-/

namespace WotsImpl

/-- Slice a 32-byte chunk out of `b` starting at byte offset `start`.
Returns an empty `ByteArray` if `start + 32 > b.size`. -/
@[inline] def chunk32 (b : ByteArray) (start : Nat) : ByteArray :=
  b.extract start (start + 32)

/-- One chain step. `F(pubSeed, chainIdx, j, X) =
sha256(pubSeed ‖ byte(chainIdx) ‖ byte(j) ‖ X)`. -/
@[inline] def chainStep (pubSeed : ByteArray) (chainIdx j : Nat)
    (x : ByteArray) : ByteArray :=
  let adrs : ByteArray :=
    ByteArray.mk #[chainIdx.toUInt8, j.toUInt8]
  Crypto.sha256 (pubSeed ++ adrs ++ x)

/-- Apply `chainStep` for `j ∈ [startJ, 15)`. -/
def runChainFrom (pubSeed : ByteArray) (chainIdx : Nat) :
    (startJ : Nat) → (x : ByteArray) → ByteArray
  | startJ, x =>
      if startJ ≥ 15 then x
      else runChainFrom pubSeed chainIdx (startJ + 1)
             (chainStep pubSeed chainIdx startJ x)
termination_by startJ _ => 15 - startJ

/-- Read byte `i` of `b`, or `0` if out of bounds. Mirrors
`ANF.Eval.readByte` in spirit but returns a `Nat`. -/
@[inline] def byteAt (b : ByteArray) (i : Nat) : Nat :=
  if i < b.size then (b.get! i).toNat else 0

/-- Decompose 32-byte `msgHash` into 64 nibbles (high-first per byte).
Index `i` is byte `i / 2`'s high nibble if `i` is even, low nibble
if `i` is odd. -/
@[inline] def msgNibble (msgHash : ByteArray) (i : Nat) : Nat :=
  let b := byteAt msgHash (i / 2)
  if i % 2 = 0 then b / 16 else b % 16

/-- Sum of `(15 - dᵢ)` over the 64 message nibbles. -/
def csumOfMsg (msgHash : ByteArray) : Nat :=
  let rec go (i : Nat) (acc : Nat) : Nat :=
    if i ≥ 64 then acc
    else go (i + 1) (acc + (15 - msgNibble msgHash i))
  termination_by 64 - i
  go 0 0

/-- All 67 digits in order: 64 message nibbles + 3 checksum digits. -/
@[inline] def digitAt (msgHash : ByteArray) (i : Nat) : Nat :=
  if i < 64 then msgNibble msgHash i
  else
    let csum := csumOfMsg msgHash
    match i - 64 with
    | 0 => (csum / 256) % 16
    | 1 => (csum / 16) % 16
    | _ => csum % 16

/-- Compute one chain's endpoint: take signature chunk `i`, run chain
function from step `dᵢ` through step 14. -/
@[inline] def endpointAt (pubSeed sig : ByteArray) (msgHash : ByteArray)
    (i : Nat) : ByteArray :=
  let sigChunk := chunk32 sig (i * 32)
  let d := digitAt msgHash i
  runChainFrom pubSeed i d sigChunk

/-- Concatenate all 67 endpoints in order. -/
def concatEndpoints (pubSeed sig : ByteArray) (msgHash : ByteArray) :
    ByteArray :=
  let rec go (i : Nat) (acc : ByteArray) : ByteArray :=
    if i ≥ 67 then acc
    else go (i + 1) (acc ++ endpointAt pubSeed sig msgHash i)
  termination_by 67 - i
  go 0 ByteArray.empty

end WotsImpl

/-- Concrete WOTS+ verifier (parameters `w=16, n=32, len=67`).
Returns `true` iff the recomputed `pkRoot` matches `pk[32..64]`.

Mirrors `emitVerifyWOTS` in
`packages/runar-compiler/src/passes/wots-codegen.ts`. The
companion `runOps_wotsBodyOps_eq` in `Stack/Wots.lean` connects the
emitted Stack-IR body to this concrete spec.

When `pk.size < 64` or `sig.size < 67·32 = 2144`, the
`ByteArray.extract`/`byteAt` helpers return empty / zero defaults,
so the verifier still computes a total result (which will not
typically match `pkRoot` on malformed inputs). -/
def verifyWOTS (msg sig pk : ByteArray) : Bool :=
  let pubSeed := WotsImpl.chunk32 pk 0
  let pkRoot  := WotsImpl.chunk32 pk 32
  let msgHash := Crypto.sha256 msg
  let endpts  := WotsImpl.concatEndpoints pubSeed sig msgHash
  let computedRoot := Crypto.sha256 endpts
  computedRoot = pkRoot

/-! ### Sanity smoke tests

These are evaluable theorems (closed under `rfl`-after-reduction)
that check basic structural facts of the concrete spec. They do
*not* validate the SHA-256 backend — that remains parametric. -/

/-- The verifier is total: every input produces a `Bool`. -/
example (msg sig pk : ByteArray) :
    (verifyWOTS msg sig pk = true) ∨ (verifyWOTS msg sig pk = false) := by
  cases h : verifyWOTS msg sig pk
  · right; rfl
  · left; rfl

/-! ## 10. Concrete Rabin verification spec (Phase B10)

Rabin signature verification has a *concrete arithmetic* spec: the
verifier checks `(sig² + padding) mod pubKey == SHA256(msg)`. The
lowering at `Stack.Lower.lowerVerifyRabinSigOpsLive` emits a fixed
34-op body — see `Stack.Rabin.rabinBodyOps` — that exactly
mirrors the TS reference `emitVerifyRabinSig` at
`packages/runar-compiler/src/passes/rabin-codegen.ts:37-48`.

The concrete spec `verifyRabinSig_spec` defined here grounds the
meaning of "Rabin verifies" in closed-form modular arithmetic.
The codegen-to-spec equivalence lives in
`RunarVerification.Stack.Rabin.runOps_rabinBodyOps_eq` (which
references this spec). The axiom is sited in `Stack/Rabin.lean`
(rather than here) to avoid an import cycle through
`Stack.Lower → Stack.Wots → Crypto.Spec`.
-/

/-- Concrete Rabin verification spec.

Inputs:
* `msg`     — message bytes hashed under SHA-256.
* `sig`     — Rabin signature, interpreted as a Script number.
* `padding` — additive padding, interpreted as a Script number.
* `pubKey`  — Rabin modulus, interpreted as a Script number.

Output: `true` iff the byte-encoded value of `(sig² + padding) mod
pubKey` (under the canonical Script-number `encodeMinimalLE`
encoding) equals `SHA256(msg)`.

Mirrors `emitVerifyRabinSig` in
`packages/runar-compiler/src/passes/rabin-codegen.ts` — the modular
identity `(sig² + padding) mod pubKey == SHA256(msg)` with the
implicit Script-number ↔ bytes coercion made explicit. -/
def verifyRabinSig_spec (msg : ByteArray) (sig padding pubKey : Int) : Bool :=
  let lhs := (sig * sig + padding) % pubKey
  -- BUG-011: the on-chain comparison is NUMERIC, not byte-wise.
  --
  -- This spec previously compared `encodeMinimalLE lhs` to the raw digest
  -- BYTES, faithfully modelling the old `OP_EQUAL` codegen — which is why the
  -- discharged theorem `Stack.Rabin.runOps_rabinBodyOps_eq` proved the
  -- compiler correct while the emitted script rejected ~50% of honest
  -- signatures on a real VM. The proof was sound; the SPEC encoded the defect.
  -- A codegen-to-spec equivalence can only ever say "the compiler computes what
  -- this predicate says", never "this predicate is what anyone wanted".
  --
  -- The digest is now read as a non-negative Script NUMBER (the `<0x00> OP_CAT
  -- OP_BIN2NUM` normalization) and compared numerically, so the sign byte the
  -- minimal encoding may carry no longer decides the result.
  -- The `++ 0x00` is LOAD-BEARING and must not be simplified away: without it
  -- a digest whose most-significant byte has its high bit set decodes NEGATIVE
  -- (sign-and-magnitude), which is precisely the ~50% of messages the old
  -- byte compare rejected. The script appends the sign byte before OP_BIN2NUM
  -- for exactly this reason, so the spec states the same bytes.
  --
  -- F-047: the digest is reduced by the same modulus before the compare, so
  -- the predicate is `(sig² + padding) mod n == SHA256(msg) mod n` — the
  -- definition every off-chain verifier uses. Without the reduction any
  -- n <= digest refused signatures the off-chain verifiers accept.
  decide (lhs = RunarVerification.Stack.decodeMinimalLE
                  (Crypto.sha256 msg ++ ByteArray.mk #[0x00]) % pubKey)

/-! ## 11. SLH-DSA-SHA2 verification — concrete specs (Phase B9-a)

The six SHA-2 SLH-DSA verifiers (`verifySlhDsa_SHA2_<param>`) are
concrete `def`s that mirror the per-parameter wrappers in
`ANF/Eval.lean` (`Crypto.verifySLHDSA_SHA2_<param>` — also concrete
`def`s as of Path 2 B9-a, 2026-05-17). Each delegates to
`Crypto.SlhDsa.slhDsaVerifyImpl` with the matching `SlhDsaParams`
record, so the spec form and the ANF/Eval form are propositionally
(and `rfl`-) equal.

Trust footprint: **zero** axioms added to this module (both sides are
purely concrete `def`s over `Crypto.HashBackend.sha256`). The existing
`verifySLHDSA_SHA2_*_correct` EUF-CMA companions (§3) continue to
quote the ANF/Eval form; no change to their statements is needed.

The codegen-to-spec equivalence theorem `runOps_slhDsaBodyOps_eq`
(linking the emitted Stack-IR body to this spec) is deferred to a
future `Stack/SlhDsa.lean` patch (the Stack-IR side is currently
discharged in `Stack/SlhDsa.lean` via per-parameter scaffolding that
predates the concrete spec — re-targeting it onto these defs is the
remaining Tier 3 obligation).

Mirrors `EmitVerifySLHDSA` in `compilers/go/codegen/slh_dsa.go` and
`packages/runar-compiler/src/passes/slh-dsa-codegen.ts` via
`ANF/Eval.lean#SlhDsa.slhDsaVerifyImpl`. -/

/-- FIPS 205 SLH-DSA-SHA2-128s spec (n=16, h=63, d=7, a=12, k=14). -/
def verifySlhDsa_SHA2_128s (msg sig pk : ByteArray) : Bool :=
  RunarVerification.ANF.Eval.Crypto.verifySLHDSA_SHA2_128s msg sig pk

/-- FIPS 205 SLH-DSA-SHA2-128f spec (n=16, h=66, d=22, a=6, k=33). -/
def verifySlhDsa_SHA2_128f (msg sig pk : ByteArray) : Bool :=
  RunarVerification.ANF.Eval.Crypto.verifySLHDSA_SHA2_128f msg sig pk

/-- FIPS 205 SLH-DSA-SHA2-192s spec (n=24, h=63, d=7, a=14, k=17). -/
def verifySlhDsa_SHA2_192s (msg sig pk : ByteArray) : Bool :=
  RunarVerification.ANF.Eval.Crypto.verifySLHDSA_SHA2_192s msg sig pk

/-- FIPS 205 SLH-DSA-SHA2-192f spec (n=24, h=66, d=22, a=8, k=33). -/
def verifySlhDsa_SHA2_192f (msg sig pk : ByteArray) : Bool :=
  RunarVerification.ANF.Eval.Crypto.verifySLHDSA_SHA2_192f msg sig pk

/-- FIPS 205 SLH-DSA-SHA2-256s spec (n=32, h=64, d=8, a=14, k=22). -/
def verifySlhDsa_SHA2_256s (msg sig pk : ByteArray) : Bool :=
  RunarVerification.ANF.Eval.Crypto.verifySLHDSA_SHA2_256s msg sig pk

/-- FIPS 205 SLH-DSA-SHA2-256f spec (n=32, h=68, d=17, a=9, k=35). -/
def verifySlhDsa_SHA2_256f (msg sig pk : ByteArray) : Bool :=
  RunarVerification.ANF.Eval.Crypto.verifySLHDSA_SHA2_256f msg sig pk

/-- Equivalence between the `Crypto.Spec.verifySlhDsa_SHA2_*` specs and
the `Crypto.verifySLHDSA_SHA2_*` ANF/Eval forms. Both delegate to the
same `Crypto.SlhDsa.slhDsaVerifyImpl` implementation, so all six
identities reduce to `rfl`. -/
theorem verifySlhDsa_SHA2_128s_eq (msg sig pk : ByteArray) :
    verifySlhDsa_SHA2_128s msg sig pk
      = RunarVerification.ANF.Eval.Crypto.verifySLHDSA_SHA2_128s msg sig pk := rfl

theorem verifySlhDsa_SHA2_128f_eq (msg sig pk : ByteArray) :
    verifySlhDsa_SHA2_128f msg sig pk
      = RunarVerification.ANF.Eval.Crypto.verifySLHDSA_SHA2_128f msg sig pk := rfl

theorem verifySlhDsa_SHA2_192s_eq (msg sig pk : ByteArray) :
    verifySlhDsa_SHA2_192s msg sig pk
      = RunarVerification.ANF.Eval.Crypto.verifySLHDSA_SHA2_192s msg sig pk := rfl

theorem verifySlhDsa_SHA2_192f_eq (msg sig pk : ByteArray) :
    verifySlhDsa_SHA2_192f msg sig pk
      = RunarVerification.ANF.Eval.Crypto.verifySLHDSA_SHA2_192f msg sig pk := rfl

theorem verifySlhDsa_SHA2_256s_eq (msg sig pk : ByteArray) :
    verifySlhDsa_SHA2_256s msg sig pk
      = RunarVerification.ANF.Eval.Crypto.verifySLHDSA_SHA2_256s msg sig pk := rfl

theorem verifySlhDsa_SHA2_256f_eq (msg sig pk : ByteArray) :
    verifySlhDsa_SHA2_256f msg sig pk
      = RunarVerification.ANF.Eval.Crypto.verifySLHDSA_SHA2_256f msg sig pk := rfl

end RunarVerification.Crypto.Spec
