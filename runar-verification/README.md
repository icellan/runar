# Runar Lean 4 Verification

Lean 4 formal verification package for the Rúnar compiler pipeline:
`AST → ANF → [ConstantFold + Prune] → Stack IR → Peephole → Emit → Bitcoin Script`.

The package serves three roles:

1. **Zero-compiler-axiom formal proofs** (`native_decide in TCB: false`, 0 `sorry`)
   proving accept/reject equivalence from Core AST (Pass 4) and ANF IR through
   constant folding, stack lowering, peephole optimization, script emission,
   script parsing, and Bitcoin Script VM execution;
2. **Byte-exact regression checking** (`pipelineGolden`, 102/102 in-scope
   conformance fixtures byte-exact against `expected-script.hex`, 22
   live-regenerated crypto anchors, 0 inherited, 0 inert); and
3. **On-demand translation validation & differential fuzzing** (`runarVerify`,
   `scripts/verify-with-lean.sh`, `scripts/fuzz-verify-lean.sh`,
   `scripts/verify-control-flow-suite.sh`) certifying real compiler outputs in
   both Fold-OFF and Fold-ON modes.

## Current Status

| Area | Status |
|---|---:|
| Conformance fixtures discovered (dynamic `readDir`) | 103/103 |
| ANF parse + well-formedness (`goldenLoad`) | 103/103 |
| ANF JSON round-trip (`roundtrip`) | 103/103 |
| Byte-exact golden parity (`pipelineGolden`) | **102/103 byte-exact** (80 baseline + 22 live-regenerated crypto anchors, 0 inherited, 0 inert; 1 Go-only `bn254-pairing` deferred) |
| Formal-evidence gate (`pipelineConformance`) | **102/103 VERIFIED** (0 codegen axioms, 0 `native_decide` in TCB), 1/103 DEFERRED (`bn254-pairing`, Go-only) |
| Fold-ON verification (`foldParity`, `runarVerify --self-test`) | **102/103 certified** in both Fold-OFF and Fold-ON (`ConstantFoldEndToEnd.lean`) |
| Complex control flow & chained private helpers (`controlFlowVerify`, `verify-control-flow-suite.sh`) | **142 concrete runs + 14/14 TS-to-Lean certified** + Bug B negative anti-regression guards |
| Front-end Pass 4 AST → ANF lowering (`Frontend/LowerProof.lean`, `frontendVerify`) | **4 `#audit_axioms`-gated `AST → Script` theorems** (`native_decide in TCB: false`), 36 kernel `#guard`s, 31/31 concrete 3-way checks |
| Project axioms (`scripts/check-tcb-drift.sh`) | **40** (was 125; **0 compiler/codegen axioms** — 4 VM/crypto backends + 36 pure crypto specs in `Crypto/Spec.lean`) |
| Opaque executable defaults / `partial def` / `sorry` / `admit` | **0 / 0 / 0 / 0** |
| `native_decide` in headline `CompSim` / `ConstantFold` / `Frontend` theorems | **0 (`native_decide in TCB: false`)** |
| Crypto codegen-to-spec proofs (0 axioms, 0 `native_decide`) | **13 primitive families** (SHA-256 compress/finalize, RIPEMD-160, hash160, hash256, BLAKE3, secp256k1 10/10 incl. `ecMul`/`ecMulGen`, P-256 & P-384 14/14, ECDSA, BabyBear + ext4, Merkle, WOTS+ & RFC 8391 WOTS+, SLH-DSA 6/6, Rabin) |

## Commands

```bash
cd runar-verification

# Build all tracked Lean modules (including standalone tests)
./scripts/lean-verify.sh

# Run all core formal & conformance verification binaries
lake env ./.lake/build/bin/goldenLoad
lake env ./.lake/build/bin/roundtrip
lake env ./.lake/build/bin/pipelineGolden
./scripts/run-pipeline-conformance.sh
lake env ./.lake/build/bin/foldParity
lake env ./.lake/build/bin/runarVerify --self-test
lake env ./.lake/build/bin/controlFlowVerify
lake env ./.lake/build/bin/frontendVerify
lake env ./.lake/build/bin/wotsPlusKat
lake env ./.lake/build/bin/omnibusInstantiation

# TS-compiler-to-Lean control-flow & function verification suite (Fold-OFF & Fold-ON)
./scripts/verify-control-flow-suite.sh

# Machine-enforced trust-base & ratchet drift check
./scripts/check-tcb-drift.sh

# Translation-validate any .runar.ts contract on demand
./scripts/verify-with-lean.sh path/to/Contract.runar.ts
```

For full verification details, axiom inventory, trust boundaries, and real
compiler bugs caught by the Lean validator, see
[`TRUST_MANIFEST.md`](./TRUST_MANIFEST.md) and
[`CORRECTNESS.md`](./CORRECTNESS.md).

## Historical Notes (2026-07 Archive)

* **Issue #116 (2026-07):** the stateful change-output epilogue wraps change
  outputs in a runtime `if (_changeAmount !== 0)` guard emitted as
  `[OP_NUMEQUAL, OP_NOT]`. Both the Lean lowering model and `CompSim` stateful
  proofs cover this path byte-exactly.
* **Finding #24 (2026-07-28):** `tests/PipelineGolden.lean` pins
  `expectedFixtureTotal` and `expectedByteExact` at compile time and stamps
  every stored crypto anchor with a `MODEL FINGERPRINT` over all 27 executable
  model modules (`mfExecutableModelFiles`, drift-gated in
  `scripts/check-tcb-drift.sh`). All 22 crypto anchors are `.regenLive` (0
  inherited, 0 inert).
* **Full / scheduled / differential scripts:**

```bash
./scripts/full-verification.sh
./scripts/full-verification.sh --shard 1 --of 3
RUNAR_VERIFICATION_REGEN=1 lake env ./.lake/build/bin/pipelineGolden
RUNAR_VERIFICATION_FULL=1 lake env ./.lake/build/bin/pipelineGolden
./scripts/differential.sh --reference python --strict
./scripts/fuzz-verify-lean.sh
```

### Differential Validation

Path 3 of the verification roadmap is *differential validation* —
treating cross-implementation byte-level agreement as an empirical
anchor that the Lean verification layers proofs on top of. It has two
CI integration points:

**1. Seven-tier cross-compiler conformance (empirical anchor).** The
project ships seven independent compiler implementations (TypeScript,
Go, Rust, Python, Zig, Ruby, Java). For every fixture in
`conformance/tests/` without a `"compilers"` allowlist in its
`source.json`, all seven must produce byte-identical Stack IR and
byte-identical Bitcoin Script hex. Frontend parity (parse-only) holds
across all nine surface formats with no per-fixture opt-out. This is
enforced in repository CI by `conformance/runner/runner.ts`
(`runAllParserOnlyChecks` plus the Stack-IR / hex parity matrix) and is
the empirical source of the codegen-soundness assumption that
`TRUST_MANIFEST.md` records as an axiom inventory. The seven-way
agreement on the entire corpus is what makes those axioms credible;
formal discharge of those axioms (Path 2) would replace this anchor with
a proof.

**2. Lean-side conformance + external BSV diff (CI wiring).**

* `scripts/run-pipeline-conformance.sh` is the CI-ready wrapper around
  the `pipelineConformance` Lean binary. It resolves
  `runar-verification/` from its own location (so the matrix step does
  not need a working-directory `cd`), raises the main-thread stack to
  `unlimited` (with a `65520 KiB` fallback for hosts that reject
  `unlimited`), builds the binary on demand, and exits non-zero **only**
  when at least one fixture lands in a hard-failure bucket
  (`DEFERRED-parse-failure`, `DEFERRED-not-well-formed`). The soft
  buckets (`DEFERRED-compile-safe-error`, `DEFERRED-no-public-method`)
  are documented `compileSafe` rejection paths and do not gate CI on
  their own; they are reported in the summary instead. No external BSV
  producer is required, so this step is unconditionally wireable in the
  matrix.
* `scripts/differential.sh` extends Path 3 to a true byte-level diff
  against an external Bitcoin Script reference. It requires a BSV
  reference producer: in CI, wire one through `--reference bsv-command`
  (the script invokes `RUNAR_BSV_REFERENCE_CMD` with the external JSON
  report path as its only argument) or `--reference bsv-json` (the
  script copies a prebuilt `RUNAR_BSV_REFERENCE_JSON` into place). The
  `ulimit -s unlimited` requirement for the recursive Lean parser is
  handled by the wrapper above, and `differential.sh` raises its own
  stack limit on the same parser path.

## Proof Status

All **102/102** in-scope conformance fixtures (`bn254-pairing` is Go-only and
deferred) are directly `VERIFIED` by zero-compiler-axiom, zero-`native_decide`
compositional simulation theorems in `Stack/CompSim/EndToEnd.lean`,
`ANF/ConstantFoldEndToEnd.lean` (Fold-ON), and `Frontend/LowerProof.lean`
(Pass 4 AST → ANF lowering):

* **Full-stack `AST → ANF → [Fold] → Script` (`Frontend/LowerProof.lean`):**
  `ast_to_script_{,_foldOn}_{cf,dispatch}_acceptAgrees` (`native_decide in TCB: false`).
* **Back-half `ANF → [Fold] → Script` (`Stack/CompSim/EndToEnd.lean`, `ANF/ConstantFoldEndToEnd.lean`):**
  `compileSafe_{,_foldOn_}compSim_{straightLine,cf,cf_nestedCall,dispatch,dispatch_nestedCall,wotsTail,stateful,stateful_nestedCall,statefulDispatch,statefulDispatch_nestedCall,rawScript}_acceptAgrees`
  (`native_decide in TCB: false`).
* **Legacy compatibility capstones (`Pipeline.lean`, `tests/OmnibusInstantiation.lean`):**
  Retained for backwards compatibility (0 compiler axioms since Wave 5b).

Historical M2–M5 / A15 building-block sub-theorems (still retained for the legacy omnibus):

* **M2** (`Pipeline.lower_observational_correct`) — `successAgrees` for
  `structuralConstBody`, both `.isSome` directions proved.
* **M2 extended** (`Pipeline.lower_observational_correct_copy`,
  `Agrees.evalBindings_structuralCopyBody_isSome`,
  `Agrees.runMethod_lower_public_unique_no_post_structuralCopy_isSome`,
  `Agrees.evalBindings_structuralConsumeBody_isSome`,
  `Agrees.runMethod_lower_public_unique_no_post_structuralConsume_isSome`) —
  both directions proved for copy- and consume-mode reference loads.
* **M3** (`Pipeline.peephole_observational_correct_modulo_runMethod_eq`)
  — the full `peepholeProgram` pipeline is `runMethod`-preserving from
  genuine structural preconditions only.
* **M4** (`Pipeline.compileSafe_single_public_runOps_eq` and
  `Pipeline.patched_bytes_sound_with_if`) — slot-aware deployed bytes
  round-trip from `Parse.AreRunarEmittableWithIf` alone.

Substrate in tree but not yet wired into a capstone (A3–A8):
`Agrees.structuralArithBody`, `structuralCallBody`,
`structuralUpdatePropBody`, `structuralIfValBody`,
`structuralLoopBody`, `structuralMethodCallBody` each have a
structural predicate, ANF-side `evalBindings_*_isSome` theorem, and
Decidable instance. Their runtime-side
`runMethod_lower_public_unique_no_post_structural*_isSome` theorems are
not proved — that requires per-opcode Stage C composition with concrete
value tracking.

Phase C partial: `Script.Parse.AreRunarEmittableWithIfAndPatches`
predicate and Decidable instance are in tree; monotonicity from
`AreRunarEmittableWithIf` is proved; byte-equality parity corollary
`compileSafe_bytes_eq_compileSafeWithCodeSepPatches_of_AreRunarEmittableWithIf`
is proved. C2 (multi-method dispatch joins) is not closed.

Phase E complete: `Stack/TxContext.lean` carries `ValidTxContext`
predicate + Decidable (E1), `extractVersion_buildPreimage_eq` and
`decodeLE32_encodeUInt32LE` (E2), and
`runOpcode_CHECKSIG_ValidTxContext` /
`runOpcode_CHECKSIGVERIFY_ValidTxContext` (E3).

Phase F complete: `tests/PipelineConformance.lean` harness runs all
103 fixtures (discovered dynamically via `readDir`); current report is
**0/103 VERIFIED-direct** +
**102/103 VERIFIED-modulo-codegen-axioms** (+ 1/103 DEFERRED, `bn254-pairing`) (Phase D harness omnibus
tier — sound conditional on the codegen-soundness axioms in
`TRUST_MANIFEST.md`). Every
domain predicate the harness checks (`structuralConstBody`,
`structuralRefBody`, `AreRunarEmittable`, `AreRunarEmittableWithIf`,
`noIfOp`, `wellTypedRun`, `rollPickDepthOK`,
`peepholePassAllFlat_preconditions`, `ValidTxContext`) is `Decidable`
in the canonical Boolean-checker style — fixture instantiation runs
through `native_decide` without kernel timeouts.

Phase B complete (codegen-to-spec for crypto primitives, axiom-shim
path): 13 primitive families now have spec links. The B1+B2 hash
opcodes (`OP_SHA256`, `OP_RIPEMD160`, `OP_HASH160`, `OP_HASH256`) are
proved directly against existing backend symbols (zero new axioms).
B3 BLAKE3 single-block + compress, B4 secp256k1 EC (10 emit
functions), B5 NIST P-256 / P-384 (14 emit functions + 12 group-law
axioms), B6 BabyBear base field + degree-4 extension (concrete spec
defs + 4 functional-correctness axioms), B7 Merkle root spec + base
case proof (d = 0), B8 WOTS+ concrete spec + codegen axiom, B9 SLH-DSA
covering all 6 FIPS 205 SHA-2 parameter sets, B10 Rabin concrete spec
+ codegen axiom each ship axiomatized codegen-to-spec equivalence
where direct opcode-by-opcode reduction is impractical (the project
gates byte-level correctness via the 7-tier cross-compiler conformance
suite). B11 compound builtins (`extractOutputHash`, `buildChangeOutput`,
`computeStateOutput`, `super`) and 11 math/byte builtins (`safediv`,
`safemod`, `divmod`, `clamp`, `sign`, `mulDiv`, `percentOf`, `pow`,
`sqrt`, `gcd`, `log2`) ship as concrete `def`s.

Phase D capstone landed: `compileSafe_multi_public_observational_correct`
drops the `hPublicSingleton` premise and quantifies over any public
method in `publicMethodsOf`. The 5 Phase D codegen-soundness properties
in `Pipeline.lean` — Merkle-dispatch selection
(`merkle_dispatch_selection_correct`), auto-injected `checkPreimage` at
method entry (`auto_check_preimage_at_method_entry_correct`),
auto-injected state output at method exit
(`auto_state_output_at_method_exit_correct`), terminal-assert elision
residue (`terminal_assert_elision_residue_correct`), and trailing-NIP
cleanup residue — are now discharged as **theorems** against the
concrete `Stack.Lower` implementation; they are no longer axioms. The
only `axiom` surviving in `Pipeline.lean` is
`compileSafe_observational_correct_modulo_crypto_call_codegen` (the
`crypto_call` residual). The runtime instantiation of this capstone for
each conformance fixture remains the next active milestone.

The current proof surface is deliberately split:

* real proved infrastructure for parsing, well-formedness, many
  peephole rules, and the `SimpleANF` proof substrate;
* `lower_observational_correct_skeleton` is retained for bodies
  outside the discharged fragment and still carries a caller-supplied
  `hSimulates` hypothesis for those cases;
* concrete Stack VM and ANF evaluator semantics for Script-number
  conversions, bytewise operations, `OP_SPLIT`, and named `OP_PICK` /
  `OP_ROLL` dispatch used by Rúnar lowering, plus ANF evaluator support
  for byte-slicing builtins and the concrete numeric builtins `abs`,
  `min`, `max`, and `within`;
* bounded Stage C lowering witnesses for builtin calls: `toByteString`
  for byte inputs plus `abs`, `len`, and `bin2num` at depths 0/1/>=2,
  `cat`, `num2bin`, and `min`/`max` at depth pairs `(1,0)`, `(0,1)`,
  `(>=2,0)`, and `(0,>=2)`, and `within` at depth tuple `(2,1,0)`,
  plus the common integer binOp family
  at depth pair `(1,0)`, the same integer success-path family at depth
  pair `(0,1)`, and the same integer success-path family for depth pairs
  `(>=2,0)` and `(0,>=2)`, bytewise INVERT at unary depths 0/1/>=2, and
  byte equality/inequality plus bytewise AND/OR/XOR success paths at
  depth pairs `(1,0)`, `(0,1)`, `(>=2,0)`, and `(0,>=2)`.
  `split(data, index)` also has exact lowered VM stack-shape theorems
  for depth pairs `(1,0)`, `(0,1)`, `(>=2,0)`, and `(0,>=2)`, plus
  retained-prefix agreement bridges that record the Script result with
  suffix on top and prefix retained below. This remains separate from
  `simpleStepRel`, whose shape still names only one newly pushed binding.
  Stage D post-processing preservation covers cleanup tails made only of
  `OP_NIP`, `OP_DROP`, and `OP_VERIFY`. The output-construction families
  have explicit conditional preservation wrappers, and `Stack.OutputTrace`
  provides an output event/trace bridge that appends `StackState.outputs`
  while preserving agreement, including wrapper-shape bridges for
  lowered `addOutput`, `addRawOutput`, and `addDataOutput`, plus
  named-trace composition for multiple output events. Deriving those
  events from the actual lowered BIP-143 verification sequence remains
  open;
* concrete BIP-143 transaction-context preimage construction, including
  `OP_CODESEPARATOR` script-suffix coverage at the context layer;
* a PC-aware Stack VM runner for `OP_CODESEPARATOR` index tracking and
  full count-framed `OP_CHECKMULTISIG` parsing with legacy fallback for
  existing peephole proofs;
* slot-aware emit via `Pipeline.compileSafeWithCodeSepPatches`, which
  records constructor slots, emits `pushCodesepIndex` from final script
  byte offsets, and rejects branch-ambiguous code-separator joins.
  `Pipeline.compileSafeWithCodeSepPatches_single_public_observational_correct`
  now (M4) takes `Parse.AreRunarEmittableWithIf stackM.ops` directly as
  a structural precondition — the patched-byte soundness hypothesis is
  gone. The patched-emit round-trip is proved internally by
  `Pipeline.patched_bytes_sound_with_if`, which composes the no-patch-site
  byte-equality lemmas in `Script.Emit` /  `Script.EmitCorrect` with the
  `AreRunarEmittableWithIf → opsHaveNoPatchSites` bridge. The legacy
  `_of_emitFast_bytes` companion remains as a backwards-compatible
  re-export with a now-redundant `hBytes` hypothesis;
* parser-backed emit/runOps composition for flat `RunarEmittable` method
  bodies, recursive `RunarEmittableWithIf` bodies with nested structural
  IF frames, and a normalized push predicate whose theorem parses emitted
  bytes to `normalizeOps` when push tails do not start with `OP_PICK` or
  `OP_ROLL`. Exact push inversion is intentionally not claimed because
  Script encoding collisions normalize bools, small byte payloads, and
  small ints; the small-int normalized push family for `-1` and `0..16`
  is proved, along with concrete non-small `17` and `128` pushdata cases,
  the empty-byte payload case, and a concrete multi-byte `aa bb` payload;
* backend-parametric SHA-256 / RIPEMD-160, preimage validation, and
  authentication semantics, with fail-fast Lean codegen and Runar
  runtime hash implementations checked against external vectors; and
* explicit assumptions listed in `TRUST_MANIFEST.md`.

The proof-facing compiler entrypoint is `Pipeline.compileSafe`, which
rejects `OP_RUNAR_*` sentinel opcodes and opcodes unknown to the emitter
before producing bytes. Legacy `compile` remains total for older golden
and proof scaffolding code. The end-to-end capstone
`Pipeline.compileSafe_single_public_observational_correct_unconditional`
is stated over `compileSafe` bytes for the structural-const fragment.

## What This Verification Delivers

For every fixture in `conformance/tests/`, the Lean 4 kernel
mechanically derives observational correctness between the ANF
interpreter and parsed-byte execution of the emitted Bitcoin Script —
modulo the documented 70-axiom trust base (see TRUST_MANIFEST.md §"v1
Trust Boundary", the authoritative statement of what this verification
does and does not establish), backed by
the project's 7-tier cross-compiler conformance suite. The result is
102/103 fixtures (discovered dynamically) classified
`VERIFIED-modulo-codegen-axioms` (`bn254-pairing` is DEFERRED) by
`tests/PipelineConformance.lean`, gated in CI on every PR.

Concretely:

* **Three end-to-end capstone theorems** in `Pipeline.lean` —
  unconditional Lean theorems with no `sorry` / `admit` / `partial
  def`. Here "unconditional" means no codegen-soundness axiom and no
  `sorry` — it does NOT mean free of all axioms; these capstones still
  rest on the Group A cryptographic-primitive axioms documented in
  `TRUST_MANIFEST.md`:
  * `compileSafe_single_public_observational_correct_unconditional`
    (literal-load fragment, M5)
  * `compileSafe_single_public_observational_correct_unconditional_ref`
    (literal + reference-load fragment, A15)
  * `compileSafe_multi_public_observational_correct` (multi-method
    dispatch, Phase D)
* **13 crypto primitive families** with spec links: SHA-256,
  RIPEMD-160, hash160, hash256 (proved directly, zero new axioms),
  BLAKE3, secp256k1, NIST P-256 / P-384 / ECDSA, BabyBear field +
  degree-4 extension, Merkle root, WOTS+, SLH-DSA (all 6 FIPS 205
  SHA-2 parameter sets), and Rabin.
* **Mechanically checked, citable trust footprint.** The 70 axioms
  in `TRUST_MANIFEST.md` (was 125 at the start of Path 2)
  each carry a literature citation (FIPS, SEC, RFC, Plonky3) or a
  7-tier-conformance backing reference. Trust assumptions are
  explicit, not implicit. See `TRUST_MANIFEST.md` §"Axiom-count
  trajectory" for the direction of travel.
* **Concrete spec coverage in `ANF/Eval.lean`** for compound
  builtins (`extractOutputHash`, `buildChangeOutput`,
  `computeStateOutput`) and 11 math/byte builtins (`safediv`,
  `safemod`, `divmod`, `clamp`, `sign`, `mulDiv`, `percentOf`,
  `pow`, `sqrt`, `gcd`, `log2`) — concrete definitions, no axioms.
* **Decidable structural predicates and a per-fixture decidable
  harness** (`tests/PipelineConformance.lean`) that classifies every
  fixture in the corpus through `native_decide`.
* **CI integration** — the conformance gate runs on every PR via
  `scripts/run-pipeline-conformance.sh` (wired into
  `.github/workflows/ci.yml`). Regressions in `compileSafe`,
  parser, well-formedness, or structural fragments fail the build.
* **Differential validation hooks** — `scripts/differential.sh`
  supports `--reference bsv-command` / `--reference bsv-json` for
  byte-level diff against an external Bitcoin SV reference once
  one is wired into CI (one-time external integration).

Together with the 7-tier cross-compiler byte-identity gate, this
gives Rúnar a documented mechanised verification story: a precise,
inspectable claim with a named trust footprint, backed by an
empirical anchor on the compiler side.

### Caveat — Path 2 is future work

The 38 codegen-to-spec axioms in `TRUST_MANIFEST.md`'s "Axiom
Taxonomy" §"Discharge Target" column remain in the trusted
computing base: 4 in `Pipeline.lean` (3 per-wrapper Phase D + 1
omnibus), 10 in `Crypto/Spec.lean` §6 (Phase B4 secp256k1
codegen-to-spec), 14 in `Stack/P256P384.lean` (Phase B5 P-256/P-384
codegen-to-spec), 6 in `Stack/SlhDsa.lean` (Phase B9 SLH-DSA
codegen-to-spec), 2 in `Stack/Blake3.lean` (Phase B3 BLAKE3
codegen-to-spec), 1 in `Stack/Wots.lean` (Phase B8 WOTS+
codegen-to-spec), and 1 in `Stack/Rabin.lean` (Phase B10 Rabin
codegen-to-spec). Discharging them with direct Lean proofs — Path 2 —
is multi-month specialist work. Wave 1 (2026-05-17, commit
`7dcc7fc3`) discharged 15 axioms (125 → 110); subsequent Path 2 waves
have since brought the tree to 70 axioms (current). The remaining work is
tier-prioritized in `TODO.md` and `PATH2_PLAN.md`: Tier 1 ≈ 8–10
weeks parallel / 18–22 weeks solo; Tier 2 is an explicit decision
point; Tier 3 is deferred indefinitely. Without further Path 2
work, the conformance claim is "verified modulo the documented
axioms"; with Path 2 complete it becomes the unconditional
"verified". Either form is strictly stronger than the typical "we
have tests" baseline, and the structural-fragment capstones (M5,
A15) and per-primitive crypto `runOps`-to-spec proofs (B1+B2) are
already unconditional Lean theorems today.

## Active References

* `TRUST_MANIFEST.md` is the authoritative trusted-computing-base and
  assumption inventory. Its §"v1 Trust Boundary — PROVE / AXIOMATIZE /
  DEFER" is the authoritative, calibrated statement of what this
  verification establishes; where any doc here disagrees, that section
  is correct.
* `HANDOFF.md` is the active implementation roadmap.
* `TODO.md` enumerates Path 2 — axiom discharge work — remaining for
  the unconditional verification claim.
* Historical exploration and audit files were removed after their live
  findings were folded into these active references.
