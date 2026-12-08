# Runar Lean 4 Verification

Lean 4 verification package for the Runar ANF -> Stack -> Bitcoin Script
pipeline. The package is useful in two roles:

1. regression checking that the Lean compiler port matches conformance
   script hex; and
2. formal proof development for the lowering, peephole, emit, parser,
   and VM layers.

## Current Status

| Area | Status |
|---|---:|
| Conformance fixtures discovered (Lean-recognised) | 103/103 (dynamic readDir) |
| ANF parse + well-formedness | 103/103 |
| ANF JSON round-trip | 103/103 |
| Default byte-exact gate (`pipelineGolden`) | 83/103 byte-exact (80 baseline + 3 live-regenerated crypto anchors; see note) |
| Formal-evidence gate (`pipelineConformance`) | **0/103 VERIFIED-direct**, **102/103 VERIFIED-modulo-codegen-axioms** (37 crypto-call + 18 dispatch + 47 stateful), **1/103 DEFERRED-compile-safe-error** (`bn254-pairing`: Go-only BN254 pairing, no Lean lowering — see `leanLoweringMissing`) (Phase D harness omnibus tier; soundness conditional on the codegen-soundness axioms documented in `TRUST_MANIFEST.md`) |
| Crypto-heavy fixtures | 22 `cryptoAxiomPending` (3 byte-exact via live-regenerated anchors; 19 inert) |
| Full/sharded byte-exact target | live `cryptoAxiomPending` bucket regeneration |
| Tracked Lean modules | all build via `scripts/lean-verify.sh` |
| Project axioms | 70 (current; was 125 at the start of Path 2 — see `TRUST_MANIFEST.md` for per-axiom breakdown and trajectory) |
| Opaque executable defaults | 0 |
| `partial def` in `RunarVerification/` | 0 |
| `sorry` / `admit` | 0 |
| End-to-end capstone — structural-const fragment | `Pipeline.compileSafe_single_public_observational_correct_unconditional` (M5) |
| End-to-end capstone — ref-loads fragment (single-method) | `Pipeline.compileSafe_single_public_observational_correct_unconditional_ref` (A15) |
| End-to-end capstone — multi-method dispatch | `Pipeline.compileSafe_multi_public_observational_correct` (Phase D) |
| Crypto codegen-to-spec links | 13 primitive families (SHA-256 / RIPEMD-160 / hash160 / hash256 / BLAKE3 / secp256k1 / P-256 / P-384 / ECDSA / BabyBear / Merkle / WOTS+ / SLH-DSA × 6 / Rabin) |

Default `pipelineGolden` is the fast gate and currently reports 83/103
fixtures byte-exact (80 baseline + 3 live-regenerated crypto anchors).
`lowerDivergencePending` is empty (`tests/PipelineGolden.lean:1150`): `shift-ops`,
`bitwise-ops` and `oversize-bigint-shift` are in `baselineMatches` (listed at
lines 869, 903, 916) and are byte-exact. They were once tracked as a
minimality-normalisation (OP_BIN2NUM) divergence; that is historical.
The crypto-heavy fixtures are counted only through stored
Lean-produced constants, not by comparing `expected-script.hex` to
itself. They remain visible as the `cryptoAxiomPending` bucket because
their semantic proof obligations still depend on the crypto assumptions
listed in `TRUST_MANIFEST.md`.

**Issue #116 (2026-07):** the stateful change-output epilogue now wraps
the change output in a runtime `if (_changeAmount !== 0)` guard so the
hashed output set matches the SDK when change == 0. All 7 real compilers
emit the numeric `!==` guard as `[OP_NUMEQUAL, OP_NOT]` (per the TS
`BINOP_OPCODES['!==']` table). The Lean model's numeric-`!==` lowering
was migrated to the same 2-opcode pair (`Stack/Lower.binopOpcode` +
`lowerValueP`), with the semantic bridge
`Stack.Sim.runOps_numEqualNot_eq_numNotEqual` and the dependent
operational proofs (`Stack/Agrees` `stageC_simpleStep_binOp_NUMNOTEQUAL_*`,
`Stack/AgreesA3` `singletonBinNeq_*` + `build_consume_binOp_witness_*`,
`Stack/AgreesA5`) all discharged — no new `sorry`, no new axioms. The 18
stateful change-output fixtures are byte-exact again and `state-covenant`'s
stored constant was regenerated from the model's genuine output.

Unlike the discovery-driven gates below, `pipelineGolden` carries a
**hand-curated fixture inventory** (the `baselineMatches` /
`cryptoAxiomPending` / `lowerDivergencePending` bucket lists in
`tests/PipelineGolden.lean`). All 103 discovered fixtures are bucketed
(80 baseline + 1 Go-only + 22 crypto-pending + 0 lower-divergence — the last
divergence, `multisig`, closed on 2026-08-16); the gate byte-checks the
82 the Lean model reproduces exactly. The discovered
counts in the status table come from the dynamic `readDir` gates
(`goldenLoad` / `roundtrip` / `pipelineConformance`), which auto-track
the corpus.

**Finding #24 (2026-07-28)** removed the drift room in that inventory.
`expectedFixtureTotal` (which had gone stale at `49` as a *lower bound*
while 64 fixtures existed, so it could never fire) and
`expectedByteExact` are now pinned by compile-time `example`s to
`trackedFixtures.length` and to
`baselineMatches.length + (cryptoAxiomPending.length -
cryptoAnchorGaps.length)` respectively, and `main` enforces both with
`=` against what the run actually observed — a count that disagrees with
the buckets is a build error, and a count that disagrees with the run is
a gate failure (in *either* direction; a fixture silently becoming
byte-exact used to be a non-fatal NOTICE).

The same finding gave the stored crypto byte anchors **provenance**.
Every `cryptoAxiomPendingExpected` constant now carries an
`AnchorProvenance` record (`cryptoAxiomPendingProvenance`) naming the
Lean model it was established under, and each run digests the model on
disk — `RunarVerification.lean`, every `RunarVerification/**/*.lean`, and
`lean-toolchain`, with `tests/**` excluded — into the
`MODEL FINGERPRINT:` line. A live anchor whose recorded fingerprint is
not the fingerprint on disk FAILS the gate: it was derived under a
different model, so byte-matching the golden no longer proves anything
about the current pipeline. The two legitimate responses (re-derive via
`RUNAR_VERIFICATION_REGEN=1`, which stamps origin `.regenLive`; or a
reviewed re-attest that bumps `modelFingerprintAdopted` and stays
`.inherited`) are documented in the file header.

All **8 live anchors are `.regenLive`** — sharded live regens on
2026-07-28 re-derived `babybear`, `babybear-ext4`, `merkle-proof`,
`p256-primitives`, `p256-wallet`, `p384-primitives`, `p384-wallet` and
`state-covenant` at the recorded fingerprint, and each came back
`[fresh]` with its live hex byte-exact against `expected-script.hex`
(slowest: 650 ms — the header's "multi-hour regen" warning applies to
the SLH-DSA / EC fixtures, not these). No live anchor rests on an
`.inherited` re-attest, so the run prints `8 regen-live, 0 inherited,
12 inert`.

`p256-wallet` and `p384-wallet` reached that tier only after a fix.
Until 2026-07-28 live `compileHex` ABORTED THE PROCESS on both (SIGABRT,
exit 134, "Stack overflow detected"), which meant the anti-paste regen
backstop died on exactly the two anchors a paste could hide behind.
`Stack/Peephole.lean`'s Phase 7.1 `applyPushOneAdd` / `applyPushOneSub`
rules, plus the `postFoldList` and `applyRollPickFold` traversals, never
got the tail-recursive runtime twins the other 19 peephole rules carry,
so `peepholePostFold` recursed once per op. Both wallets are
single-public-method contracts whose entire ~1.9 MB / ~3.9 MB script
lives in ONE op list, which overran the 8 MB main-thread stack; the
`*-primitives` fixtures emit the same total volume split across three
method bodies and stayed under it. The recursion was deep-but-finite
rather than wrong — at `ulimit -s 65520` both already compiled in under
a second to byte-identical output — so the fix was the missing `.tr`
twins, not a larger stack. The re-derived bytes matched the stored
constants exactly: the constants had been honest all along.

`pipelineConformance` is the formal-evidence gate. It reports
**0/103 VERIFIED-direct** and **102/103 VERIFIED-modulo-codegen-axioms**
(+ 1/103 DEFERRED-compile-safe-error, `bn254-pairing`) today. The two-tier classification means:

- **VERIFIED-direct** — the fixture lies inside the structural-ref
  fragment for which the A15 capstone is an unconditional Lean
  theorem (no codegen-soundness axioms). To reach this tier a fixture
  must be well-formed, have `compileSafe = .ok _`, expose a single
  public method, have no auto-injected `checkPreimage` / `codePart` /
  `deserializeState` / terminal assert, satisfy `structuralRefBody`
  on every binding, and satisfy `noIfOp` on the lowered body. Every
  real conformance fixture uses at least one constructor outside
  this fragment (`binOp`, `call`, `assert`, `update_prop`, `if_val`,
  `loop`, `method_call`, crypto intrinsics, output construction), so
  we expect 0 fixtures at this tier until Path 2's Stage C wrapper
  widening + Phase D wrapper soundness + omnibus split (milestone O1)
  land. The harness discovers fixtures dynamically via `readDir`, so
  this numerator/denominator auto-tracks the corpus (currently 103).

- **VERIFIED-modulo-codegen-axioms** — the fixture passes the
  permissive premises of the Phase D harness omnibus axiom
  `compileSafe_observational_correct_modulo_codegen_axioms`:
  well-formed, `compileSafe = .ok`, at least one public method.
  Soundness for fixtures at this tier is conditional on the
  codegen-soundness axioms in `TRUST_MANIFEST.md` (Phase B
  per-primitive codegen-to-spec assumptions + the Phase D harness
  omnibus, which collapses the runtime-side Stage C composition for
  non-structural-const ANF constructors into one trust footprint).
  102 of the 103 fixtures land here today (`bn254-pairing` is DEFERRED).

This is an accurate, honest measurement — not a test failure. The
0/103 → N/103 visible flip requires either the omnibus to be split
into per-family sub-omnibuses (Tier 1 milestone **O1** in
`PATH2_PLAN.md` §5.23) or the harness's structural classifier to
be widened to `SupportedANFBody`. Wrapper widening alone in
`Stack/AgreesA<k>.lean` does not flip fixtures because the harness
checks `structuralRefBodyBool`. See `PATH2_PLAN.md` and `TODO.md`
for the tiered execution plan.

`conformance/tests/` contains 103 fixtures, all of which `goldenLoad`
and `roundtrip` recognise — both walk the tree with `readDir` and have
no hardcoded allowlist, so the count is discovered dynamically and
auto-tracks new fixtures (the `goldenLoad` binary prints `found N
expected-ir.json files` and asserts all N parse + satisfy WF; the
`asm-raw-script` fixture parses cleanly after the `raw_script` ANF kind
landed; only its codegen-to-Stack-IR simulation discharge is deferred).
`pipelineGolden` reports 83/103 byte-exact across its tracked
inventory (see the note above); the crypto stored-constant fixtures whose
emit hex is regenerated rather than compared live in the
`cryptoAxiomPending` bucket.

## Commands

```bash
cd runar-verification
./scripts/lean-verify.sh
lake env ./.lake/build/bin/goldenLoad
lake env ./.lake/build/bin/roundtrip
lake env ./.lake/build/bin/pipelineGolden
./scripts/check-tcb-drift.sh
```

`scripts/lean-verify.sh` builds every tracked Lean module, including
standalone test modules that are outside the default root import closure.
`pipelineGolden` is the default fast byte-exact gate (83/103).

Full and scheduled checks:

```bash
./scripts/full-verification.sh
./scripts/full-verification.sh --shard 1 --of 3
RUNAR_VERIFICATION_REGEN=1 lake env ./.lake/build/bin/pipelineGolden
RUNAR_VERIFICATION_FULL=1 lake env ./.lake/build/bin/pipelineGolden
./scripts/differential.sh --reference python --strict
```

`scripts/full-verification.sh` builds the fixture executables, runs
`goldenLoad` and `roundtrip`, then runs either full `pipelineGolden` or
one shard of the `cryptoAxiomPending` bucket. It writes logs, summaries,
and differential reports under `RUNAR_VERIFICATION_ARTIFACT_DIR` or a
timestamped temp artifact directory, and refuses artifact paths inside
tracked fixture/test trees.

Regen mode writes crypto-pending live hex files plus a
`cryptoAxiomPendingExpected.generated.lean` snippet under
`RUNAR_VERIFICATION_REGEN_DIR` or `/tmp/runar-verification-regen`.

`scripts/differential.sh` compares the Lean Stack VM report with an
external Bitcoin Script reference when one is available. It writes
Lean/external JSON reports under `--report-dir`,
`RUNAR_DIFFERENTIAL_DIR`, or `/tmp/runar-verification-differential/`, and
honors `RUNAR_DIFFERENTIAL_LEAN_OUT` /
`RUNAR_DIFFERENTIAL_EXT_OUT` for explicit report paths. Without
`--strict`, missing external references are reported as an intentional
skip. For BSV-backed checks, `--reference bsv-command` runs
`RUNAR_BSV_REFERENCE_CMD` with the external JSON path as its only
argument, and `--reference bsv-json` copies `RUNAR_BSV_REFERENCE_JSON`
into place.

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

Two end-to-end capstones are complete for single-public-method
`compileSafe` programs. Neither covers a real Rúnar conformance
fixture from the 103-fixture corpus today — that gap is the primary
active work item. The capstones compose:

* **M5** (`Pipeline.compileSafe_single_public_observational_correct_unconditional`)
  — `successAgrees` proved for bodies where every binding is a literal
  load (`Agrees.structuralConstBody`). Fragment: literal-load-only
  methods. Hypotheses: genuine domain and structural predicates only.
* **A15** (`Pipeline.compileSafe_single_public_observational_correct_unconditional_ref`)
  — widens M5 to `Agrees.structuralRefBody`: literal loads plus
  copied-mode and consume-mode reference loads (`loadParam`,
  stack-backed `loadProp`, `loadConst .refAlias`). This is the current
  outer capstone. Hypotheses remain genuine domain/structural
  predicates; none restate the conclusion.

No real Rúnar contract in the 103-fixture corpus satisfies
`structuralRefBody`. Every fixture body contains at least one
`binOp`, `call`, `assert`, `update_prop`, `if_val`, `loop`, or
`method_call` binding. The `tests/PipelineConformance.lean` harness
measures this with a two-tier classification:
**0/103 VERIFIED-direct** + **102/103 VERIFIED-modulo-codegen-axioms**
(+ 1/103 DEFERRED-compile-safe-error, `bn254-pairing`).
102 of the 103 fixtures pass the permissive premises of the Phase D harness
omnibus (well-formed, `compileSafe = .ok`, at least one public
method) and are sound conditional on the codegen-soundness axioms
documented in `TRUST_MANIFEST.md`. The 0/103 VERIFIED-direct number
is correct and honest, not a defect in the harness — it reflects
the structural-ref fragment's intentional narrowness.

Building block sub-theorems that feed both capstones:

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
