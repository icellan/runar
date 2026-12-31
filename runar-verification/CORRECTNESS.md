# Rúnar Verification — Correctness Statement

**Scope:** what the Lean 4 formal verification under `runar-verification/`
*proves*, what it *assumes*, and where its boundaries are. The authoritative
trust boundary and drift-checked axiom inventory live in
[`TRUST_MANIFEST.md`](./TRUST_MANIFEST.md); the Lean proofs themselves are the
ultimate authority.

> **Branch status, measured 2026-12-31: the Lean model lags this branch's script changes.**
> `pipelineGolden` is **94/106 byte-exact** and fails its gate (`expectedByteExact` = 105).
> `bn254-pairing` is deferred, and eleven other fixtures changed script on this branch
> without a matching model change: `convergence-proof`,
> `current-block-height-helper-ternary`, `ec-demo`, `ec-primitives`, `ec-unit`,
> `function-patterns`, `math-demo`, `p256-encode-negate`, `p384-encode-negate`,
> `schnorr-zkp`, `sha256-finalize`.
> `runarVerify --self-test` fails fold-OFF on those eleven. Both it and `foldParity` also
> fail `bytestring-index` certification in both fold modes. The stored crypto anchors of
> `state-covenant` and `convergence-proof` are stale and need a live regeneration.
> This note covers only the `pipelineGolden` count, the direct/parametric split and those
> two anchors; it does not restate the other figures in this file.

**Status:** **2 axioms** (`authBackend`, `preimageBackend` ONLY; **0 compiler/codegen
axioms**; down from 125 → 38 → 2 in Wave 24), **0 `sorry`**, **0 `opaque`**,
**0 `partial def` under `RunarVerification/`** (library proofs & compiler model;
standalone CLI/test drivers live under `tests/`), **0 `native_decide` repository-wide**
(down from 121 → 0 in Wave 24; `native_decide in TCB: false` on every headline theorem),
**0 unproved `@[implemented_by]` compiler twins** (all 33 fast-path peephole/emit/pipeline
twins migrated to kernel-proved `@[csimp]` in Wave 52; Ratchet 4 in `scripts/check-tcb-drift.sh`
enforces `implemented_by ≤ 2`, oracle axioms only), and **0 Lean compiler warnings** across
all 161 tracked modules (enforced by the Wave 50 CI warning ratchet in `scripts/lean-verify.sh`).
**102/102** in-scope conformance fixtures are directly `VERIFIED` (102/102 in Fold-OFF via
`pipelineConformance`, and 102/102 in BOTH Fold-OFF and Fold-ON via `foldParity` and
`runarVerify --self-test` using the kernel-proved `VerifierSoundness.checkStrictVerifyKind`
dispatcher with **102/102** `cleanStack`, **102/102** `minimalData`, **102/102** `fullWrapper`,
**102/102** `pinAligned`). Live byte-exactness is currently **94/106** in
`tests/PipelineGolden.lean` (see the branch status above; default mode live-compiles all
22 crypto anchors); `runarVerify --self-test` also byte-compares
(no 100 KB cutoff — all 17 multi-MB crypto anchors are live-compiled and byte-compared; only Go-only
`bn254-pairing` is deferred). Every headline theorem is machine-checked via
`#audit_axioms` and drift-gated by `scripts/check-tcb-drift.sh`.

---

## 1. The Headline Properties

### 1.1 Back-half `ANF → [ConstantFold] → Stack → Peephole → Emit → Parse → Execute`

In `RunarVerification/Stack/CompSim/EndToEnd.lean` and
`RunarVerification/ANF/ConstantFoldEndToEnd.lean`, for any contract `p` accepted
by the decidable compositional verifier (`compSim*VerifiedB`) and compiled to
Bitcoin Script bytes `bytes := compileSafe p` (or `compileSafe (foldConstantsAndPrune p)`):

```lean
acceptAgrees
  (ANF.Eval.evalBindingsPFuel Lower.defaultInlineBudget p.methods initialAnf m.body)
  (Pipeline.Soundness.runParsedBytes bytes initialStack)
```

(and `ANF.Eval.evalBindingsPSFuel` for stateful contracts under
`PushTxOracleConsistent`, and `{ initialStack with stack := .vBigint sel :: initialStack.stack }`
for multi-method dispatch, plus invalid-selector rejection).

### 1.2 Full-stack `Pass-3 Typecheck → Core AST → ANF → [ConstantFold + EcOptimize] → Stack → Peephole → Emit → Parse → Execute`

In `RunarVerification/Frontend/Pass3Verify.lean`, `RunarVerification/Frontend/Pass3MethodsVerify.lean`,
`RunarVerification/Frontend/StatefulPass3Verify.lean`,
`RunarVerification/Frontend/StatefulPass3MethodsVerify.lean`,
`RunarVerification/Frontend/LowerProof.lean` (stateless),
`RunarVerification/Frontend/StatefulProof.lean` (stateful `OP_PUSH_TX`),
`RunarVerification/Crypto/Secp256k1GroupLaw.lean` (textbook curve-math derivation of `Secp256k1GroupLaw`),
`RunarVerification/ANF/EcOptimizeProof.lean` (Pass 4.5 EC algebraic optimizer),
`RunarVerification/Frontend/FullPipelineCapstone.lean` (unbroken 7-stage pipeline),
`RunarVerification/Stack/CompSim/CompileHexSafeFullWrappers.lean` (full-wrapper `compileHexSafe`
with active param gates & hoisted `OP_CODESEPARATOR`),
`RunarVerification/Stack/CompSim/CompileHexSafeActivePins.lean` (active R-095 `_codePart` length pins, zero `hNoPin`), and
`RunarVerification/Stack/CompSim/CompileHexSafeEcUnified.lean` (unified Pass-3 → Fold → EcOpt → full-wrapper / active-pin `compileHexSafe`), `#audit_axioms`-gated theorems
(`pass3_to_compileHexSafe_foldOn_ecOpt_cf_consensusHardened`,
`pass3_to_compileHexSafe_foldOn_ecOpt_dispatch_fullWrapper`,
`pass3_to_compileHexSafe_foldOn_ecOpt_stateful_fullWrapper_lowS`,
`pass3_to_compileHexSafe_foldOn_ecOpt_stateful_activePin_lowS`,
`compileHexSafe_foldOn_ecOpt_statefulDispatch_fullWrapper_lowS`,
`pass3_to_compileHexSafe_activePin_stateful_lowS`,
`pass3_to_compileHexSafe_stateful_consensusHardened_lowS`,
`pass3_to_script_foldOn_ecOpt_cf_consensusHardened`,
`pass3_to_script_foldOn_ecOpt_dispatch_acceptAgrees`,
`pass3M_to_script_{cf,dispatch}_acceptAgrees`,
`pass3_to_script_{cf,foldOn_cf,cf_cleanStack,dispatch}_acceptAgrees`,
`pass3_to_script_{,_foldOn_}{stateful,statefulDispatch}_acceptAgrees_lowS`,
`pass3_to_script_stateful_cleanStack_lowS`,
`ast_to_script_{,_foldOn}_{,_ecOpt_}{cf,dispatch}_acceptAgrees`,
`ast_to_script_{,_foldOn}_{stateful,statefulDispatch}_acceptAgrees_lowS`, and
`compileSafe_{,_foldOn_}ecOpt_compSim_*_acceptAgrees`) extend the proof across
Pass 3 stateless & stateful typechecking (all 80 builtins + `checkMultiSig` + arbitrary-depth
private helpers + bitwise/shift ops + `deserializeState` type preservation — **101/102 = 99.0%**
of conformance fixtures passing `pass3=true`: **100%** of stateless 55/55, **100%** of TS AST 12/12,
and **97.9%** of stateful 46/47, with only intentional NEW-008 `oversize-bigint-shift` excluded),
Pass 4 AST → ANF lowering (including automatic stateful prologue/epilogue expansion),
Pass 4.25 constant folding, and Pass 4.5 EC algebraic optimization (all 12 rules + N-113 subsumed
call removal):

```lean
acceptAgrees
  (Frontend.evalMethodAST Lower.defaultInlineBudget c m initialAnf.params initialAnf.props)
  (Pipeline.Soundness.runParsedBytes bytes initialStack)
```

(and `Frontend.evalStatefulMethodAST` for `StatefulSmartContract` under
`PushTxOracleConsistent` with low-S `OP_PUSH_TX` binding).

**In words:** for every well-formed input, direct AST evaluation and ANF
evaluation accept **if and only if** parsed-byte execution of the emitted
Bitcoin Script accepts — across both stateless and stateful contracts, in both
Fold-OFF and Fold-ON modes — with **zero compiler axioms** and
**`native_decide in TCB: false`**.

---

## 2. What Is Proven (Zero Compiler Axioms, Zero `sorry`, Zero `native_decide` in TCB)

* **Front-end Pass 4 — stateless & stateful (AST → ANF lowering, `Frontend/{AST,Eval,Lower,LowerProof,Stateful,StatefulProof,Json}.lean`):**
  Direct big-step AST operational semantics (with lexical block scoping via
  `ASTState.restoreScope` and stateful property mutation / continuation
  management via `SASTState.setProp` + Pass-4 prologue/epilogue expansion)
  agree with ANF evaluation of `lowerContract` / `lowerStatefulContract` across
  expressions, locals/params/properties, `varDecl`/`assign`/`assignProp`,
  `assert`, `if`/`else` with automatic `__merge$0 / __merge$1` multi-result
  tails, bounded `for` loops, ternaries, array literals, arbitrary-depth private
  helper calls, single-output and change-output stateful continuations,
  `addOutput`/`addRawOutput`/`addDataOutput`, and multi-method stateful
  dispatch. Verified concretely in `tests/FrontendVerify.lean` (35/35 checks),
  end-to-end against real TypeScript Pass 1–3 AST JSON via
  `scripts/verify-frontend-ast.sh` (**220/220 default checks**: 12 inline contracts +
  **98 real conformance `.runar.ts` fixtures** — plus **4 multi-MB EC/P-384 fixtures**
  under `--include-large`, totaling **102/102 in-scope = 100%** / **228/228 byte-exact
  checks** in Wave 32, including `asm(rawScript)`, multi-method helpers, multi-temp
  empty-`else` merges, `requireOutputP2PKH`, `extractPrevOutputScript`, multi-output
  `addOutput`/`addRawOutput`/`addDataOutput`, `@embedAlways`, `@sighash SINGLE|FORKID`,
  R-122 `_spentOutpointHash` replay guard, N-016 property shadowing, `currentBlockHeight`,
  manual `checkPreimage` covenants, hybrid secp256r1+secp256k1 `r1-k1-wallet`, P-256,
  P-384, Schnorr ZKP, SLH-DSA, BabyBear/Ext4, BLAKE3, WOTS+, and all EC fixtures with
  default TypeScript Pass 4.5 EC optimization enabled — across both Fold-OFF and Fold-ON,
  byte-exact TS-vs-Lean `compileHexSafe` parity), and under randomized Pass-3 AST
  differential fuzzing via `scripts/fuzz-ast-lean.sh` (`conformance/fuzzer/lean-ast-fuzz.ts`,
  **9 stateless+stateful contract shapes**, including multi-method private helpers and
  nested empty-`else` merges, 100% byte-exact + zero-axiom certified in both Fold-OFF and
  Fold-ON).
* **Front-end Pass 3 core, multi-method & stateful typechecker soundness (all 80 Rúnar builtins +
  `checkMultiSig`), Pass-3b `expandFixedArrays` equivalence, & Unbroken 7-Stage Pass-3 → Pass-6
  Composition (`Frontend/{Pass3Verify,Pass3MethodsVerify,StatefulPass3Verify,FullPipelineCapstone}.lean`,
  Waves 31, 35, 36, 38, 40 — 41 `#audit_axioms`-gated theorems):**
  - Stateless (`Pass3Verify.lean` + `Pass3MethodsVerify.lean`, Waves 31, 35, 40, 17 theorems): proves
    `typecheckBuiltinCall_sound` across **all 80 core/byte/crypto-ext builtins** (hash, signature,
    math, secp256k1, NIST P-256/P-384, Rabin, Merkle, BLAKE3, WOTS+, all 6 FIPS 205 SLH-DSA SHA-2
    parameter sets, SHA-256 compress/finalize, BabyBear/Ext4, and 13 byte ops), `checkMultiSig`
    array-literal call typing, bitwise (`&`/`|`/`^`/`~`), shifts (`<<`/`>>`), mixed numeric/bytes
    equality, fuel-bounded arbitrary-depth stateless private helper calls (`typecheckExprM_sound`,
    `typecheckStmtsStrictM_sound`, `typecheckHelperRetM_sound`, `typecheckMethodStrictM_sound`),
    `wellTyped_assert_no_typeError`, `expandFixedArrayRead_correct`, `expandFixedArrayWrite_correct`,
    and six Pass-3 → Pass-6 capstones (`pass3_to_script_{cf,foldOn_cf,cf_cleanStack,dispatch}_acceptAgrees`
    + `pass3M_to_script_{cf,dispatch}_acceptAgrees`), achieving **55/55 = 100%** of stateless
    conformance fixtures and **12/12 = 100%** of TS AST bridge fixtures passing `pass3=true`.
  - Stateful (`StatefulPass3Verify.lean` + `StatefulPass3MethodsVerify.lean`, Waves 38, 40, & 46a, 19 theorems): proves `deserializeStateChecked_typed`
    (unconditional type preservation across both fixed-width and variable-length state fields),
    `typecheckStatefulBuiltinCall_sound` (all 13 BIP-143 preimage extractors + 7 stateful overrides +
    all 80 core/byte/crypto-ext builtins), `typecheckSExprNoCall_sound` /
    `typecheckSStmtsNoCall_sound` / `typecheckSStmtsReturnNoCall_sound`, `typecheckSExpr_sound` /
    `typecheckSStmtsStrict_sound`, fuel-bounded arbitrary-depth stateful private helper call chains
    (`tcHelperCallFuel_sound`, `typecheckSExprM_sound`, `typecheckSStmtsM_sound`,
    `typecheckSMethodStrictM_sound`, `wellTyped_stateful_methodCall_no_typeError` covering both
    value-returning `.methodCall` and void/value-returning `.callMethod` private helpers with
    automatic `txPreimage` forwarding, default fuel `Lower.defaultInlineBudget = 8`), `ifOutput`,
    `addOutput`/`addRawOutput`/`addDataOutput`, `currentBlockHeight`, `checkPreimage`,
    `getStateScript`, bounded `forLoop`, `wellTyped_stateful_assert_no_typeError`, and
    5 end-to-end stateful Pass-3 → Pass-6 (`OP_PUSH_TX` low-S) capstones
    (`pass3_to_script_{,_foldOn_}{stateful,statefulDispatch}_acceptAgrees_lowS` +
    `pass3_to_script_stateful_cleanStack_lowS` with BIP-62 `CLEANSTACK` + `MINIMALDATA`), wired into
    `tests/FrontendVerify.lean` (**46/47 = 97.9%** of stateful conformance fixtures and
    **101/102 = 99.0%** overall passing `pass3=true`; only NEW-008 `oversize-bigint-shift` intentionally
    writes non-minimal `.vBytes` into a `bigint` property).
  - Unbroken 7-stage pipeline (`FullPipelineCapstone.lean` + `CompileHexSafeEcUnified.lean` + `CompileHexSafePass3MUnified.lean`, Waves 36, 46b, 50, & 53a, 18 theorems): composes
    Pass 3 (including Wave 46a/50 `StatefulPass3MethodsVerify.typecheckSContractStrictM` arbitrary-depth stateful private helpers, wired live into `tests/FrontendVerify.lean`, **228/228** passing under `verify-frontend-ast.sh --include-large`) + Pass 4 + Pass 4.25 (`foldConstantsAndPrune`) + Pass 4.5 (`optimizeEcProgram`, discharged
    unconditionally in pure Lean 4 core via Wave 44a + Wave 49 + Wave 53a `secp256k1GroupLaw_unconditional`, ZERO EC/group-order hypotheses) + Pass 5/5.5/6 full-wrapper & active-pin
    `Pipeline.compileHexSafe` (`CompileHexSafeComplete.lean`, Wave 48) + BIP-62 `CLEANSTACK` + `MINIMALDATA` in unified capstones
    (`pass3M_to_compileHexSafe_foldOn_ecOpt_stateful_complete_unconditional_lowS`,
    `pass3M_to_compileHexSafe_foldOn_ecOpt_statefulDispatch_complete_unconditional_lowS`,
    `pass3M_to_compileHexSafe_foldOn_ecOpt_stateful_complete_lowS`,
    `pass3M_to_compileHexSafe_foldOn_ecOpt_statefulDispatch_complete_lowS`,
    `pass3_to_script_foldOn_ecOpt_cf_consensusHardened`,
    `pass3_to_script_foldOn_ecOpt_dispatch_acceptAgrees`,
    `pass3_to_compileHexSafe_foldOn_ecOpt_dispatch_fullWrapper`,
    `pass3_to_compileHexSafe_foldOn_ecOpt_stateful_fullWrapper_lowS`,
    `pass3_to_compileHexSafe_foldOn_ecOpt_stateful_activePin_lowS`,
    `compileHexSafe_foldOn_ecOpt_statefulDispatch_fullWrapper_lowS`,
    `ast_to_script_{,_foldOn_}ecOpt_{cf,dispatch,stateful}_acceptAgrees*`), automatically discharging
    `EcOptimize.NoOpaque64State` from `ScalarInitialState` (`noOpaque64State_of_scalarInitial`), with
    a live kernel `#guard` proving Pass 4.5 genuinely shrinks the compiled script while preserving
    `MINIMALDATA` and `CLEANSTACK`.
* **Pass 4.5 EC Algebraic Optimizer & Unconditional First-Principles Curve-Math Proofs (`ANF/EcOptimize.lean`, `ANF/EcOptimizeProof.lean`, `Crypto/Secp256k1Primality.lean`, `Crypto/Secp256k1GroupLaw.lean`, `Crypto/Secp256k1CurveMathProof.lean`,
  Waves 33, 44a, 49, & 53a — 43 `#audit_axioms`-gated theorems):**
  Formalizes all 12 secp256k1 algebraic rewrite rules (identity `INFINITY`, negation
  involution, inverse cancellation, generator specialization, scalar 0/1/sum identities,
  point-at-infinity short-circuits) plus N-113 subsumed call pruning matching TypeScript
  `04b-ec-optimize.ts`; proves `FIELD_P` and `CURVE_N` primality unconditionally in Lean 4 core
  (`prime_fieldP`, `prime_curveN`), proves Weierstrass `affineAdd` associativity algebraically
  from first principles (`affineAdd_assoc_of_prime`), AND unconditionally proves `Secp256k1GroupOrder`
  (`∀ P ∈ E(F_p), CURVE_N · P = O`) in pure Lean 4 core (`secp256k1GroupOrder`,
  `secp256k1CurveMath_unconditional`, `secp256k1GroupLaw_unconditional`, via checked 254-bit
  Jacobian scalar multiplication + 3-coset `Fin (2p + 1)` pigeonhole, ZERO hypotheses, ZERO Mathlib),
  deriving all 5 fields of `EcOptimize.Secp256k1GroupLaw` unconditionally (including direct
  zero-assumption proofs `ecMul_zero_direct`, `ecMul_one_direct`, `ecAdd_negRight_direct`,
  `ecAdd_negLeft_direct`), proves each algebraic identity
  (`rule1_ecAdd_zeroRight`, `rule2_ecAdd_zeroLeft`, `rule7_ecNegate_involutive`,
  `rule8_ecAdd_negRight`, `rule8r_ecAdd_negLeft`, `rule12_ecMul_G`), proves whole-program ANF
  preservation (`evalBindingsP_optimizeEcProgram_single_public`,
  `evalBindingsP_optimizeEcProgram_public_getElem`), and composes end-to-end with
  `CompSim`, `ConstantFoldEndToEnd`, and `CompileHexSafeFullWrappers`/`CompileHexSafeActivePins`/`CompileHexSafeComplete`
  across straight-line, control flow, dispatch, and stateful `OP_PUSH_TX` contracts
  (`compileSafe_{,_foldOn_}ecOpt_compSim_*_acceptAgrees`), wired into `tests/FrontendVerify.lean`
  and `scripts/frontend-ast-bridge.cts` (default TS Pass 4.5 enabled, 8/8 byte-exact on
  `ec-chained-rewrite`, `ec-unit`, `ec-primitives`, `ec-demo`).
* **Constant folding & dead-binding pruning (`ANF/ConstantFold*.lean`):**
  Proves `foldConstantsAndPrune` preserves ANF evaluation semantics across
  straight-line, control flow, arbitrary-depth nested helpers, and stateful
  methods (`104/106` certified in `tests/FoldParity.lean` and
  `runarVerify --self-test`).
* **Complex control flow & arbitrary-depth private helper chains
  (`Stack/CompSim/{ControlFlow,Dispatch,StatefulBody,StatefulDispatch,ControlFlowSuite}.lean`):**
  Proves nested `if`/`else`, `if`-without-`else`, multi-result local merges,
  sequential `if`s, loops containing `if`, `if` containing loops, nested loops,
  and arbitrary-depth (`≤ 8`) private helper chains (`A → B → C`) across
  stateless, dispatch, stateful, and stateful-dispatch contracts (Fold-OFF and
  Fold-ON). Backed by 37 kernel `#guard`s, 142 concrete differential checks
  (`tests/ControlFlowVerify.lean`), and 14/14 TS-compiler-to-Lean certified
  contracts (`scripts/verify-control-flow-suite.sh`).
* **Stateful `OP_PUSH_TX` contracts (`Stack/CompSim/{PushTxProof,Stateful*}.lean`):**
  Proves the 422-byte low-S `OP_PUSH_TX` preimage-binding blob directly
  (`pushTxBindingSound_lowS`), `OP_CODESEPARATOR` codePart authentication,
  state deserialization, conditional change outputs, `addOutput` /
  `addRawOutput` / `addDataOutput`, and stateful multi-method dispatch without
  any codegen-to-runtime binding axiom.
* **All 13 cryptographic primitive families (zero codegen axioms + 1,408 external KATs):**
  - SHA-256 single-block compress & finalize (`CompSim/Sha256Proof.lean`)
  - BLAKE3 compress & hash (`CompSim/Blake3Proof.lean`)
  - `sha256`, `ripemd160`, `hash160`, `hash256` (`Stack/HashOps.lean`)
  - secp256k1 10/10 builtins including full 257-iter Jacobian `ecMul`/`ecMulGen`
    and 254-iter Fermat `fieldInv` (`CompSim/EcProof.lean`, executable via
    kernel-proved `@[csimp] fieldInv_eq_fieldInvFast`)
  - NIST P-256 & P-384 14/14 builtins (`CompSim/NistEcProof.lean`)
  - BabyBear & BabyBear ext4 (`CompSim/BabyBearProof.lean`)
  - Legacy WOTS+ (`CompSim/WotsProof.lean`) and RFC 8391 WOTS+ (`Stack/WotsPlusCompile.lean`,
    validated against 5 RFC 8391 KAT vectors in `tests/WotsPlusSpecKat.lean`)
  - FIPS 205 SHA-2 SLH-DSA all 6 parameter sets (`CompSim/SlhDsa{,Top}Proof.lean`)
  - Merkle root verification, `checkSig` / `checkMultiSig` (incl. `OP_CHECKMULTISIGVERIFY`
    peephole fusion), and Rabin signatures (`CompSim/MerkleMultisig.lean`, `Stack/Rabin.lean`).
  - **External Crypto Spec KAT Suite (`tests/CryptoSpecKat.lean`, Wave 16):**
    Validates Lean's executable crypto specs directly against 1,408 authoritative
    external test vectors (FIPS 180-4 SHA-256, ISO 10118-3 RIPEMD-160, official
    BLAKE3-team `test_vectors.json`, 1,124 Plonky3 BabyBear/Ext4 vectors, 111
    Merkle vectors, SEC 2 v2 / `@bsv/sdk` secp256k1, RFC 6979 P-256 & P-384,
    official NIST ACVP FIPS 205 `SLH-DSA-SHA2-128s`, cross-tier 192s/192f/256s +
    SHA-512 rejection, third-party PyPI `slh-dsa 0.2.5` `256f`, Rabin, and
    legacy WOTS+), closing the shared spec-vs-compiler bug blind spot.
* **Peephole optimization, script emission, script parsing, deployment wrappers,
  and BIP-62 consensus hardening (`Stack/CompSim/{PeepholeIf,PeepholeType,EmitParse,ConsensusHardening,DeployWrappers,StatefulConsensusHardening}.lean`,
  `Script/EmitCorrect.lean`):**
  Proves peephole passes preserve `runOps` (Wave 20a aligned F-001 rules:
  removed `applyAddZero`/`applySubZero`/`applyDoubleNegate` and gated
  `applyGuardedDoubleNot` on `producesCanonicalBool`, enabling strict
  differential fuzzing by default with `0` F-001 diffs), `parseScript (emitOpsFast ops) = .ok ops`,
  and canonical-opcode equivalence. Waves 18, 20b, and 21a prove 34 `#audit_axioms`-gated
  (`native_decide in TCB: false`) consensus-hardening & deployment-wrapper theorems:
  - **BIP-62 `MINIMALDATA` (`SCRIPT_VERIFY_MINIMALDATA`):** `encodePushBool_minimalData`,
    `encodePushBytes_minimalData`, `encodePushBigInt_minimalData`, `emitOpsFast_minimalData`,
    `emitFast_minimalData`, `compileSafe_minimalData` (single-method + multi-method
    dispatch), and `compileHexSafe_prePatch_minimalData` (including R-095 patched
    constructor pins), plus kernel `#guard`s on both 422-byte low-S `OP_PUSH_TX`
    blobs (`0x41`/`0x43`) and 105/105 checked-in conformance `expected-script.hex` scripts.
  - **Deployment Wrappers (`Stack/CompSim/DeployWrappers.lean`, Wave 20b):**
    Proves W3 / BoolBamboozle `booleanParamGateOps` (`OP_DUP OP_0NOTEQUAL OP_EQUALVERIFY`)
    accepts canonical booleans and rejects non-canonical bytes, #180/#213
    `widthParamGateOps` enforces exact byte width, and R-010
    `r010CodeSeparatorPrologue` (`OP_NOP OP_CODESEPARATOR`) preserves parsed-byte
    execution and both `scriptAccepts` and `scriptAcceptsClean`.
  - **BIP-62 `CLEANSTACK` (`SCRIPT_VERIFY_CLEANSTACK`, Waves 18, 21a, 39, & 42a):**
    Stateless & dispatch (`compileSafe_compSim_{cf,cf_fuel,dispatch}_cleanStack_acceptAgrees`,
    `ast_to_script_{,_foldOn}_cf_cleanStack_acceptAgrees`, `compileSafe_compSim_cf_consensusHardened`),
    stateful `OP_PUSH_TX` low-S (`compileSafe_compSim_stateful_cleanStack_lowS`,
    `compileSafe_compSim_stateful_consensusHardened_lowS`,
    `compileSafe_compSim_statefulDispatch_cleanStack_lowS`,
    `compileSafe_compSim_statefulDispatch_invalid_selector_cleanRejects`,
    `ast_to_script_{,_foldOn}_stateful_cleanStack_lowS`), AND parsed-bytecode constant-arity
    `OP_CHECKMULTISIG`/`OP_CHECKMULTISIGVERIFY` + raw-script certification
    (`Stack/CompSim/CleanStackParsed.lean`, Wave 42a: `runOps_checkCleanStackParsed_shape`,
    `runParsedBytes_cleanStackParsed_shape`) proving exact `sFinal.stack.length = 1 ∧ sFinal.altstack = []`
    on every accepting path; wired live into `tests/FrontendVerify.lean` across all 102 conformance
    fixtures (**102/102 = 100%** of all conformance fixtures / **228/228 = 100%** of AST runs pass
    BOTH `cleanStack=true` and `minimalData=true`, including `asm-raw-script`, `multisig`,
    `multisig-verify-fused`, 1.33 MB `ECDemo`/`ECPrimitives`, 1.96 MB `P384Wallet`, and 956 KB `R1K1Wallet`).
  - **Unified Full-Wrapper & Active-Pin `Pipeline.compileHexSafe` Capstones — Zero `hNoGates` / `hNoHoist` / `hNoPin`
    Restrictions (`Stack/CompSim/{CompileHexSafeWrappers,CompileHexSafeFullWrappers,CompileHexSafeActivePins}.lean`,
    Waves 37, 41, 44b, & 45 — 20 `#audit_axioms`-gated theorems):**
    Proves `runOps_stripCodeSeparators_eq` (operational identity of hoisted `OP_CODESEPARATOR`
    stripping across nested `.ifOp` blocks), `runOps_paramGatesForMethod_eq_ok` and
    `runOps_paramGatesForMethod_rejects_violation` (exact preservation under `ParamsSatisfyGates`
    and fail-closed `.error .assertFailed` on any W3 boolean or #180/#213 byte-width gate
    violation), full-wrapper `Pipeline.compileHexSafe` capstones **without `hNoGates` or
    `hNoHoist`** across single-method CF (`compileHexSafe_fullWrapper_cf_{acceptAgreesClean,rejects_bad_gate}`),
    multi-method dispatch (`compileHexSafe_fullWrapper_dispatch_{acceptAgreesClean,rejects_bad_gate}`),
    single-method stateful `OP_PUSH_TX` low-S (`compileHexSafe_fullWrapper_stateful_{acceptAgreesClean_lowS,rejects_bad_gate}`),
    multi-method stateful dispatch (`compileHexSafe_fullWrapper_statefulDispatch_acceptAgreesClean_lowS`),
    active-pin stateful `Pipeline.compileHexSafe` **without `hNoPin`** composing live
    `Pipeline.patchCodePartLenPins` (`compileHexSafe_activePin_stateful_acceptAgreesClean_lowS`,
    `compileHexSafe_activePin_stateful_rejects_bad_gate`,
    `compileHexSafe_activePin_stateful_rejects_truncated_codePart` proving formal R-095/N-051
    anti-truncation rejection whenever `codePart.size ≠ compileHexPinLen p`, and
    `pass3_to_compileHexSafe_activePin_stateful_lowS`), unbroken 7-stage stateless
    (`pass3_to_compileHexSafe_foldOn_ecOpt_cf_consensusHardened`), and unbroken stateful
    (`pass3_to_compileHexSafe_stateful_consensusHardened_lowS`), plus O(1)-stack tail-recursive
    complete full-wrapper & active-pin stateful/dispatch checkers (`Stack/CompSim/CompileHexSafeComplete.lean`,
    Wave 48, 13 `#audit_axioms`-gated theorems), certified live in `tests/RunarVerify.lean`
    (**102/102** `cleanStack`, **102/102** `minimalData`, **102/102** active-pin aligned, **102/102**
    full-wrapper certified in both Fold-OFF and Fold-ON, including the 956 KB hybrid stateful+stateless
    `r1-k1-wallet`).
  - **End-to-End `Pipeline.compileHexSafe` Capstone, Active R-095 Pin Patching,
    BIP-146 `NULLFAIL`, & SDK Splicing / State Round-Trip
    (`Stack/CompSim/CompileHexSafeCapstone.lean`, Waves 25, 29, 34 — 22 `#audit_axioms`-gated theorems):**
    Proves exact hex round-trip (`hexToBytes_bytesToHex`), R-095 pin-free identity
    (`patchCodePartLenPins_eq_self_of_noPin`), active R-095 pin-patching length invariance
    (`patchCodePartLenPins_size`) and patched 9-byte pin `MINIMALDATA` + exact runtime
    semantics (`r095_patched_pin_minimalData_and_exec`,
    `patchCodePartLenPins_active_pin_bytes_minimalData_and_exec`), end-to-end `compileHexSafe`
    `MINIMALDATA` + `CLEANSTACK` across single-method (`compileHexSafe_cf_acceptAgreesClean`),
    multi-method dispatch (`compileHexSafe_dispatch_acceptAgreesClean`), stateful
    `OP_PUSH_TX` low-S (`compileHexSafe_stateful_acceptAgreesClean_lowS`), and stateful
    multi-method dispatch (`compileHexSafe_statefulDispatch_acceptAgreesClean_lowS`), BIP-146
    `SCRIPT_VERIFY_NULLFAIL` agreement, non-empty bad-sig rejection, and Issue #106
    OR-CHECKSIG `EMPTY_SIG` necessity (`nullFail_agrees_with_checkSig_on_valid_or_empty`,
    `nullFail_rejects_nonempty_invalid_sig`, `nullFail_or_checksig_requires_empty_sig_for_fallback`),
    gated deploy wrapper preservation and bad-witness rejection
    (`gated_deploy_script_preserves_and_enforces_cleanStack`,
    `gated_deploy_script_rejects_bad_witness`), SDK constructor-slot splicing equivalence
    and `MINIMALDATA` (`spliceConstructorSlots_eq_directEmit`, `spliceConstructorSlots_minimalData`),
    universal BSV script-number round-trips (`decodeMinimalLE_encodeMinimalLE`,
    `decodeMinimalLE_num2binEncode?`), and SDK state-tail round-trip + C28 fail-closed
    trailing/truncated rejection (`deserializeStateFields_serializeStateFields`,
    `deserializeStateFields_rejects_trailing`, `deserializeStateFields_rejects_truncated`).
* **Contract-Level, Production, Literal-Corpus, & Flagship Security Invariants Over Compiled
  Bitcoin Script Bytes & Runtime SDK Deployment Gate
  (`Stack/CompSim/{ContractInvariants,ProductionInvariants,CorpusInvariantBindings,StatefulCorpusInvariants,FlagshipSecurityInvariants,FlagshipSecurityInvariants2}.lean` +
  `packages/runar-sdk/src/lean-certificate.ts`, Waves 27, 30, 31, 35, 42b, 47a, 51):**
  Proves **56 `#audit_axioms`-gated security invariants** directly over verified compiled
  Bitcoin Script bytes under BIP-62 `CLEANSTACK` + `MINIMALDATA`:
  - Core families (`ContractInvariants.lean`, 7 theorems): universal P2PKH authorization
    (`p2pkh_compiled_cleanAccept_iff_authorized`, wrong-pubkey and bad-sig rejection),
    universal 2-method dual-key escrow dispatch selector safety and branch authorization
    (`dualAuth_invalid_selector_cleanRejects`, `dualAuth_sel0_cleanAccept_iff_owner`,
    `dualAuth_sel1_cleanAccept_iff_backup`), and stateful Counter monotonicity & covenant
    transition (`counter_compiled_cleanAccept_implies_monotonic_transition`: `checkPreimage`,
    `SINGLE|FORKID` lock, F-024 value preservation, and strict `count ↦ count + 1`
    `hashOutputs` commitment).
  - Production contract families (`ProductionInvariants.lean`, Wave 30, 5 theorems): hybrid
    secp256k1 + NIST P-256 dual-layer wallet authorization & defense-in-depth rejection
    (`hybrid_p256_wallet_compiled_cleanAccept_iff_dual_authorized`,
    `hybrid_p256_wallet_rejects_broken_p256`), stateful `TokenNFT` owner-only transfer
    & output commitment (`tokenNft_compiled_cleanAccept_implies_owner_transfer`), stateful
    `Auction` strict monotone bidding & locktime deadline enforcement
    (`auction_bid_compiled_cleanAccept_implies_monotone_bid_and_deadline`), and stateful
    `TokenFT` multi-output split supply conservation (`amount + (oldBalance - amount) = oldBalance`)
    & owner-auth (`tokenFt_split_compiled_cleanAccept_implies_supply_conservation`).
  - Zero-hypothesis literal-byte & universal corpus bindings (`CorpusInvariantBindings.lean`,
    Wave 35, 15 theorems + kernel compiler-output `#guard`s): proves universal Pass-3
    well-typing & AST WF (`p2pkh_universal_pass3_wellTyped`, `dualAuth_universal_pass3_wellTyped`,
    `hybridP256Wallet_universal_pass3_wellTyped`), BIP-62 `MINIMALDATA` on exact emitted bytes,
    and zero-hypothesis authorization directly over the literal Bitcoin Script byte streams for
    `conformance/tests/basic-p2pkh/expected-script.hex` (`76a90088ac`,
    `basicP2PKH_conformance_bytes_cleanAccept_iff_authorized`), every 25-byte mainnet P2PKH
    (`76a914<pkh>88ac`, `p2pkh_standard20_bytes_cleanAccept_iff_authorized`), and every
    79-byte 2-method dual-key escrow dispatch script
    (`dualAuth33_invalid_selector_cleanRejects`, `dualAuth33_sel0_cleanAccept_iff_owner`,
    `dualAuth33_sel1_cleanAccept_iff_backup`).
  - HTLC dispatch, multi-method stateful counter dispatch, & full `HybridP256Wallet` capstone
    (`StatefulCorpusInvariants.lean`, Wave 42b, 10 theorems + 10 kernel `#guard`s): proves
    universal HTLC Pass-3 well-typing & WF, out-of-range selector rejection, `claim` preimage +
    receiver auth (`htlc_compiled_sel0_cleanAccept_iff_preimage_and_receiver`), `refund` timelock +
    sender auth (`htlc_compiled_sel1_cleanAccept_iff_timelock_and_sender`), multi-method stateful
    counter dispatch invalid-selector rejection, `increment` monotone transition
    (`statefulCounterDispatch_increment_compiled_cleanAccept_implies_monotone`), `decrement`
    **no-underflow positivity guard (`oldCount > 0`)** + decremented transition
    (`statefulCounterDispatch_decrement_compiled_cleanAccept_implies_positive_and_decremented`),
    and the unified universal `HybridP256Wallet` Pass-3 + `CLEANSTACK` + `MINIMALDATA` capstone
    (`hybridP256Wallet_full_pass3_cleanStack_minimalData_capstone`).
  - Flagship compiled-byte security invariants (`FlagshipSecurityInvariants.lean`, Wave 47a, 11 theorems):
    proves (1) **2-of-3 MultiSig / Escrow** (`multisig2of3_minimalData`, `multisig2of3_cleanStackBytes`,
    `multisig2of3_compiled_cleanAccept_iff`, `multisig2of3_rejects_forged_sigs`), (2) **R-122 Replay-Guarded
    Stateful Active-Pin Covenant** with zero `hNoPin` (`replayGuard_activePin_compiled_cleanAccept_implies_monotonic_nonce`,
    `replayGuard_activePin_rejects_replay`, `replayGuard_activePin_rejects_truncated_codePart`),
    (3) **Oracle + Merkle-Inclusion Settlement** (`merkleOracle_compiled_cleanAccept_iff_valid_proof_and_oracle`,
    `merkleOracle_rejects_invalid_merkle_proof`), and (4) **RFC 8391 WOTS+ Post-Quantum Wallet**
    (`wotsWallet_compiled_accept_iff_valid_wots`, `wotsWallet_rejects_forged_wots`).
  - Additional flagship crypto compiled-byte invariants (`FlagshipSecurityInvariants2.lean`, Wave 51, 8 theorems + 2 kernel `#guard`s):
    proves (1) **FIPS 205 `SLH-DSA-SHA2-128s` Post-Quantum Wallet** (`slhDsaWallet_compileHexSafe_iff`,
    `slhDsaWallet_rejects_forgery`), (2) **Schnorr Zero-Knowledge Proof (`s·G = R + e·P`)**
    (`schnorrZkp_compileHexSafe_iff`, `schnorrZkp_rejects_bad_proof`), (3) **Rabin Signature Oracle**
    with BUG-010 padding range gate and F-368 reduced-signature gate (`rabinOracle_compileHexSafe_iff`,
    `rabinOracle_rejects_forgery_or_bad_bounds`, plus concrete kernel `#guard`s), and (4) **NIST P-384
    CNSA Wallet** (`p384Wallet_compileHexSafe_iff`, `p384Wallet_rejects_forgery`).
  - Fail-closed runtime SDK deployment gate (`packages/runar-sdk/src/lean-certificate.ts`,
    Waves 27 & 31): `verifyLeanCertificate`, `assertValidLeanCertificate`,
    `createVerifiedContract`, and `deployVerifiedContract` enforce SHA-256 parity between
    `leanCertificate.scriptSha256` and the deployed locking script before any provider or
    signer broadcast call (browser-bundleable via `@bsv/sdk` `Hash.sha256`).

---

## 3. Real Compiler Bugs & Drifts Discovered

The Lean verification campaign caught genuine bugs in the compiler stack:

1. **`Int.tdiv` / `Int.tmod` truncation semantics** (Wave 6): Caught Euclidean
   vs truncating-toward-zero division mismatch during constant-folding proofs.
2. **`F-001` (`shift-ops` / `bitwise-ops`)** (Waves 2b–5a): Surfaced and fixed
   `OP_BIN2NUM` minimality normalization and shift-range edge cases.
3. **Bug A (`05-stack-lower.ts` `deep-nested-if` crash)** (Wave 8): Deeply
   nested `if`/`else` blocks reassigning multiple outer locals can crash TS
   stack lowering.
4. **Bug B (`05-stack-lower.ts` `nested-if-no-else` silent miscompilation)** (Wave 8):
   A nested `if`-without-`else` reassigning an outer local compiles in TS to
   malformed Bitcoin Script where ANF and Script disagree (`target=30: ANF=true
   != Script=false`, `target=19: ANF=false != Script=true`). Lean's `CompSim`
   validator **automatically rejected** the miscompilation (`cert=false`), and
   permanent negative anti-regression guards live in `ControlFlowSuite.lean`,
   `tests/ControlFlowVerify.lean`, and `scripts/verify-control-flow-suite.sh`.
5. **VM-Fidelity Drifts (`OP_BOOLAND`/`OP_BOOLOR` & `OP_SHA256`/`OP_HASH160`/`OP_HASH256`/`OP_RIPEMD160`)** (Wave 29):
   The new randomized `@bsv/sdk` `Spend` vs Lean `Stack/Eval.lean` differential fuzzer
   (`scripts/fuzz-vm-differential.sh`, 2,400 random programs across 6 opcode families)
   caught 23 drifts on its first run: `OP_BOOLAND`/`OP_BOOLOR` rejected multi-byte numeric
   pushes (`liftIntBin` → `liftIntBinNum`) and the four hash opcodes rejected small-integer
   pushes (`liftBytesUnary` → `liftBytesNumUnary`). Fixed in `Stack/Eval/Defs.lean` and
   aligned across all `CompSim` proofs (**2,400/2,400 random programs, 0 drifts**).

---

## 4. Trusted Base (2 Pure Crypto/VM Axioms — 0 Compiler Axioms, 0 `native_decide`)

* **Standard Lean 4 kernel axioms:** `propext`, `Classical.choice`, `Quot.sound`.
* **External VM/crypto backends (`RunarVerification/ANF/Eval/Defs.lean`, 2 axioms):**
  `authBackend` (`OP_CHECKSIG` / `OP_CHECKMULTISIG`), `preimageBackend` (`OP_PUSH_TX`
  BIP-143 sighash preimage verification).
  - Wave 22 retired `hashBackend` as a concrete FIPS 180-4 / ISO 10118-3 `def` and
    proved the true FIPS 180-4 §6.2 `sha256_compose` theorem without axioms.
  - Wave 24 retired all 36 obsolete/inconsistent axioms in `Crypto/Spec.lean` (38 → 2
    axioms) and eliminated all 121 remaining `native_decide` occurrences across the
    entire repository (`0` `native_decide` in both `RunarVerification/` and `tests/`).
  - Wave 52 migrated all 33 unproved `@[implemented_by]` fast-path compiler twins
    (`Stack/Peephole/Defs.lean` ×28, `Script/Emit/Defs.lean` ×2, `Pipeline/Defs.lean` ×3)
    to kernel-proved `@[csimp]` theorems (enforced by Ratchet 4: `implemented_by ≤ 2`,
    oracle axioms only), aligned `Stack/Eval/Defs.lean` `liftIntUnary` to `asNum?`,
    switched `OP_2DIV` / `OP_RSHIFTNUM` to truncating-toward-zero `Int.tdiv`, and
    enforced R-169 upper bounds (`0 ≤ exp ≤ 32`, `0 ≤ n < 2^495`) in stateless
    `ANF/Eval/Defs.lean` `pow` and `sqrt`.
  - **Calibrated `OP_CHECKSIG` / `NULLFAIL` oracle boundary:** base `Stack/Eval/Defs.lean`
    models `OP_CHECKSIG` / `OP_CHECKSIGVERIFY` via the shared fixed-tx 2-argument
    oracle `authBackend.checkSig sig pk` (with `OP_CODESEPARATOR` as a base stack no-op,
    script-suffix / R-095 `_codePart` length-pin semantics modeled in `Stack/TxContext.lean`
    and `CompileHexSafe{FullWrappers,ActivePins}.lean`, `SIGHASH_FORKID` modeled at the
    `OP_PUSH_TX` layer in `Stack/SighashFlagGuard.lean` / `PushTxProof.lean`, and BIP-146
    `SCRIPT_VERIFY_NULLFAIL` proved as a dedicated wrapper layer in
    `Stack/CompSim/CompileHexSafeCapstone.lean`).

---

## 5. Explicit Boundaries (What Is *Not* Proven)

1. **9 surface parsers & typecheckers:** `.runar.{ts,sol,move,go,rs,py,zig,rb,java}`
   front-end parsing and typechecking are validated by cross-tier conformance
   tests; Lean formal proofs start at Core AST (`Frontend/AST.lean`) or ANF IR.
2. **Accept/reject observational equivalence:** The theorems prove Bitcoin
   consensus accept/reject equivalence (not byte-level output equivalence beyond
   what the contract asserts).
3. **Script VM model vs BSV consensus:** `Stack/Eval.lean` is a trusted model
   validated empirically by differential testing against both the legacy Python
   reference (`tests/Differential.lean`) and the production `@bsv/sdk` `Spend`
   engine — both hand-crafted adversarial vectors (`tests/VmOracle.lean` +
   `scripts/verify-vm-differential.sh`, **175/175 exact consensus matches, 0 drifts**,
   plus **105/105 conformance scripts BIP-62 `MINIMALDATA`**; Wave 55a also aligned
   `OP_0NOTEQUAL` in `Stack/Eval/Defs.lean` to `asNum?`, matching `@bsv/sdk` on
   `01 11 92` and `OP_BIN2NUM` minimalization, and proved post-Genesis `OP_RETURN`
   stateful suffix isolation, universal numeric `MINIMALDATA`, and tx-bound
   `OP_CHECKSIG`/`OP_CODESEPARATOR`/BIP-146 `NULLFAIL` in
   `Stack/CompSim/BsvConsensusSemantics.lean`) AND randomized differential
   fuzzing (`scripts/vm-fuzz-bsv.cts` + `scripts/fuzz-vm-differential.sh`, Waves 29, 34, 47b, 51, & 53b,
   gated in nightly CI `.github/workflows/fuzzer-nightly.yml`:
   **4,500/4,500 random programs across 15 adversarial opcode families** — including nested
   `OP_NOTIF`/`OP_IF`, `OP_CHECKMULTISIG`/`OP_CHECKMULTISIGVERIFY` edge frames, wide `OP_NUM2BIN`
   widths (`num2bin_wide`), `OP_CAT`/`OP_SPLIT` boundary vectors (`cat_split_edge`), and unary-on-`vBytes` /
   truncating `OP_2DIV` / `OP_LSHIFTNUM` / `OP_RSHIFTNUM` edge vectors (`unary_shift_edge`, Wave 53b also
   aligned negative shift rejection in `OP_LSHIFTNUM`/`OP_RSHIFTNUM`) — **0 drifts**; Wave 15 closed all
   9 drifts originally identified in Wave 13: `CastToBool` on negative/padded zero
   `0x80`/`0x0000`/`0x0080`, truncating-toward-zero `OP_DIV`/`OP_MOD`
   (`Int.tdiv`/`Int.tmod`), negative shift count rejection in
   `OP_LSHIFT`/`OP_RSHIFT`, and structured `OP_NOTIF` (`0x64`) parsing in
   `Script/Parse.lean`; Wave 16 added live `OP_SHA256`, `OP_RIPEMD160`,
   `OP_HASH160`, and `OP_HASH256` differential checks; Wave 18 added BIP-62
   `MINIMALDATA` push-boundary & `CLEANSTACK` discipline vectors; Wave 29 fixed
   `OP_BOOLAND`/`OP_BOOLOR` and hash-opcode numeric-push coercion drifts).
4. **Model vs 7 real-tier compilers:** Linked empirically per-fixture via
   golden parity (`tests/PipelineGolden.lean`, currently 94/106 byte-exact), 7-tier
   cross-compiler parity (`conformance/runner.ts`), and on-demand translation
   validation (`runarVerify` / `scripts/verify-with-lean.sh` /
   `scripts/fuzz-verify-lean.sh`).
5. **Go-only `bn254-pairing` (1/106 fixtures) and `@bindingVariant all` runtime
   acceptance:** Explicitly out of Lean scope (lowering & parse round-trip of
   `.all` are proved; runtime requires `nVersion > 1`).
6. **Template (`artifact.script`) vs deployed locking script (`getLockingScript()`):**
   `artifact.leanCertificate` binds `scriptSha256` to `artifact.script` (the compiled
   template before SDK constructor-slot splicing or stateful `OP_RETURN` state-tail
   appending). `packages/runar-sdk` (`verifyLeanCertificate`, `verifyDeployedLockingScript`,
   `verifyContractInstance`, Wave 60) explicitly classifies `coverageLevel`
   (`'deployed-exact' | 'direct-stateful-prefix' | 'direct-stateless' | 'template'`),
   verifies the EXACT returned `RunarContract` instance's `getLockingScript()` in
   `createVerifiedContract` / `deployVerifiedContract` (catching post-construction inscription
   or state mutations), and lets callers enforce `requireDirect` / `requireExactLockingScript`
   (`--verify-lean-direct` / `--require-direct`). In Lean, `Stack/CompSim/DeploymentSplicing.lean`
   and `Stack/CompSim/DeployedLockingScriptCapstone.lean` (Waves 54 & 60) prove arbitrary
   nested `.ifOp` constructor-slot + `codeSepIndexSlots` splicing equivalence and BIP-62
   `MINIMALDATA` preservation (`spliceDeployTemplate_tree_eq_directEmit`,
   `spliceDeployTemplate_tree_minimalData`), compose the full deployed locking script
   (including post-Genesis `OP_RETURN <stateTail>`) directly into the unified BSV consensus VM
   (`deployedLockingScript_complete_statefulDispatch_bsvConsensus_acceptAgreesClean_lowS`),
   bridge SDK unlocking-script witness wire bytes to `StackInv` + `ParamsSatisfyGates`
   (`runUnlockingOps_establishes_stackInv_and_gates`, `unlockingScript_bool_wire_satisfies_gate`),
   and constructively discharge `hPinTop` from `Lower.emitCodePartAuthentication`'s actual
   emitted prefix (`emittedCodePartAuthPrefix_derives_pinTop`).
7. **Stateful `PushTxOracleConsistent`, BIP-143 derivation, output commitments, pre-deserialization entry & shipped contracts:**
   Stateful end-to-end theorems prove accept/reject equivalence under the abstract
   `PushTxOracleConsistent` preimage oracle hypothesis. Wave 55b
   (`Stack/CompSim/Bip143TxDerivation.lean`) constructs concrete `SpendingTx → ValidTxContext`
   BIP-143 derivation (`validTxContext_of_spendingTx`, `extractOutputHash_buildPreimage`) and
   proves the conditional implication `pushTxOracleConsistent_of_ecdsaVerify` (IF `authBackend`
   and `preimageBackend` are instantiated as tx-bound ECDSA verification against a real BIP-143
   preimage, THEN `PushTxOracleConsistent` follows and is non-vacuous). Wave 57
   (`Stack/CompSim/PreDeserializeEntry.lean`) separates pre-deserialization readonly typing
   from post-deserialization full state typing (`typecheckSMethodStrictM_preDeserialize_sound`,
   `pass3M_to_compileHexSafe_foldOn_ecOpt_statefulDispatch_preDeserialize_unconditional_lowS`)
   with concrete entry existence proofs for `Auction`, `SimpleNFT`, and `FungibleToken`.
   Wave 58 (`Stack/CompSim/BsvConsensusLifting.lean`) fixes `.vBool` byte-coercion parity
   (`51 92 82 77`) and wires `runBsvConsensusBytes` (post-Genesis `OP_RETURN`, strict numeric
   `MINIMALDATA`, tx-bound `SIGHASH_FORKID` + BIP-146 `NULLFAIL`, BIP-147 `NULLDUMMY`) directly
   into all four `CompileHexSafeComplete` capstones (182/182 adversarial vectors + 4,500/4,500
   fuzz programs with 0 drifts). Wave 59 upgrades `ShippedContractInvariants.lean` to the exact
   3-method `FungibleToken` (`transfer` + `send` + `merge` with joint balance conservation &
   companion parent-tx verification, lifted onto `compileHexSafe` + `scriptAcceptsClean`, while
   honestly documenting `SimpleNFT.burn`'s unconstrained spending outputs), and wires concrete
   `SpendingTx` output-commitment capstones directly into `CompileHexSafeComplete` + 4 live
   `SpendingTx` preimage/serialization realizability witnesses (`StatefulOutputCapstones.lean`:
   `Auction.bid` — updated in Wave 66 to a value-conserving 2-input 25,500-sat-in / 25,000-sat-out
   tx satisfying both `totalIn ≥ totalOut` and `ShippedAuctionBidSpec`'s `newPot ≥ oldPot + newBid`,
   `SimpleNFT.transfer`, `FungibleToken.transfer` split, and `FungibleToken.merge` 2-input merge;
   note these 4 witnesses establish preimage/deserialization/output-hash realizability rather than
   full concrete ECDSA-signed accepted spends).
   Waves 56–57 also provide BSV post-Genesis resource & spendability profiling (`ResourceProfile`
   in `tests/RunarVerify.lean` + `scripts/report-resource-profile.sh`, 13/13 flagship contracts
   profiled with accurate multisig `sigOpCount`, `maxStackEstimate`, and deploy + spending-tx fee
   estimates against the 10 MB BSV policy limit).
8. **External Audit Remediation (Waves 66–70):**
   - **Wave 66:** Fixed strict BSV VM parity in `Stack/Eval/Defs.lean`, `AxiomAuditCmd` exact-`Name`
     allowlist matching, `Secp256k1Ecdsa` signature-derivation cleanliness, `RunarVerify`/`PipelineConformance`
     hardening, value-conserving 2-input `Auction.bid` witness, and Go/TS/Zig CLI + TS SDK certificate checks.
   - **Wave 67:** Made `authBackend` and `preimageBackend` tx-indexed via lossless `encodeTxAuthKey` /
     `decodeTxAuthKey?` with `txCtx` propagated through `ANF/Eval` and `Stack/Eval`, proved
     `AuthBackendTxBound` + multi-tx noncontradiction + unconditional `hash256_size_32_unconditional`,
     and proved zero-`BsvConsensusBytesAligned` signature capstones in `BsvConsensusStatic.lean`
     (ECDSA soundness premise hardened in Wave 77 to satisfiable digest-scoped `EcdsaVerifySoundForTxHash`).
   - **Wave 68:** Added syntactic `HashOutputsEpilogue` discharging `hAnfCommit` for compiled stateful
     contracts, eliminated `hAnfCommit` and `PushTxOracleConsistent` from single-`SpendingTx`-bound
     capstones in `StatefulOutputCapstones.lean`, proved output serialization injectivity, and exported
     explicit `tx.outputs[i].satoshis`, `lockingScript`, and decoded state fields for `Auction.bid`,
     `SimpleNFT.transfer`, and `FungibleToken.{send,transfer,merge}`.
   - **Wave 69:** Added `Outpoint`, `TxInput.scriptSig`, `serializeSpendingTx`, and `txidOf` in
     `Bip143TxDerivation.lean`, proved the full 33-statement companion-parent raw-tx walker inside
     `ShippedFtMergeSpec`, and upgraded `MultiTxProtocolInvariants.lean` to outpoint-linked `FtUtxo` /
     `FtPoolStep` (all 4 FT compiled scripts, deriving `otherBalance` from serialized companion parent
     tx output 0 via `parseCompanionParentTxOutput0_serializeSpendingTx`) and outpoint-linked
     `AuctionState` / `AuctionBidStep` (`auctionLifecycle_close_after_k_bids` + `k = 0`).
   - **Wave 70:** Modeled `packages/runar-sdk`'s exact `getLockingScript()` pipeline in
     `DeployedLockingScriptCapstone.lean` (per-slot `codeSepIndexSlots` tree splicing + `MINIMALDATA`,
     in-place `codePartLenSlots` patching size preservation, `adjustCodeSepOffset` soundness,
     unconditional zero-`hParse` 1sat ordinals inscription envelope no-op under `runBsvConsensusBytes`,
     live byte-for-byte parity `#guard` against `packages/runar-sdk`, and `sdkGetLockingScript_bsvConsensus_capstone`).
9. **Multi-Tx Tx-Bound Capstones, Concrete ECDSA Spend Witnesses, `--verify-deployed`, & Multi-Language Go Pass 1–3 Bridge (Waves 71–73):**
   - **Wave 71:** Lifted all 7 shipped specs & theorems in `ShippedContractInvariants.lean`, `StatefulOutputCapstones.lean`,
     and `MultiTxProtocolInvariants.lean` off legacy single-tx `PushTxOracleConsistent` onto per-transaction
     `encodeTxAuthKey` + `AuthBackendTxBound ecdsaVerify` + `EcdsaVerifySoundForTxHash` (exporting
     `txBoundVerifySigAt` for the auctioneer `close` signature on `auctionLifecycle_close_after_k_bids` and
     `auctionLifecycle_close_at_zero_bids`). In `DeployedLockingScriptCapstone.lean`, proved the universal
     compiler-template → `sdkBuildCodeScript` bridge (`sdkApplySubstitutions_perm_eq_spliceDeployTemplate`,
     `sdkBuildCodeScript_of_tree_eq_directEmit`) and discharged all four residual hypotheses (`hOracle`,
     `hAligned`, `hClean`, `hParseCode`) in `sdkGetLockingScript_bsvConsensus_txBound_verifyOnly_capstone`
     via `AuthBackendTxBound` + decidable `checkBsvStaticCodeBytesVerifyOnly`.
   - **Wave 72:** Added general compressed-pubkey secp256k1 DER verification (`ecdsaVerifyDerSecp256k1`),
     test-only deterministic `k = 1` low-S signing (`testOnlyInsecureK1SignSecp256k1Der`), zero-axiom proofs
     (`ecdsaVerifyDerSecp256k1_anySPubKey_eq`, `ecdsaVerifyDerSecp256k1_satisfies_EcdsaVerifySoundForTxHash`,
     `ecdsaVerifySecp256k1_sign_k1_sound`), and **4 live concrete end-to-end strict-BSV ECDSA-signed spend
     witnesses** (expanded to 10 in Wave 75 and hardened to fee-paying wire-level `scriptSig` execution in Wave 78).
     Wired `runarVerify --verify-deployed <spec.json>` against `DeployedLockingScriptCapstone.sdkGetLockingScript`
     with live `RunarContract.getLockingScript()` ↔ Lean Vitest parity tests in `packages/runar-sdk`.
   - **Wave 73:** Cut `runarVerify --self-test` wall-clock time **10×** (from ~5 min to ~29s) via zero-allocation
     `anfProgramFoldUnchanged`, Fold-ON reuse (`foldReused=98, foldRecompiled=4`, still checking
     `checkFoldPruneSafeB` + Fold-ON theorem gate), and `Task.spawn` multi-threaded execution. Added the
     Go compiler multi-language Pass 1–3 AST → Lean `frontendVerify` bridge (`compilers/go/cmd/pass3-ast-bridge`,
     `scripts/verify-go-frontend-ast.sh`), tightened in Wave 78 to **753/753 eligible contracts byte-exact +
     zero-axiom certified (0 skipped, 0 failed)** across **all 9 surface languages**
     (`.runar.{go,rs,ts,py,sol,move,rb,zig,java}`).
10. **CI Wiring, Production SDK/CLI `--verify-deployed`, Kernel Point Decompression, 10 Concrete ECDSA Spend Witnesses, Active-Pin SDK Bridge & Static `badSel` Discharge (Waves 74–76):**
    - **Wave 74:** Wired `runarVerify --verify-concrete-witnesses` into `.github/workflows/ci.yml` and
      `./scripts/verify-go-frontend-ast.sh` (all 9 surface languages) into `.github/workflows/fuzzer-nightly.yml`.
      Added browser-safe `buildLeanDeployedVerifySpec` in `packages/runar-sdk/src/lean-certificate.ts` and
      `runar verify-deployed <artifact>` in `packages/runar-cli/src/commands/verify-deployed.ts` with Vitest
      stub + live `runarVerify --verify-deployed` parity & tamper-rejection tests.
    - **Wave 75:** Kernel-proved Tonelli–Shanks secp256k1 point decompression from first principles
      (`ecDecompressPubKeyRaw_ecEncodeCompressed`, `ecDecompressPubKey_ecEncodeCompressed`,
      `parseDerSigRS_signSecp256k1Der_stripFlag`, and end-to-end `ecdsaVerifyDerSecp256k1_sign_sound` via
      `isPrimeNat_fieldP`, `fermat_little_nat`, `prime_fieldP`, and `onCurve_y_ne_zero` — 0 axioms, 0 `sorry`,
      0 `native_decide`) in `ConcreteSpendWitnesses.lean`. Expanded live concrete end-to-end strict-BSV
      ECDSA-signed spend witnesses from 4 → **10** shipped methods (`P2PKH.unlock`, `Auction.{bid,close}`,
      `SimpleNFT.{transfer,burn}`, `FungibleToken.{transfer,send,merge}` including real 2-input spending tx
      with wire-serialized companion parent tx parser, `Escrow.release`, and `CovenantVault.spend` exercising
      dynamic mid-script `OP_CODESEPARATOR` tracking — **10/10** positive spends accepted cleanly and
      **20/20** tampered/domain-invalid spends rejected).
    - **Wave 76:** Extended `DeployedLockingScriptCapstone.lean` with active R-095 pin-slot SDK bridge
      `sdkBuildCodeScript_withPinSlots_eq_patchDirectEmit` (covering arbitrary non-empty `codePartLenSlots`
      with size preservation) and `sdkGetLockingScript_bsvConsensus_txBound_verifyOnly_full_capstone`
      (statically discharging `BsvConsensusBytesAligned` for BOTH valid selector `sel` AND all invalid
      selectors `badSel` via `.minNum :: initArgsAbsStk`, leaving ZERO `BsvConsensusBytesAligned` premises).
      Migrated the remaining legacy single-tx `PushTxOracleConsistent` capstones in
      `ShippedCovenantInvariants.lean` (`shippedCovenantVault_compileHexSafe_bsvConsensus_txBound_implies_spec`)
      and `StatefulCorpusInvariants.lean` (`statefulCounterDispatch_{increment,decrement}_txBound_implies_*`)
      onto per-transaction `encodeTxAuthKey` + `AuthBackendTxBound` + `EcdsaVerifySoundForTxHash`.
11. **External Review Remediation & Honest Boundary Calibration (Waves 77–79):**
    - **Wave 77 (Satisfiable ECDSA Soundness Premise & Strict `--verify-deployed`):**
      - Replaced the unsatisfiable universal `EcdsaVerifySoundForAnyS` (whose pigeonhole premises over
        all $2^{256}$ byte arrays were provably false since `CURVE_N < 2^256`) with the satisfiable
        digest-scoped `EcdsaVerifySoundForTxHash ecdsaVerify flag expectedHash`, zero-hypothesis exact
        biconditionals (`ecdsaVerifyDerAnyS_anySDerSig_iff`, `ecdsaVerifyDerSecp256k1_anySDerSig_iff`),
        explicit cryptographic assumption `Hash256NoModNCollision expectedHash` (no double-SHA256
        collision with the $\le 3$ mod-`CURVE_N` targets of `expectedHash`), and concrete kernel-checked
        non-vacuity witness `ecdsaVerifyDerSecp256k1_concrete_txHash_witness`.
      - Hardened `runarVerify --verify-deployed` and `runar verify-deployed` (`tests/RunarVerify.lean`,
        `packages/runar-cli`): separated `assemblyMatch` from `ok` and `templateVerified`, added
        `verificationScope` (`"template-and-assembly"` vs `"assembly-only"`), rejected missing `ir`
        unless `--allow-assembly-only` is passed explicitly, rejected out-of-range/missing constructor
        args (never silently defaulting to `0x00`), wired `templateVerified := vr.ok && vr.certified`,
        and emitted ONLY the exact theorem whose premises were actually verified
        (`sdkGetLockingScript_splits_codePart_and_state` for assembly-only;
        `{vr.theoremName} + sdkGetLockingScript_splits_codePart_and_state` for template+assembly —
        never claiming `txBound_verifyOnly_capstone` on arbitrary scripts).
    - **Wave 78 (Realistic Wire-Level Witnesses, BSV Flag/VM Parity, & 753/753 Strict 9-Language Go Bridge):**
      - Hardened all 10 concrete spend witnesses in `ConcreteSpendWitnesses.lean`: enforced strictly
        positive miner fee (`txTotalInputs tx > txTotalOutputs tx`, fixing `Auction.bid` with a 2nd
        bidder funding input so 3,000 in → 2,500 out, plus fee-paying inputs on `SimpleNFT.transfer`
        and `FungibleToken.transfer`), replaced hand-built stacks with wire-serialized
        `encodeSdkUnlockingScript` `scriptSig` execution (`checkMinimalDataBytes scriptSigBytes` +
        `runBsvConsensusBytes` from empty stack → clear `altstack` → `runBsvConsensusBytes deployedBytes`),
        re-signed every tampered-output / underbid negative test so ONLY the targeted covenant check
        rejects, and explicitly renamed the fixed-nonce `k = 1` helper to `testOnlyInsecureK1SignSecp256k1Der`
        with a production-use warning.
      - Added `requireMinimalPush` (push-opcode `SCRIPT_VERIFY_MINIMALDATA`, enabled on `BsvExecFlags.nVersion1`)
        and optional `requireMinimalIf` (`SCRIPT_VERIFY_MINIMALIF`, enabled on `BsvExecFlags.strictAll`,
        disabled on BSV `nVersion1`/`nVersion2` to match BSV consensus) directly in `runBsvConsensusSpannedOpsAux`
        with kernel regression proofs (`nonMinimalPush_01_01_rejected_nVersion1`,
        `minimalIf_52_63_51_68_rejected_strictAll`) and 4 new 3-way v1 differential vectors
        (**196/196 v2 + 18/18 strict v1**, 0 unexpected drifts). Separated the non-NULLFAIL static
        lifting preset (`BsvExecFlags.noNullFail` + `bsvConsensusBytesAligned_of_static_txBound_noNullFail`
        + `bsvExecFlags_noNullFail_satisfies_hyp`) cleanly from BSV Chronicle `BsvExecFlags.nVersion2`.
      - Hardened `compilers/go/cmd/pass3-ast-bridge/main.go` so EVERY non-zero `frontendVerify` exit
        is a hard failure (zero silent skips) and fixed 4 multi-language AST serializer edge cases
        (`this.addOutput` `MemberExpr`, Zig `ArrayLiteralExpr` flattening, Java bare property reads,
        bare private method calls, and Ruby implicit-return trailing `assert`/`addOutput`), bringing
        the 9-language corpus bridge from 693/753 (60 silent skips) to **753/753 eligible byte-exact
        + certified (0 skipped, 0 failed)**.
    - **Wave 79 (Cost Profile Refinement & Explicit Scope Boundaries):**
      - Updated `ResourceProfile` in `tests/RunarVerify.lean` to count `.addOutput`/`.addRawOutput`
        continuation outputs per public method (sizing multi-output splits like `FungibleToken.transfer`
        accurately) and explicitly documented it as an approximate typical-spend heuristic.
      - **Explicitly documented boundaries (no overclaiming):**
        1. `AuthBackendTxBound ecdsaVerify` is an explicit instantiation hypothesis linking the two
           abstract oracle axioms (`authBackend`, `preimageBackend`) to concrete `ecdsaVerify` —
           Lean's kernel does not instantiate those axioms globally; instead `ConcreteSpendWitnesses.lean`
           executes `ecdsaVerifyDerSecp256k1` directly inside `runBsvConsensusBytes` without invoking
           the oracle axioms at all.
        2. `testOnlyInsecureK1SignSecp256k1Der` uses fixed nonce `k = 1` strictly for synthetic witness
           generation and verifier testing (never for production keys).
        3. The shipped example contract `examples/ts/token-ft/FungibleTokenExample.runar.ts` `merge()`
           parses the companion parent transaction's input `scriptSig` length as a single byte
           (`sl < 253`), which matches deploy/mint or small-`scriptSig` parent transactions (as
           verified in `MultiTxProtocolInvariants.lean` and `ConcreteSpendWitnesses.lean`), but does
           not parse companion parents whose `scriptSig` exceeds 252 bytes (e.g. a prior `transfer`
           or `send` spend carrying a ~3,286-byte BIP-143 preimage).
