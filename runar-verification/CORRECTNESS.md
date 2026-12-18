# Rúnar Verification — Correctness Statement

**Scope:** what the Lean 4 formal verification under `runar-verification/`
*proves*, what it *assumes*, and where its boundaries are. The authoritative
trust boundary and drift-checked axiom inventory live in
[`TRUST_MANIFEST.md`](./TRUST_MANIFEST.md); the Lean proofs themselves are the
ultimate authority.

**Status:** **2 axioms** (`authBackend`, `preimageBackend` ONLY; **0 compiler/codegen
axioms**; down from 125 → 38 → 2 in Wave 24), **0 `sorry`**, **0 `opaque`**,
**0 `partial def`**, **0 `native_decide` repository-wide** (down from 121 → 0 in
Wave 24; `native_decide in TCB: false` on every headline theorem). **102/102**
in-scope conformance fixtures are directly `VERIFIED` (both Fold-OFF and Fold-ON)
and **102/102** are live byte-exact (`tests/PipelineGolden.lean`; only Go-only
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

### 1.2 Full-stack `Core AST → ANF → [ConstantFold] → Stack → Peephole → Emit → Parse → Execute`

In `RunarVerification/Frontend/LowerProof.lean` (stateless) and
`RunarVerification/Frontend/StatefulProof.lean` (stateful `OP_PUSH_TX`), eight
`#audit_axioms`-gated theorems
(`ast_to_script_{,_foldOn}_{cf,dispatch}_acceptAgrees` and
`ast_to_script_{,_foldOn}_{stateful,statefulDispatch}_acceptAgrees_lowS`) extend
the proof into the front end (Pass 4: AST → ANF lowering, including automatic
stateful prologue/epilogue expansion):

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
  `scripts/verify-frontend-ast.sh` (**184/184 checks**: 12 inline contracts +
  **80 real conformance `.runar.ts` fixtures** — 46 stateless + 34 stateful/preimage,
  including multi-output `addOutput`/`addRawOutput`/`addDataOutput`, `@embedAlways`,
  `@sighash SINGLE|FORKID`, R-122 `_spentOutpointHash` replay guard, N-016 property
  shadowing, `currentBlockHeight`, manual `checkPreimage` covenants, hybrid
  secp256r1+secp256k1 `r1-k1-wallet`, P-256, Schnorr ZKP, and SLH-DSA — across
  both Fold-OFF and Fold-ON, with **178/184 byte-exact** TS-vs-Lean `compileHexSafe`
  script parity including all 80 corpus fixtures), and under
  randomized Pass-3 AST differential fuzzing via `scripts/fuzz-ast-lean.sh`
  (`conformance/fuzzer/lean-ast-fuzz.ts`, 7 stateless+stateful contract shapes,
  100% byte-exact + zero-axiom certified in both Fold-OFF and Fold-ON).
* **Constant folding & dead-binding pruning (`ANF/ConstantFold*.lean`):**
  Proves `foldConstantsAndPrune` preserves ANF evaluation semantics across
  straight-line, control flow, arbitrary-depth nested helpers, and stateful
  methods (`102/103` certified in `tests/FoldParity.lean` and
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
    blobs (`0x41`/`0x43`) and 103/103 checked-in conformance `expected-script.hex` scripts.
  - **Deployment Wrappers (`Stack/CompSim/DeployWrappers.lean`, Wave 20b):**
    Proves W3 / BoolBamboozle `booleanParamGateOps` (`OP_DUP OP_0NOTEQUAL OP_EQUALVERIFY`)
    accepts canonical booleans and rejects non-canonical bytes, #180/#213
    `widthParamGateOps` enforces exact byte width, and R-010
    `r010CodeSeparatorPrologue` (`OP_NOP OP_CODESEPARATOR`) preserves parsed-byte
    execution and both `scriptAccepts` and `scriptAcceptsClean`.
  - **BIP-62 `CLEANSTACK` (`SCRIPT_VERIFY_CLEANSTACK`, Waves 18 & 21a):**
    Stateless & dispatch (`compileSafe_compSim_{cf,cf_fuel,dispatch}_cleanStack_acceptAgrees`,
    `ast_to_script_{,_foldOn}_cf_cleanStack_acceptAgrees`, `compileSafe_compSim_cf_consensusHardened`)
    AND stateful `OP_PUSH_TX` low-S (`compileSafe_compSim_stateful_cleanStack_lowS`,
    `compileSafe_compSim_stateful_consensusHardened_lowS`,
    `compileSafe_compSim_statefulDispatch_invalid_selector_cleanRejects`,
    `ast_to_script_{,_foldOn}_stateful_cleanStack_lowS`) proving exact
    `sFinal.stack.length = 1 ∧ sFinal.altstack = []` on every accepting path.
  - **End-to-End `Pipeline.compileHexSafe` Capstone & SDK Splicing / State Round-Trip
    (`Stack/CompSim/CompileHexSafeCapstone.lean`, Wave 25 — 13 `#audit_axioms`-gated theorems):**
    Proves exact hex round-trip (`hexToBytes_bytesToHex`), R-095 pin-free identity
    (`patchCodePartLenPins_eq_self_of_noPin`), end-to-end `compileHexSafe` `MINIMALDATA` +
    `CLEANSTACK` (`compileHexSafe_cf_acceptAgreesClean`), gated deploy wrapper preservation
    and bad-witness rejection (`gated_deploy_script_preserves_and_enforces_cleanStack`,
    `gated_deploy_script_rejects_bad_witness`), SDK constructor-slot splicing equivalence
    and `MINIMALDATA` (`spliceConstructorSlots_eq_directEmit`, `spliceConstructorSlots_minimalData`),
    universal BSV script-number round-trips (`decodeMinimalLE_encodeMinimalLE`,
    `decodeMinimalLE_num2binEncode?`), and SDK state-tail round-trip + C28 fail-closed
    trailing/truncated rejection (`deserializeStateFields_serializeStateFields`,
    `deserializeStateFields_rejects_trailing`, `deserializeStateFields_rejects_truncated`).
* **Contract-Level Security Invariants Over Compiled Bitcoin Script Bytes & Runtime SDK Guard
  (`Stack/CompSim/ContractInvariants.lean` + `packages/runar-sdk/src/lean-certificate.ts`, Wave 27):**
  Proves 7 `#audit_axioms`-gated contract-level security invariants directly over verified
  compiled Bitcoin Script bytes under BIP-62 `CLEANSTACK` + `MINIMALDATA`: universal P2PKH
  authorization (`p2pkh_compiled_cleanAccept_iff_authorized`, wrong-pubkey and bad-sig
  rejection), universal 2-method dual-key escrow dispatch selector safety and branch
  authorization (`dualAuth_invalid_selector_cleanRejects`, `dualAuth_sel0_cleanAccept_iff_owner`,
  `dualAuth_sel1_cleanAccept_iff_backup`), and stateful Counter monotonicity & covenant
  transition (`counter_compiled_cleanAccept_implies_monotonic_transition`: `checkPreimage`,
  `SINGLE|FORKID` lock, F-024 value preservation, and strict `count ↦ count + 1` hashOutputs
  commitment). Paired with the runtime SDK certificate verifier (`verifyLeanCertificate` /
  `assertValidLeanCertificate` in `runar-sdk`) checking `leanCertificate.scriptSha256` against
  SHA-256 of the deployed locking script before broadcast.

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
   engine (`tests/VmOracle.lean` + `scripts/verify-vm-differential.sh`, 130
   adversarial vectors: **130/130 exact consensus matches, 0 drifts**, plus
   **103/103 conformance scripts BIP-62 `MINIMALDATA`** — Wave 15 closed all 9
   drifts originally identified in Wave 13: `CastToBool` on negative/padded zero
   `0x80`/`0x0000`/`0x0080`, truncating-toward-zero `OP_DIV`/`OP_MOD`
   (`Int.tdiv`/`Int.tmod`), negative shift count rejection in
   `OP_LSHIFT`/`OP_RSHIFT`, and structured `OP_NOTIF` (`0x64`) parsing in
   `Script/Parse.lean`; Wave 16 added live `OP_SHA256`, `OP_RIPEMD160`,
   `OP_HASH160`, and `OP_HASH256` differential checks; Wave 18 added BIP-62
   `MINIMALDATA` push-boundary & `CLEANSTACK` discipline vectors).
4. **Model vs 7 real-tier compilers:** Linked empirically per-fixture via
   102/102 live byte-exact golden parity (`tests/PipelineGolden.lean`), 7-tier
   cross-compiler parity (`conformance/runner.ts`), and on-demand translation
   validation (`runarVerify` / `scripts/verify-with-lean.sh` /
   `scripts/fuzz-verify-lean.sh`).
5. **Go-only `bn254-pairing` (1/103 fixtures) and `@bindingVariant all` runtime
   acceptance:** Explicitly out of Lean scope (lowering & parse round-trip of
   `.all` are proved; runtime requires `nVersion > 1`).
