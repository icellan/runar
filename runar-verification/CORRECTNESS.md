# Rúnar Verification — Correctness Statement

**Scope:** what the Lean 4 formal verification under `runar-verification/`
*proves*, what it *assumes*, and where its boundaries are. The authoritative
trust boundary and drift-checked axiom inventory live in
[`TRUST_MANIFEST.md`](./TRUST_MANIFEST.md); the Lean proofs themselves are the
ultimate authority.

**Status:** **40 axioms** (**0 compiler/codegen axioms**; down from 125),
**0 `sorry`**, **0 `opaque`**, **0 `partial def`**, **`native_decide in TCB:
false`** on every headline theorem. **102/102** in-scope conformance fixtures
are directly `VERIFIED` (both Fold-OFF and Fold-ON) and **102/102** are
live byte-exact (`tests/PipelineGolden.lean`; only Go-only `bn254-pairing` is
deferred). Every headline theorem is machine-checked via `#audit_axioms` and
drift-gated by `scripts/check-tcb-drift.sh`.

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
  dispatch. Verified concretely in `tests/FrontendVerify.lean` (35/35 checks)
  and end-to-end against real TypeScript Pass 1–3 AST JSON via
  `scripts/verify-frontend-ast.sh` (22/22 checks across 11 `.runar.ts`
  contracts, including byte-exact TS-vs-Lean script parity on stateless
  contracts and full zero-axiom stateful certification in both Fold-OFF and
  Fold-ON).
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
* **All 13 cryptographic primitive families (zero codegen axioms):**
  - SHA-256 single-block compress & finalize (`CompSim/Sha256Proof.lean`)
  - BLAKE3 compress & hash (`CompSim/Blake3Proof.lean`)
  - `sha256`, `ripemd160`, `hash160`, `hash256` (`Stack/HashOps.lean`)
  - secp256k1 10/10 builtins including full 257-iter Jacobian `ecMul`/`ecMulGen`
    and 254-iter Fermat `fieldInv` (`CompSim/EcProof.lean`)
  - NIST P-256 & P-384 14/14 builtins (`CompSim/NistEcProof.lean`)
  - BabyBear & BabyBear ext4 (`CompSim/BabyBearProof.lean`)
  - Legacy WOTS+ (`CompSim/WotsProof.lean`) and RFC 8391 WOTS+ (`Stack/WotsPlusCompile.lean`,
    validated against 5 RFC 8391 KAT vectors in `tests/WotsPlusSpecKat.lean`)
  - FIPS 205 SHA-2 SLH-DSA all 6 parameter sets (`CompSim/SlhDsa{,Top}Proof.lean`)
  - Merkle root verification, `checkSig` / `checkMultiSig` (incl. `OP_CHECKMULTISIGVERIFY`
    peephole fusion), and Rabin signatures (`CompSim/MerkleMultisig.lean`, `Stack/Rabin.lean`).
* **Peephole optimization, script emission, and script parsing
  (`Stack/CompSim/{PeepholeIf,PeepholeType,EmitParse}.lean`, `Script/EmitCorrect.lean`):**
  Proves peephole passes preserve `runOps`, `parseScript (emitOpsFast ops) = .ok ops`,
  and canonical-opcode equivalence.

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
4. **Bug B (`05-stack-lower.ts` `nested-if-no-else` silent miscompilation, #260 / #282)** (Wave 8, fixed in PR #296):
   A nested `if`-without-`else` reassigning an outer local previously compiled
   under `sinkResultBlock` to malformed Bitcoin Script where ANF and Script
   disagreed (`target=30: ANF=true != Script=false`, `target=19: ANF=false !=
   Script=true`). Lean's `CompSim` validator **automatically rejected** the
   miscompilation (`cert=false`). PR #296 replaced `sinkResultBlock` with
   in-place post-`OP_ENDIF` layout restore (`restoreInPlace`) across all 7
   compiler tiers and the Lean model (#282); `bugBNestedIfNoElseProg` is now
   a permanent **positive certified regression guard** in `ControlFlowSuite.lean`,
   `tests/ControlFlowVerify.lean`, and `scripts/verify-control-flow-suite.sh`
   (15/15 TS-to-Lean certified contracts).

---

## 4. Trusted Base (40 Pure Crypto/VM Axioms — 0 Compiler Axioms)

* **Standard Lean 4 kernel axioms:** `propext`, `Classical.choice`, `Quot.sound`.
* **External VM/crypto backends (`RunarVerification/ANF/Eval/Defs.lean`, 4 axioms):**
  `hashBackend`, `authBackend`, `preimageBackend`, `sha256_compose`.
* **Cryptographic algebraic & EUF-CMA specs (`RunarVerification/Crypto/Spec.lean`, 36 axioms):**
  10 secp256k1 group laws, 5 P-256 group laws, 5 P-384 group laws, 5
  key-derivation symbols, and 11 EUF-CMA signature verification companions.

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
   engine (`tests/VmOracle.lean` + `scripts/verify-vm-differential.sh`, 99
   adversarial vectors: 90/99 exact consensus matches + 9 documented model-drift
   boundaries: `asBool?` on negative/padded zero `0x80`/`0x0000`/`0x0080`,
   `OP_DIV`/`OP_MOD` Euclidean vs truncating division on negative dividends,
   `OP_LSHIFT`/`OP_RSHIFT` negative shift count coercion, and `OP_NOTIF`
   frame parsing in `Script/Parse.lean`).
4. **Model vs 7 real-tier compilers:** Linked empirically per-fixture via
   102/102 live byte-exact golden parity (`tests/PipelineGolden.lean`), 7-tier
   cross-compiler parity (`conformance/runner.ts`), and on-demand translation
   validation (`runarVerify` / `scripts/verify-with-lean.sh` /
   `scripts/fuzz-verify-lean.sh`).
5. **Go-only `bn254-pairing` (1/103 fixtures) and `@bindingVariant all` runtime
   acceptance:** Explicitly out of Lean scope (lowering & parse round-trip of
   `.all` are proved; runtime requires `nVersion > 1`).
