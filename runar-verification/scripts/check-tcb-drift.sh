#!/usr/bin/env bash
# check-tcb-drift.sh — fail CI if TRUST_MANIFEST.md count drifts from source.
#
# Counts axiom / opaque / partial-def declarations under
# RunarVerification/ and compares to the targets stated in
# TRUST_MANIFEST.md. Drift means either (a) a new axiom/opaque was
# added without updating the manifest, or (b) the manifest is stale.
# Both are bugs.
#
# Run from runar-verification/ root.

set -euo pipefail

cd "$(dirname "$0")/.."

# Counts. Excludes false positives where a comment / docstring line
# happens to start with "axiom " or "opaque " — handled below by
# filtering against `--include="*.lean"` and excluding lines whose
# pattern matches a comment context. The grep regex `^(axiom|opaque
# |partial def) ` keys on declaration position; in practice the
# false-positive rate is low because Lean docstrings indent.

TARGET_AXIOMS=2         # -36 net (2026-12-18 — Wave 24 2-AXIOM, ZERO-NATIVE_DECIDE REPO:
                        # RETIRED all 36 unused & provably inconsistent axioms in
                        # `Crypto/Spec.lean` (10 secp256k1 group laws, 10 P-256/P-384
                        # group laws, 5 key-derivation symbols, 11 EUF-CMA companions;
                        # zero callers repo-wide, and several unconditional group laws
                        # were provably `False` against concrete `Crypto/Secp256k1.lean`
                        # and `Crypto/NistEC.lean` defs on malformed/empty inputs).
                        # ALSO eliminated all 121 remaining `native_decide` occurrences
                        # across all 8 legacy allowlisted library files (`MAX_ND_LIB = 0`,
                        # `MAX_ND_TESTS = 0`, `ND_ALLOWLIST = set()`).
                        # ONLY 2 project axioms remain in the entire repository:
                        # `authBackend` and `preimageBackend` in `ANF/Eval/Defs.lean`.
                        # 0 compiler axioms, 0 `native_decide` repo-wide! 38 → 2.)
                        # Previous: 38 (-2 net, 2026-12-17 — Wave 22 HASH BACKEND & SHA256_COMPOSE RETIRED:
                        # RETIRED 2 more axioms in `ANF/Eval/Defs.lean`:
                        #   1. `ANF.Eval.Crypto.hashBackend` (-1, replaced `@[implemented_by
                        #      executableHashBackend] axiom hashBackend` with concrete
                        #      `def hashBackend := executableHashBackend`, marked `@[irreducible]`
                        #      after proving `sha256_compose`, closing the `@[implemented_by]`
                        #      trust gap for SHA-256 & RIPEMD-160; removed `"hashBackend"` from
                        #      `AxiomAuditCmd.allowedSubstrings`);
                        #   2. `ANF.Eval.Crypto.sha256_compose` (-1, retired the former UNSOUND
                        #      axiom — which omitted `block.size = 64`, `rem.size < 64`, and
                        #      passed `8 * rem.size` instead of total bit length
                        #      `8 * (block.size + rem.size)` — and proved the true FIPS 180-4
                        #      §6.2 Merkle-Damgård theorem directly over `Crypto.HashBackend.Sha256`
                        #      with zero axioms and zero `native_decide`).
                        # All 38 remaining axioms are 100% pure crypto/VM primitive assumptions
                        # (2 in `ANF/Eval/Defs.lean`: `authBackend`, `preimageBackend` + 36 in
                        # `Crypto/Spec.lean`). 0 compiler axioms! 40 → 38.)
                        # Previous: 40 (-3 net, 2026-12-12 — Wave 5b ZERO COMPILER AXIOMS:
                        # RETIRED the final 3 compiler/codegen axioms in the entire
                        # repository:
                        #   1. `Stack/AgreesStateful.lean`: `runOps_checkPreimageBindingRaw_eq`
                        #      (-1, proved directly from `CompSim.runOps_pushTxLowSOps_eq` +
                        #      `parseScript_emitOpsFast_of_compEmittableExt` under
                        #      `PushTxOracleConsistent 0x41`; 0 axioms, 0 `native_decide`);
                        #   2. `Stack/AgreesStateful.lean`: `runOps_statefulFullParsedOps_scriptAccepts`
                        #      (-1, proved directly from `CompSim.scriptAccepts_parseScript_emitOpsFast_splitRawPushTx`
                        #      + `pushTxBindingSound_lowS` + `runOps_emitCodePartAuthenticationStruct`
                        #      + `runOps_varintPrefixScript` + `runOps_prependAmount8LE` with honest
                        #      R-010 `authCodePartChecked` & serialization readiness; 0 axioms, 0 `native_decide`);
                        #   3. `Pipeline/Counterexamples.lean`:
                        #      `compileSafe_observational_correct_modulo_crypto_call_codegen` (-1, deleted;
                        #      replaced by keyed `omnibusResidualB` premise in `Pipeline/Omnibus.lean`,
                        #      discharged via `CompSim.compileSafe_compSim_cf_acceptAgrees` on deployed
                        #      `basic-p2pkh` in `tests/OmnibusInstantiation.lean`; all 3 retired names
                        #      removed from `AxiomAuditCmd.allowedSubstrings`).
                        # All 40 remaining axioms are 100% pure crypto/VM primitive assumptions
                        # (4 in `ANF/Eval/Defs.lean` + 36 in `Crypto/Spec.lean`). 0 compiler axioms!
                        # 43 → 40.)
                        # Previous: 43 (-6 net, 2026-12-12 — Wave 4e-3 FIPS 205 SHA-2 SLH-DSA:
                        # RETIRED all 6 Phase B9 codegen-to-spec axioms in
                        # `Stack/SlhDsa.lean` (`runOps_emitVerifySLHDSABody_SHA2_128s_eq` ..
                        # `runOps_emitVerifySLHDSABody_SHA2_256f_eq`, −6, replaced by
                        # zero-axiom, kernel-checked parametric theorems in
                        # `CompSim/SlhDsaProof.lean` and `CompSim/SlhDsaTopProof.lean`
                        # covering all 6 FIPS 205 SHA-2 parameter sets, wired into
                        # `CryptoDispatch`). 49 → 43.)
                        # Previous: 49 (-14 net, 2026-12-12 — Wave 4e-2 NIST P-256 & P-384 EC/ECDSA:
                        # RETIRED all 14 Phase B5 codegen-to-spec axioms in
                        # `Stack/P256P384.lean` (`emitP256Add_runOps_eq` ..
                        # `emitVerifyECDSA_P384_runOps_eq`, −14, replaced by
                        # zero-axiom, kernel-checked parametric theorems in
                        # `CompSim/NistEcProof.lean` covering all 14 P-256 & P-384
                        # builtins, wired into `CryptoDispatch`). 63 → 49.)
                        # Previous: 63 (-2 net, 2026-12-12 — Wave 4e-1 secp256k1 EC: RETIRED the
                        # final two §7 codegen-to-spec axioms `emitEcMul_runOps_eq`
                        # and `emitEcMulGen_runOps_eq` in `Crypto/Spec.lean` (−2,
                        # replaced by zero-axiom, kernel-checked theorems in
                        # `CompSim/EcProof.lean` covering all 10 secp256k1 EC
                        # builtins, wired into `CryptoDispatch`). 65 → 63.)
                        # Previous: 65 (-4 net, 2026-12-12 — Wave 4d SHA-256 compress/finalize
                        # + BLAKE3: RETIRED `ANF.Eval.Crypto.sha256Compress` and
                        # `ANF.Eval.Crypto.sha256Finalize` (−2, replaced by concrete
                        # FIPS 180-4 defs in `Crypto/HashBackend.lean`) and RETIRED
                        # `Stack.Blake3.runOps_b3HashOps_eq` and
                        # `Stack.Blake3.runOps_b3CompressOps_eq` (−2, replaced by
                        # zero-axiom, kernel-checked proofs in `CompSim/Blake3Proof.lean`
                        # and `CompSim/Sha256Proof.lean`). 69 → 65.)
                        # Previous: 69 (-2 net, 2026-12-12 — Wave 4c legacy WOTS+: RETIRED
                        # `ANF.Eval.Crypto.verifyWOTS` (−1, replaced by concrete
                        # def over `Crypto.sha256` + `Stack.decodeMinimalLE` with
                        # R-135 exact-length guards in `callBuiltin?`) and RETIRED
                        # `Stack.Wots.runOps_wotsBodyOps_eq` (−1, replaced by
                        # kernel-checked `CompSim.WotsProof.runOps_wotsBodyOps_eq`,
                        # `runOps_wotsBodyOps_valid`, `runOps_wotsBodyOps_abort`,
                        # and `verifyWOTS_eq_spec`; unlocks `post-quantum-wots`,
                        # `post-quantum-wallet`, and `stateful-wots-gate`).
                        # Previous: 71 (+1 net, 2026-07-06 — BUG-100 on-chain checkPreimage
                        # binding: RETIRED `exists_checkSig_witness_under_
                        # validTxContext` (−1, the pre-BUG-100 spender-witness
                        # assumption) and ADDED the two opaque OP_PUSH_TX
                        # codegen→runtime binding shims (+2): `AgreesStateful.
                        # runOps_checkPreimageBindingRaw_eq` (gated prologue) and
                        # `runOps_statefulFullParsedOps_scriptAccepts` (widened
                        # prologue+epilogue). The binding is now ENFORCED BY
                        # CODEGEN — the emitted 760-byte blob derives the ECDSA
                        # signature on-chain from hash256(preimage) — so the
                        # correspondence is a codegen bridge (peer of Blake3's
                        # `runOps_b3HashOps_eq`), not a witness-existence
                        # assumption. See TRUST_MANIFEST.md.
                        # −1 (2026-06-13 — loop sub-omnibus RETIRED:
                        # `compileSafe_observational_correct_modulo_loop_codegen`
                        # is GONE; its omnibus dispatch arm is discharged by the
                        # theorem `compileSafe_observational_correct_loop_consume`.
                        # The omnibus's top-level `hNoLoop`
                        # (`programUsesLoopB p = false`) confines the loop arm to
                        # loop-FREE bodies (a `structuralLoopBodyBool`-accepted
                        # body containing a real `.loop` refutes `hNoLoop` via
                        # `bindingsUseLoopB_false_of_program`), so the non-vacuous
                        # residue is exactly the loop-free shapes the sound
                        # `crypto_call` fallback already covers — NO new axiom.
                        # The deferred growing-per-iteration-depth real-loop
                        # codegen proof (A7 Tier 3b/3d) only becomes load-bearing
                        # once `hNoLoop` is lifted from the omnibus.)
                        #
                        # Previous: 71 — ±0 (2026-06-10 — BIP-143 bridge TIGHTENED, count-neutral:
                        # `checkPreimage_iff_checkSig_under_validTxContext` in
                        # Stack/StatefulBridge.lean equated the two backend
                        # verdicts for UNIVERSALLY quantified sig/pk, which
                        # forced `authBackend.checkSig` to be a CONSTANT
                        # function — cryptographically unfaithful. REPLACED by
                        # the strictly weaker existential
                        # `exists_checkSig_witness_under_validTxContext`
                        # (∃ sig, checkSig sig stG = checkPreimage
                        # (buildPreimage ctx) per valid ctx — true under the
                        # real-ECDSA reading, constrains nothing off the
                        # witness). The per-deployment agreement for the
                        # spender's specific sig is now the `hSig` hypothesis
                        # of the bridge/consume theorems and a new conjunct of
                        # the keyed `hStatefulFrag` omnibus premise; the
                        # existence axiom powers the smokes via
                        # Classical.choose. See TRUST_MANIFEST.md §3.)
                        #
                        # Previous: 71 — −1 (2026-06-08 — dispatch sub-omnibus RETIRED:
                        # `compileSafe_observational_correct_modulo_dispatch_codegen`
                        # is GONE; its branch is discharged by the theorem
                        # `compileSafe_observational_correct_dispatch_consume` for the
                        # canonical multi-public passthrough fragment via the wave-69
                        # D1 selection theorem; residual multi-public programs fall to
                        # the sound crypto_call fallback).
                        # Previous: 72 — −1 (2026-06-08 — stateful sub-omnibus RETIRED:
                        # `compileSafe_observational_correct_modulo_stateful_codegen`
                        # is GONE; its omnibus branch is discharged by the theorem
                        # `compileSafe_observational_correct_stateful_consume` for
                        # the canonical gated-prologue fragment via the pre-existing
                        # BIP-143 bridge; residual stateful bodies fall to the
                        # sound crypto_call fallback).
                        # Previous: 73 — −1 (2026-05-30, WS0a/T8 — D2.b auto_state_output
                        # RETIRED). `auto_state_output_at_method_exit_correct`
                        # in Pipeline.lean was UNSOUND as stated: it equated
                        # `(evalBindings initialAnf m.body).outputs` with
                        # `(runMethod (Lower.lower p) m.name initialStack).outputs`,
                        # but the ANF `.addOutput` arm APPENDS an `Output.state`
                        # record to `State.outputs` while the Stack VM
                        # (`runOps`/`runOpcode`/`stepNonIf`) NEVER mutates
                        # `StackState.outputs` (the `add_output` lowering builds
                        # the output AS BYTES on the stack), so `runMethod …
                        # .outputs = []` and the equality is False (derivable).
                        # The axiom had NO proof-term consumers (only doc refs at
                        # Pipeline.lean ~2994 / ~3039). It is now a THEOREM with
                        # the TRUE `OutputTrace`-mediated conclusion: for a
                        # stateful method whose body is the canonical epilogue
                        # `AgreesD2.statefulEpilogueBody sats stateVal pre`,
                        # under the input-readiness facts, the ANF body's appended
                        # output list equals the prior outputs with the
                        # Stack-SIDE record
                        # `OutputTrace.OutputEvent.toOutput (.state satsV
                        # [stateValV])` appended — proved by composing
                        # `AgreesD2.statefulEpilogue_outputs_agree` (no
                        # `Crypto.computeStateOutput` dependency; the byte
                        # serialisation is abstract). `#print axioms` confirms it
                        # is now a theorem: propext / Classical.choice /
                        # Quot.sound + the pre-existing crypto/eval backends only
                        # — NO sorryAx, NO new axiom, and it no longer lists
                        # itself. See TRUST_MANIFEST.md §3.
                        #
                        # Prior breakdown (+1, 2026-05-30, WS0a/T8 — the BIP-143
                        # preimage⟷signature bridge
                        # `checkPreimage_iff_checkSig_under_validTxContext`
                        # in Stack/StatefulBridge.lean: ONE new CRYPTO
                        # assumption (sibling of authBackend / preimageBackend),
                        # NOT a codegen-soundness axiom. It RETIRES the §11.6
                        # split-backend wall for the stateful prologue —
                        # equating the AUTH backend's synthetic-key
                        # OP_CHECKSIGVERIFY verdict with the PREIMAGE backend's
                        # verdict under a valid BIP-143 context, the
                        # external-primitive agreement the stateful-prologue
                        # `successAgrees` correspondence needs. See
                        # TRUST_MANIFEST.md §3.):
                        #
                        # Prior breakdown (2026-05-26, Tier 3 EC wave —
                        # emitEcAdd codegen-to-spec axiom discharge, the LAST
                        # in-scope EC straight-line op):
                        # −1 in Crypto/Spec.lean §7 — `emitEcAdd_runOps_eq`
                        #     RETIRED, moved to a THEOREM in Stack/AgreesEC.lean
                        #     (Part 18 + Part 19). The codegen op-list is
                        #     `expectedEcAdd = ecaDp2.ops ++ affineAddInc ++
                        #     composeRxRyInc`. The discharge: (a) `emitEcAdd_ops`
                        #     proves the op-list equals that determined concat;
                        #     (b) the runtime threads the two `decomposePoint`
                        #     bases (`ecaDp2_runOps`, the depth-1/depth-2 roll-
                        #     prefixed decodes of pa/pb) → the 24-step affineAdd
                        #     field chain (`affineAddInc_runOps`, via the depth-
                        #     general `fieldBinop_runOps_simT` /
                        #     `fieldSqr_runOps_simT` sims at each step's probed
                        #     `da`/`db` + the proven `fieldInv_runOps_sim` at the
                        #     `_s_den` modular-inverse step + the 4 cleanup roll-
                        #     drops) → the `composePoint_runOps_sim` build-back,
                        #     reduced to `Crypto.Secp256k1.ecAdd`'s non-degenerate
                        #     branch via `aaRx_aaRy_eq_affineAdd`. Carries INPUT-
                        #     side wf hyps the bare axiom lacked: both points
                        #     64-byte + the four `decomposePoint` decode bridges,
                        #     the two `composePoint` num2binEncode? + BE bridges at
                        #     the result coords, the two non-sentinel guards, and
                        #     the non-degenerate case split `fieldMod (pointX pa) ≠
                        #     fieldMod (pointX pb)` (the `pxm ≠ qxm` branch; the
                        #     `P = ±Q` / doubling case routes through
                        #     `affineDouble`, a SEPARATE codegen path NOT exercised
                        #     by `emitEcAdd`'s straight-line affine-add). Anti-
                        #     vacuity: `smoke_emitEcAdd_wf_satisfiable` (the
                        #     fieldInv-free hyps on two distinct on-curve points
                        #     G / 2G) + `smoke_emitEcAdd_runOps_eq_applies` (the
                        #     discharge specialised to symbolic inputs FIRES).
                        #     `#print axioms emitEcAdd_runOps_eq` = propext /
                        #     Classical.choice / Quot.sound + the 2 pre-existing
                        #     crypto backends (authBackend / hashBackend) only — NO
                        #     sorryAx, NO Lean.ofReduceBool, NO new axiom, NOT
                        #     depending on the removed axiom. native_decide ONLY in
                        #     the wf-satisfiable smoke (fieldInv-free hyps).
                        #     STILL AXIOMATIZED: `emitEcMul`/`emitEcMulGen`
                        #     (257-iter Jacobian double-and-add loop, out of scope
                        #     for the EC straight-line ops). EC IN-SCOPE COMPLETE.
                        # Net delta: −1, 74 → 73.
                        #
                        # Breakdown (2026-05-25, Tier 3 EC wave —
                        # emitEcNegate codegen-to-spec axiom discharge):
                        # −1 in Crypto/Spec.lean §7 — `emitEcNegate_runOps_eq`
                        #     RETIRED, moved to a THEOREM in Stack/AgreesEC.lean
                        #     (Part 14). Same `decomposePoint` base as
                        #     `emitEcOnCurve`, then `composePoint` (the build-back).
                        #     The codegen op-list is `t.ops.toList` after the 4-step
                        #     `decomposePoint "_nx" "_ny"` → `pushFieldP "_fp"` →
                        #     `fieldSub "_fp" "_ny" "_neg_y"` → `composePoint
                        #     "_nx" "_neg_y" "_result"` Tracker chain. The discharge:
                        #     (a) `emitEcNegate_ops` proves the op-list equals the
                        #     determined concat `expectedDecomposePoint ++ [push
                        #     fieldP] ++ fieldSubSwapInc ++ composeInc`, folding the
                        #     codegen findDepths via the wave-77 bridge + the
                        #     intermediate-nm chain (enT1..enT3_nm); (b) the runtime
                        #     threads `decomposePoint_runOps_neg` →
                        #     `fieldSub_runOps_sim` (the NEW field-sub composed sim,
                        #     deliverable 1) → `composePoint_runOps_sim` (the NEW
                        #     build-back transport, deliverable 2 — the
                        #     `decomposePoint_runOps` peer, encoding both coords via
                        #     the `coordEncode_transport` leaf + OP_CAT), reduced to
                        #     `Crypto.Secp256k1.ecNegate` via the spec bridge
                        #     `ecNegate_eq_makePoint` (`fieldSub p y ≡ fieldSub 0 y`
                        #     under the canonical `fieldMod` that `intToBE32`
                        #     applies). Carries the SAME `decomposePoint` decode
                        #     bridges as `emitEcPointX/Y` (`64 ≤ pt.size` + hDecX /
                        #     hDecY) PLUS the two `composePoint` num2binEncode? +
                        #     size + BE-encode bridges (`emitEcMakePoint`-style) at
                        #     the coordinates `pointX pt` / `fieldSub FIELD_P
                        #     (pointY pt)`, witnessed by
                        #     `smoke_emitEcNegate_wf_satisfiable`.
                        #     `#print axioms emitEcNegate_runOps_eq` = propext /
                        #     Classical.choice / Quot.sound + the 2 pre-existing
                        #     crypto backends (authBackend / hashBackend) only — NO
                        #     sorryAx, NO Lean.ofReduceBool, NO new axiom, NOT
                        #     depending on the removed axiom. native_decide ONLY in
                        #     the smokes. STILL AXIOMATIZED: `emitEcAdd_runOps_eq`
                        #     (last in-scope EC op — needs the fieldInv runtime sim,
                        #     ~8k-op modular inverse) + `emitEcMul`/`emitEcMulGen`
                        #     (Jacobian double-and-add loop).
                        # Net delta: −1, 75 → 74.
                        #
                        # Breakdown (2026-05-25, Tier 3 EC wave —
                        # emitEcOnCurve codegen-to-spec axiom discharge):
                        # −1 in Crypto/Spec.lean §7 — `emitEcOnCurve_runOps_eq`
                        #     RETIRED, moved to a THEOREM in Stack/AgreesEC.lean
                        #     (Part 12/13). The codegen op-list is `t.ops.toList`
                        #     after the 10-step `decomposePoint` → `fieldSqr` /
                        #     `fieldSqr` / `fieldMul` / `fieldAdd` → `OP_EQUAL`
                        #     Tracker chain. The discharge: (a) `emitEcOnCurve_ops`
                        #     proves the op-list equals a determined concatenation,
                        #     folding the codegen `findDepth`s via the wave-77 bridge
                        #     + the per-helper ops-append leaves; (b) the runtime
                        #     threads through the NEW tail-general `TrackerSim`
                        #     (`TrackerSimT`) per-field-helper composed sims
                        #     (`fieldSqr_runOps_sim` / `fieldSqrX_runOps_sim` /
                        #     `fieldMul_runOps_sim` / `fieldAdd_runOps_sim`) off the
                        #     wave-80 `decomposePoint_runOps` base + the final
                        #     `opEqual_int_transport`, reducing to
                        #     `Crypto.Secp256k1.ecOnCurve`'s closed form. Carries the
                        #     SAME INPUT-side wf hyps as `emitEcPointX/Y` (`64 ≤
                        #     pt.size` + the two canonical-decode bridges hDecX/hDecY),
                        #     witnessed by `smoke_emitEcOnCurve_wf_satisfiable`.
                        #     `#print axioms emitEcOnCurve_runOps_eq` = propext /
                        #     Classical.choice / Quot.sound + the 2 pre-existing crypto
                        #     backends (authBackend / hashBackend) only — NO sorryAx,
                        #     NO Lean.ofReduceBool, NO new axiom, NOT depending on the
                        #     removed axiom. native_decide ONLY in the smokes.
                        #     STILL AXIOMATIZED: `emitEcNegate_runOps_eq` — same
                        #     decomposePoint base, then composePoint; reuses the
                        #     Part-12 TrackerSim + a fieldSub sim + a composePoint
                        #     transport (next wave).
                        # Net delta: −1, 76 → 75.
                        #
                        # Breakdown (2026-05-25, Tier 3 EC wave —
                        # THREE MORE EC codegen-to-spec axiom discharges):
                        # −3 in Crypto/Spec.lean §7 — the three `reverse32`-routed
                        #     "medium" coordinate ops RETIRED, moved to THEOREMS in
                        #     Stack/AgreesEC.lean (Part 7):
                        #   • `emitEcPointX_runOps_eq` — `[push 32, OP_SPLIT, drop]`
                        #     + `emitReverse32Ops` + `[push 0x00, OP_CAT, OP_BIN2NUM]`.
                        #     Discharged by an honest op-chain composing the wave-74
                        #     `reverse32_ops_transport` on the 32-byte x-half, lifted
                        #     to `Crypto.Secp256k1.ecPointX` under the split-range
                        #     guard `32 ≤ p.size` + the canonical-decode bridge
                        #     `hDec` (byte-reversed x-half decodes to `ecPointX p`).
                        #   • `emitEcPointY_runOps_eq` — same shape with
                        #     `[push 32, OP_SPLIT, swap, drop]` on the y-half;
                        #     split-range guard `64 ≤ p.size` + bridge `hDec`.
                        #   • `emitEcMakePoint_runOps_eq` — per-coordinate
                        #     `[push 33, OP_NUM2BIN, push 32, OP_SPLIT, drop]` +
                        #     `emitReverse32Ops` then `OP_CAT`. Discharged under two
                        #     `num2binEncode? · 33 = some enc` hypotheses + size
                        #     guards + the BE-encoding bridges `hBeX`/`hBeY` (each
                        #     byte-reversed low-32 half = spec `intToBE32`).
                        #   All wf hypotheses are INPUT-level (constrain `p` / the
                        #   coordinates, never the output), witnessed concretely by
                        #   `smoke_ecPointX/Y/MakePoint_wf_satisfiable`. `#print
                        #   axioms` on all three: NO sorryAx, NO new axiom, NOT
                        #   depending on the axioms they replace — only propext /
                        #   Quot.sound + the pre-existing crypto backends.
                        #   STILL AXIOMATIZED: `emitEcNegate_runOps_eq` and
                        #   `emitEcOnCurve_runOps_eq` — their codegen runs the
                        #   `Stack.Ec.Tracker` state machine (`.roll`/`.pickStruct`
                        #   depths from `Tracker.findDepth` over the threaded name
                        #   array), so an honest `runOps` transport needs a
                        #   Tracker-to-runtime-stack simulation invariant absent from
                        #   the wave-74 substrate (BLOCKED; see AgreesEC.lean Part 8).
                        #   `ecAdd/ecMul/ecMulGen` remain M4-walled (Jacobian).
                        # Net delta: −3, 79 → 76.
                        #
                        # Breakdown (2026-05-25, Tier 3 EC wave —
                        # TWO EC codegen-to-spec axiom discharges):
                        # −2 in Crypto/Spec.lean §7 — the two EASIEST of the ten
                        #     `emitEc*_runOps_eq` codegen-to-spec links RETIRED,
                        #     moved to THEOREMS in Stack/AgreesEC.lean:
                        #   • `emitEcModReduce_runOps_eq` — the 8-op
                        #     `OP_2DUP/OP_MOD/…` fragment. The bare axiom was
                        #     FALSE at `m = 0` (Stack `OP_MOD` errors divByZero;
                        #     spec returns 0). Restated WITH `m ≠ 0` (honest fix;
                        #     the axiom had no proof-term consumers, only doc
                        #     refs) and discharged off the wave-71
                        #     `ecModReduce_step_transport`.
                        #   • `emitEcEncodeCompressed_runOps_eq` — the
                        #     `OP_SPLIT/OP_SIZE/OP_SUB/OP_BIN2NUM/OP_MOD/OP_CAT`
                        #     + `.ifOp` fragment. Discharged by an honest 14-op
                        #     step-chain (`ec_encode_op_transport`, incl. a
                        #     `pop?`/`asBool?` branch split on the ifOp), lifted
                        #     to the spec `Crypto.Secp256k1.ecEncodeCompressed`
                        #     under input-level wf hypotheses: `32 ≤ p.size`,
                        #     `1 ≤ (p.extract 32 p.size).size` (both OP_SPLIT
                        #     indices in range — a 64-byte point satisfies both);
                        #     `hX` (x-half round-trips: `p.extract 0 32 =
                        #     intToBE32 (pointX p)`); `hPar` (last y-byte parity =
                        #     `pointY p % 2`). All four are honest INPUT-level
                        #     invariants of every canonically-encoded point
                        #     (witnessed by `smoke_ecEncodeCompressed_wf_satisfiable`
                        #     on `makePoint 5 6`), NOT assumptions about the output.
                        #   `#print axioms` on both discharged theorems: NO
                        #   sorryAx, NO new axiom, NOT depending on the axioms
                        #   they replace — only propext / Quot.sound + the
                        #   pre-existing crypto backends. Remaining EC axioms:
                        #   the 5 medium ops (`ecNegate/ecOnCurve/ecMakePoint/
                        #   ecPointX/ecPointY`) blocked on the OP_0→empty-bytes VM
                        #   gap (reverse32 init), plus `ecAdd/ecMul/ecMulGen`
                        #   (Jacobian group law, M4-walled) — separate waves.
                        # Net delta: −2, 81 → 79.
                        #
                        # Breakdown (2026-05-24, Tier 1 wave 69 —
                        # SIXTH TCB axiom retirement — D1 DISPATCH SELECTION):
                        # −1 in Pipeline.lean — the Phase D multi-method
                        #     Merkle-dispatch selection axiom
                        #     `merkle_dispatch_selection_correct` RETIRED. It is
                        #     now a THEOREM proved from the wave-69a substrate:
                        #     `Parse.parseScript_emitDispatch_eq_dispatchReconL`
                        #     (the production dispatch bytes parse back to the
                        #     `dispatchReconL` op-list cascade) glued via the
                        #     add-only cross-file bridge
                        #     `dispatchReconL_eq_dispatchReconOps` to
                        #     `AgreesD1.dispatchReconOps_select_branch` (witness
                        #     `i` selects branch `i`, popping the dispatch index).
                        #     The bytes identity rides the add-only helpers
                        #     `emit_multi_eq_emitDispatch` +
                        #     `emitFast_multi_eq_emitDispatch` (multi-public
                        #     `emitFast` = `emitDispatch (publicMethodsOf …)` via
                        #     the verified `Emit.emit_eq_emitFast`). The
                        #     conversion strengthens the original axiom's `hOps`
                        #     (selected-method emittability) to `hAllEmit` (all
                        #     public methods) + the `≤ 17` dispatch-length bound
                        #     `hLen17` — both consumed by the substrate parse
                        #     lemma. The axiom had NO proof-term consumers (only
                        #     doc references), so the stronger hypothesis set is
                        #     harmless and removes it cleanly from the TCB.
                        #     `#print axioms merkle_dispatch_selection_correct`
                        #     confirms NO sorryAx, NO new axiom: only propext /
                        #     Classical.choice / Quot.sound + the pre-existing
                        #     crypto backends. The sub-omnibus
                        #     `compileSafe_observational_correct_modulo_dispatch_codegen`
                        #     remains an axiom (deliverable-2 BLOCKED): it is
                        #     fully general (arbitrary method, arbitrary
                        #     pre-dispatch stack, no structural preconditions,
                        #     conclusion at `initialStack` via `evalBindingsP`),
                        #     whereas the capstone
                        #     `compileSafe_multi_public_observational_correct`
                        #     proves a single dispatched-branch result at the
                        #     POST-drop `dispatchedStack` via `evalBindings`
                        #     under a heavy M2/M3/M4 precondition bundle + a
                        #     dispatch witness — the sub-omnibus carries neither
                        #     the witness nor the preconditions, so no
                        #     axiom-free bridge exists.
                        # Net delta: −1, 82 → 81.
                        #
                        # Breakdown (2026-05-24, Tier 1 wave 66 —
                        # FIFTH TCB axiom retirement):
                        # −1 in Pipeline.lean — the method_call sub-omnibus
                        #     `compileSafe_observational_correct_modulo_method_call_codegen`
                        #     RETIRED. Its omnibus dispatch branch is now
                        #     discharged by the theorem
                        #     `compileSafe_observational_correct_methodCall_consume`
                        #     for the single-public param-passthrough
                        #     `method_call` consume fragment (decided by
                        #     `Agrees.methodCallConsumeShapeBool`: one `methodCall`
                        #     of a one-param identity helper `helper(p){return p}`,
                        #     call-site arg at depth-0 last-use), under the keyed
                        #     `hMethodCallFrag` premise (the entry tsm is the single
                        #     param slot `[(a,.param)]`). The discharge composes the
                        #     wave-65 from-entry passthrough walk (M2
                        #     `successAgrees_methodCall_passthrough_unconditional`,
                        #     RAW = []) with the trivial M3 / M4 legs (the whole
                        #     method lowers to the EMPTY op list). Residual
                        #     method_call bodies — anything the narrower
                        #     `methodCallConsumeShapeBool` does not recognise — fall
                        #     through to the sound crypto_call fallback — NO new
                        #     axiom. The omnibus #print axioms confirms the
                        #     method_call axiom is GONE (lists only propext /
                        #     Classical.choice / Quot.sound + the 4 surviving
                        #     sub-omnibus axioms crypto_call / dispatch / loop /
                        #     stateful + crypto backends + native axioms).
                        # Net delta: −1, 83 → 82.
                        #
                        # Breakdown (2026-05-23, Tier 1 wave 64 —
                        # FOURTH TCB axiom retirement):
                        # −1 in Pipeline.lean — the update_prop sub-omnibus
                        #     `compileSafe_observational_correct_modulo_update_prop_codegen`
                        #     RETIRED. Its omnibus dispatch branch is now
                        #     discharged by the theorem
                        #     `compileSafe_observational_correct_updateProp_consume`
                        #     for the single-public canonical
                        #     `prop ± small-const ; update_prop` consume fragment
                        #     (decided by `Agrees.updatePropConsumeShapeBool`,
                        #     op ∈ {"+","-"}, const ∈ [-1,16]), under the keyed
                        #     `hUpdatePropFrag` premise (the entry tsm is the single
                        #     prop slot `[(prop,.prop)]`, `.bigint`-typed). The
                        #     4-leg discharge composes the wave-62 from-entry walk
                        #     (M2 `successAgrees_updateProp_consume_unconditional`),
                        #     the wave-63 emit-shape / op-shape bridges, and the
                        #     push round-trip M4. Residual update_prop bodies fall
                        #     through to the sound if_val / crypto_call cascade —
                        #     NO new axiom. The omnibus #print axioms confirms the
                        #     update_prop axiom is GONE (lists only propext /
                        #     Classical.choice / Quot.sound + the 5 surviving
                        #     sub-omnibus axioms crypto_call / dispatch / loop /
                        #     method_call / stateful + crypto backends + native
                        #     axioms).
                        # Net delta: −1, 84 → 83.
                        #
                        # Breakdown (2026-05-23, Tier 1 wave 51 —
                        # THIRD TCB axiom retirement):
                        # −1 in Pipeline.lean — the math_byte sub-omnibus
                        #     `compileSafe_observational_correct_modulo_math_byte_call_codegen`
                        #     RETIRED. Its omnibus dispatch branch is now
                        #     discharged by the theorem
                        #     `compileSafe_observational_correct_mathByte_consume`
                        #     for the single-public, NO-LEN single-arg math_byte
                        #     fragment (`abs` / `bin2num` / `toByteString` chains
                        #     at head slots, copy mode), under the keyed
                        #     `hMathByteFrag` premise (the copy-mode
                        #     structural-call obligation + the runtime fragment
                        #     derivable from the bytes-typed entry). The 4-leg
                        #     discharge composes the wave-47 walk (M2
                        #     `successAgrees_mathByteSingleArg_unconditional`),
                        #     the wave-51 emit-shape bridge
                        #     `mathByteEmitNoNip_of_noLenFragment` feeding the
                        #     wave-49 op-shape (M3 op-list-identity + M4
                        #     `AreRunarEmittable` via
                        #     `compileSafe_single_public_runOps_eq`), and the
                        #     wave-48 `lowerBindingsP=lowerBindings` collapse.
                        #     Residual math_byte bodies (`len`/OP_NIP chunks
                        #     which fail the round-trip allowlist, 2-arg calls,
                        #     consume-mode chains) fall through to the sound
                        #     crypto_call fallback — NO new axiom. The retired
                        #     theorem's #print axioms lists only propext /
                        #     Classical.choice / Quot.sound + the 3 crypto
                        #     backends (NO sub-omnibus axiom).
                        # Net delta: −1, 85 → 84.
                        #
                        # Breakdown (2026-05-23, Tier 1 wave 45 —
                        # SECOND TCB axiom retirement):
                        # −1 in Pipeline.lean — the if_val sub-omnibus
                        #     `compileSafe_observational_correct_modulo_if_val_codegen`
                        #     RETIRED. Its omnibus dispatch branch is now
                        #     discharged by the theorem
                        #     `compileSafe_observational_correct_ifval_consume`
                        #     for the single-public, self-contained,
                        #     arith-branch `if_val` fragment (`ifValArithBody`
                        #     + a `.bool`-typed head cond via `CondBoolTyped`).
                        #     The 4-leg discharge composes the wave-44 entry
                        #     walk (M2 `successAgrees_ifVal_arith_from_entry`),
                        #     the wave-42 `.ifOp` op-shape (M3 op-list-identity
                        #     bypass + M4 WithIf round-trip via
                        #     `compileSafe_single_public_runOps_eq_with_if`),
                        #     and the wave-21 shape derivation. The omnibus's
                        #     keyed typed-entry premises keep it jointly
                        #     satisfiable across both the arith and if_val
                        #     families. Residual if_val bodies (nested if_val,
                        #     non-self-contained branches, non-arith branches)
                        #     fall through to the sound crypto_call fallback —
                        #     NO new axiom. The retired theorem's #print axioms
                        #     lists only propext / Classical.choice / Quot.sound
                        #     + the 3 crypto backends (NO sub-omnibus axiom).
                        # Net delta: −1, 86 → 85.
                        #
                        # Breakdown (2026-05-23, Tier 1 wave 39 —
                        # FIRST TCB axiom retirement):
                        # −1 in Pipeline.lean — the arith sub-omnibus
                        #     `compileSafe_observational_correct_modulo_arith_codegen`
                        #     RETIRED. Its omnibus dispatch branch is now
                        #     discharged by the theorem
                        #     `compileSafe_observational_correct_arith_consume`
                        #     for the single-public, no-double-negate,
                        #     emittable consume-arith fragment under the
                        #     wave-34 typed-entry premises (EntryBigintTyped
                        #     + entryTsmArithTyped + tsmCoherent). The
                        #     4-leg discharge composes the wave-35 walk
                        #     (M2), the wave-38 unconditional op-shape (M3
                        #     op-list-identity bypass + M4 emittability),
                        #     and the wave-21 shape derivation. Residual
                        #     arith bodies (copy-mode, consecutive
                        #     double-negate, non-emittable) fall through to
                        #     the sound crypto_call fallback — NO new axiom.
                        # Net delta: −1, 87 → 86.
                        #
                        # Breakdown (2026-05-17, Tier 1 wave 3 —
                        # substrate widening + retries):
                        # +1 in ANF/Eval.lean — `sha256_compose` FIPS
                        #     180-4 §6.2 Merkle-Damgård composition
                        #     axiom: ∀ xs ys, sha256 (xs ++ ys) =
                        #     sha256Finalize (sha256Compress sha256Init
                        #     xs) ys (8 * ys.size). Cites NIST FIPS
                        #     180-4 §6.2. This is B1 follow-up landed
                        #     cleanly (wave-2 attempt had +4 inflation
                        #     from import-cycle workaround; wave 3
                        #     hoisted to ANF/Eval.lean for +1 only).
                        #     The discharged theorems
                        #     `runOps_sha256CompressOps_eq` /
                        #     `runOps_sha256FinalizeOps_eq` land in
                        #     `Stack/HashOps.lean` as direct corollaries.
                        # No axiom delta from:
                        #   A4 sqrt: 6 new helpers + method-level
                        #   wrapper `runMethod_sqrt_singleton_d0_isSome`
                        #   with fuel-sufficiency proof `(x + n/x)/2
                        #   ≥ 1` (16 unrolled Newton iterations).
                        #   Shared substrate in Stack/Agrees.lean:
                        #   2 helpers landed (`stageC_simpleStep_binOp_d1d0_consume_core`
                        #   for A3 Tier 2 binOp; `taggedStackAlignedAt`
                        #   + intro + value-extractor for A5 Tier 3b).
                        #   Third helper (`stackEquivModuloIntermediates`
                        #   for A6 multi-binding) deferred to coupled
                        #   landing.
                        # Rejected from this wave: D2.b auto state_output
                        # (BLOCKED — structurally undischargeable as
                        # stated: ANF `addOutput` appends to `outputs`
                        # field; Stack `runOps` deliberately preserves
                        # `outputs` per `Stack/OutputTrace.lean` design.
                        # Discharge requires substrate widening — either
                        # extend `Stack.Eval.runOps` to thread output
                        # records, or replace the axiom's conclusion
                        # with an `OutputTrace.applyTrace`-mediated
                        # statement. Neither is a single-file
                        # `Pipeline.lean` discharge. Recommend D2.b
                        # moves to Tier 2 with explicit prerequisite).
                        # Net delta: +1, 86 → 87.
                        #
                        # Breakdown (2026-05-17, Tier 1 wave 2 —
                        # five Stage C / Phase D / omnibus-split
                        # discharges):
                        # +8 in Pipeline.lean — O1 omnibus split:
                        #     9 new per-constructor-family sub-omnibus
                        #     axioms (arith_codegen, math_byte_call_codegen,
                        #     crypto_call_codegen, update_prop_codegen,
                        #     if_val_codegen, loop_codegen,
                        #     method_call_codegen, dispatch_codegen,
                        #     stateful_codegen) and the existing single
                        #     omnibus rewritten as a `theorem` that
                        #     case-splits on the body's family and
                        #     applies the matching sub-omnibus. Net
                        #     +9 axioms − 1 retired-as-theorem = +8.
                        #     Intentional short-term inflation;
                        #     each sub-omnibus retires as its Stage
                        #     C / Phase D milestone lands. The harness
                        #     in tests/PipelineConformance.lean now
                        #     dispatches fixtures into per-family
                        #     `VERIFIED-modulo-<family>-codegen-axioms`
                        #     tiers (27 crypto-call, 13 dispatch, 16
                        #     stateful on the 56-fixture corpus).
                        # No axiom delta from Stage C wave 2 widenings:
                        # B7 Merkle inductive (proof gap fill in
                        # Stack/Merkle.lean: runOps_merkleRootSha256Ops_eq
                        # and runOps_merkleRootHash256Ops_eq land at any
                        # depth d, composing 14 wave-1 per-opcode helpers
                        # via unified per-level lemma + induction on d).
                        # A4 math/byte: 4 new builtin wrappers (min,
                        # max, cat, within at common depth pairs).
                        # A5 Tier 3a: existing-prop entry at depth 1
                        # with [.nip] cleanup.
                        # A6 Tier 2: identical-single-const ifVal at
                        # all three const kinds (int, bool, bytes).
                        # Net delta: +8, 78 → 86.
                        #
                        # Breakdown (2026-05-17, Tier 1 wave 1 —
                        # six parallel discharges):
                        # −2 in Crypto/Spec.lean §2.5 — `p256Negate`
                        #     and `p384Negate` converted from bare
                        #     function-symbol axioms to concrete `def`s
                        #     over the negation formula
                        #     `(x, y) → (x, (p − y) mod p)` (FIPS 186-5
                        #     §D.1.2.3 / §D.1.2.4). Tier 1 milestone
                        #     "pXNegate-derivable".
                        # −1 in Pipeline.lean — `auto_check_preimage_
                        #     at_method_entry_correct` discharged as
                        #     theorem with `intro h; exact h`
                        #     identity-propagation (axiom had `P → P`
                        #     shape on same runMethod call, same as
                        #     D3 wave 1 pattern). Phase D D2.a.
                        # −1 in Stack/Rabin.lean — `runOps_rabinBodyOps_eq`
                        #     discharged as theorem after Stack/Eval.lean
                        #     OP_EQUAL widening (B10-prep): added arms
                        #     for .vBigint vs .vBytes coercion via
                        #     encodeMinimalLE / decodeMinimalLE
                        #     round-trip, matching Bitcoin SV consensus.
                        #     Phase B B10.
                        # −10 in ANF/Eval.lean — `ecAdd / ecMul /
                        #     ecMulGen / ecNegate / ecOnCurve /
                        #     ecModReduce / ecEncodeCompressed /
                        #     ecMakePoint / ecPointX / ecPointY`
                        #     converted from bare axioms to concrete
                        #     `def`s delegating to new
                        #     `Crypto/Secp256k1.lean` (310 LOC: SEC 2 v2
                        #     secp256k1 byte semantics + affine point ops
                        #     + scalar mul via square-and-multiply 256-iter
                        #     bounded loop). Phase B B4-a.
                        # −12 in ANF/Eval.lean — `p256Add / p256Mul /
                        #     p256MulGen / p256OnCurve /
                        #     p256EncodeCompressed / verifyECDSA_P256`
                        #     and 6 P-384 mirrors converted from bare
                        #     axioms to delegating `def`s into new
                        #     `Crypto/NistEC.lean` (362 LOC: FIPS 186-5
                        #     P-256 / P-384 curve parameters + affine
                        #     point ops + ECDSA verification mirroring
                        #     §6.4). Phase B B5-a.
                        # −6 in ANF/Eval.lean — `verifySLHDSA_SHA2_*`
                        #     for 6 FIPS 205 parameter sets converted
                        #     from bare axioms to concrete `def`s. The
                        #     parametric `SlhDsa.slhDsaVerifyImpl`
                        #     implementation lives in ANF/Eval.lean
                        #     (~310 lines) and the per-set wrappers in
                        #     both ANF/Eval.lean and Crypto/Spec.lean
                        #     delegate to it. Inline-helpers pattern
                        #     (wave 1 verifier-axiom delegation) avoids
                        #     the Crypto/Spec ↔ ANF/Eval import cycle.
                        #     Phase B B9-a.
                        # Net delta: −32, 110 → 78.
                        #
                        # Breakdown (2026-05-17, after verifier-axiom
                        # delegation):
                        # −3 in RunarVerification/ANF/Eval.lean —
                        #     `merkleRootSha256` / `merkleRootHash256` /
                        #     `verifyRabinSig` converted from bare
                        #     axioms to concrete `def`s. Merkle defs
                        #     delegate to local `merkleVerifyPath` /
                        #     `merkleVerifyStep` / `merkleVerifyPathFrom`
                        #     helpers (byte-identical to
                        #     `Crypto.Spec.merkleVerifyPath` etc.;
                        #     duplicated because `Crypto/Spec.lean`
                        #     already imports `ANF/Eval.lean`).
                        #     `verifyRabinSig` decodes Script-number
                        #     operands via `Stack.decodeMinimalLE` and
                        #     applies the closed-form modular identity
                        #     `(sig² + padding) mod pubKey == decodeMinimalLE(sha256 msg)`.
                        # Net delta: −3, 113 → 110.
                        #
                        # Skipped (deferred): `verifyWOTS` (import-cycle
                        # blocker — Crypto/Spec already imports Eval;
                        # needs `Crypto/SpecCore.lean` refactor) and
                        # 6 `verifySLHDSA_SHA2_*` (no concrete
                        # `Crypto.Spec.verifySlhDsa_*` defs yet; B9
                        # work per PATH2_PLAN §5.15).
                        #
                        # Breakdown (2026-05-17, after Phase B3-a
                        # BLAKE3 concrete-def landing):
                        # −2 in RunarVerification/ANF/Eval.lean —
                        #     `blake3Hash` and `blake3Compress` converted
                        #     from bare axioms to delegating `def`s that
                        #     forward to concrete BLAKE3 implementation
                        #     in new file `Crypto/HashBackend.lean`
                        #     (291 LOC, mirrors BLAKE3 spec §2.1 / TS
                        #     reference `packages/runar-compiler/src/
                        #     passes/blake3-codegen.ts`). This unblocks
                        #     B3-b/B3-c codegen-to-spec discharge.
                        # Net delta: −2, 115 → 113.
                        #
                        # Breakdown (2026-05-17, after Phase D3
                        # terminal-assert / NIP-cleanup discharge):
                        # −2 in RunarVerification/Pipeline.lean —
                        #     `terminal_assert_elision_residue_correct`
                        #     and `nip_cleanup_residue_correct` converted
                        #     from `axiom` to `theorem` with direct
                        #     proofs. Both axioms had `P → P` shape (the
                        #     hypothesis and conclusion are the same
                        #     `(runOps rawOps initialStack).toOption.isSome`
                        #     statement); discharge is `intro h; exact h`
                        #     identity propagation. The structural
                        #     witnesses live in `Stack/Agrees.lean`
                        #     (`terminalAssertElidesFor`,
                        #     `nipCleanupActiveFor` — decidable Bool
                        #     predicates already proved).
                        # Net delta: −2, 117 → 115.
                        #
                        # Breakdown (2026-05-17, after Phase B6
                        # BabyBear functional-correctness discharge):
                        # −4 in RunarVerification/ANF/Eval.lean —
                        #     `bbFieldAdd / Sub / Mul / Inv` converted
                        #     from axioms to concrete `def`s (mirror
                        #     `Crypto/Spec.lean` §8.1 / TS / Go ref).
                        # −4 in RunarVerification/Crypto/Spec.lean §8.3 —
                        #     `bbFieldAdd_correct / Sub_correct /
                        #     Mul_correct / Inv_correct` discharged as
                        #     theorems (via `bbMod_eq_bbFieldMod` plus
                        #     structural induction for the inv case).
                        # Net delta: −8, 125 → 117.
                        #
                        # Breakdown (2026-05-16, after Phase D harness
                        # integration omnibus axiom):
                        # +1 in RunarVerification/Pipeline.lean
                        #     (Phase D harness integration omnibus
                        #     2026-05-16):
                        #     `compileSafe_observational_correct_modulo_codegen_axioms`
                        #     — permissive omnibus collapsing the
                        #     runtime-side Stage C composition for
                        #     non-structural-const ANF constructors
                        #     (binOp / unaryOp / assert / methodCall /
                        #     ifVal / loop / output / crypto intrinsics)
                        #     into one trust footprint so the
                        #     conformance harness
                        #     (`tests/PipelineConformance.lean`) can
                        #     classify fixtures at the
                        #     `VERIFIED-modulo-codegen-axioms` tier
                        #     without each body living inside the
                        #     discharged structural fragment. See
                        #     `TRUST_MANIFEST.md` § "Phase D Harness
                        #     Integration Omnibus Axiom".
                        # Net delta: +1, 124 → 125.
                        #
                        # Breakdown (2026-05-16, after Phase D
                        # multi-method dispatch + stateful continuation):
                        # +5 in RunarVerification/Pipeline.lean
                        #     (Phase D 2026-05-16): multi-method
                        #     dispatch + stateful continuation:
                        #     `merkle_dispatch_selection_correct`
                        #     (D1: Merkle/`OP_NUMEQUAL` chain selects
                        #     the correct branch — cited against
                        #     `Script/Emit.lean:emitDispatchHead*`),
                        #     `auto_check_preimage_at_method_entry_correct`
                        #     and `auto_state_output_at_method_exit_correct`
                        #     (D2: stateful contracts' auto-injected
                        #     `checkPreimage` succeeds under
                        #     `Stack.ValidTxContext` and the
                        #     state-output bytes match the ANF
                        #     evaluator — both anchored on the shared
                        #     `Crypto.computeStateOutput` /
                        #     `preimageBackend` axioms),
                        #     `terminal_assert_elision_residue_correct`
                        #     and `nip_cleanup_residue_correct` (D3:
                        #     consequences of the
                        #     `Stack.Agrees.terminalAssertElidesFor`
                        #     and `Stack.Agrees.nipCleanupActiveFor`
                        #     decidable predicates on emitted op-lists).
                        # Net delta: +5, 119 → 124.
                        #
                        # Breakdown (2026-05-16, after Phase B3/B5/B9/B11-math
                        # parallel-merge on top of B4/B6/B8/B10):
                        # +2 in RunarVerification/Stack/Blake3.lean
                        #     (Phase B3): runOps_b3HashOps_eq,
                        #     runOps_b3CompressOps_eq — codegen-to-spec
                        #     links for the ~1000-op BLAKE3 emit body
                        #     (single-block hash + compression
                        #     function). Sited in Stack/Blake3.lean
                        #     (not Crypto/Spec.lean) to avoid import
                        #     cycles, mirroring B10 Rabin.
                        # +12 in RunarVerification/Crypto/Spec.lean
                        #     (Phase B5 §2.5): 2 abstract pXNegate
                        #     function symbols + 5 P-256 group laws
                        #     (p256Add_assoc, p256Add_comm,
                        #     p256Mul_distrib_add, p256Mul_one,
                        #     p256MulGen_one_ne_zero) + 5 P-384
                        #     mirrors (FIPS 186-4 §D.1.2.3 / §D.1.2.4).
                        # +14 in RunarVerification/Stack/P256P384.lean
                        #     (Phase B5): codegen-to-spec axioms
                        #     emitP256/P384{Add,Mul,MulGen,Negate,
                        #     OnCurve,EncodeCompressed}_runOps_eq +
                        #     emitVerifyECDSA_P256/P384_runOps_eq.
                        # +6 in RunarVerification/Stack/SlhDsa.lean
                        #     (Phase B9): one codegen-to-spec linking
                        #     axiom per FIPS 205 SHA-2 parameter set
                        #     (SLH-DSA-SHA2-{128,192,256}{s,f}). Free
                        #     runOps_emitVerifySLHDSABody_eq_of_known
                        #     corollary is a `theorem` and contributes
                        #     no axioms. ~200KB emitted Script per
                        #     parameter set; opcode-by-opcode
                        #     discharge deferred.
                        # +0 from B11-math: concrete `def`s for
                        #     safediv/safemod/divmod/clamp/sign/mulDiv/
                        #     percentOf/pow/sqrt/gcd/log2 math
                        #     builtins (and helpers powNat,
                        #     sqrtNewton, sqrtNat, gcdInt, log2Int) in
                        #     ANF/Eval.lean exposed through
                        #     callBuiltin? — plus 22 native_decide
                        #     smoke samples.
                        # Net delta: +34, 85 → 119.
                        #
                        # Breakdown (2026-05-16, after Phase B4/B6/B8/B10
                        # parallel-merge):
                        #   43 in RunarVerification/ANF/Eval.lean (45
                        #     from the previous target minus two:
                        #     Tier B11 (2026-05-16) replaced the
                        #     `buildChangeOutput` and
                        #     `computeStateOutput` axioms with concrete
                        #     `def`s over the same byte layout the TS
                        #     stack lowering emits, and exposed them —
                        #     along with `extractOutputHash` (already
                        #     a `def`) and `super` — through
                        #     `callBuiltin?`).
                        #   40 in RunarVerification/Crypto/Spec.lean
                        #     (26 from Tier 5.1 + 14 added in the
                        #     2026-05-16 four-way merge):
                        #     * 10 EC group / projection axioms
                        #       (Tier 5.1).
                        #     * 5 auxiliary primitive axioms
                        #       (`derivePubKey`, `deriveWOTSPub`,
                        #       `signWOTS`, `deriveSlhDsaPub`,
                        #       `deriveRabinPub`) (Tier 5.1).
                        #     * 11 EUF-CMA functional spec companions
                        #       (ECDSA + ECDSA-P256 + ECDSA-P384,
                        #       WOTS, SLH-DSA × 6 parameter sets,
                        #       Rabin) (Tier 5.1).
                        #     * Phase B4 (2026-05-16): 10 secp256k1 EC
                        #       codegen-to-spec axioms
                        #       (`emitEcAdd_runOps_eq`,
                        #       `emitEcMul_runOps_eq`,
                        #       `emitEcMulGen_runOps_eq`,
                        #       `emitEcNegate_runOps_eq`,
                        #       `emitEcOnCurve_runOps_eq`,
                        #       `emitEcModReduce_runOps_eq`,
                        #       `emitEcEncodeCompressed_runOps_eq`,
                        #       `emitEcMakePoint_runOps_eq`,
                        #       `emitEcPointX_runOps_eq`,
                        #       `emitEcPointY_runOps_eq`) linking each
                        #       `Stack.Ec.emitEc*` op-list builder to
                        #       the `Crypto.ec*` spec primitive via
                        #       `runOps stkSt = .ok stkSt'`.
                        #     * Phase B6 (2026-05-16): 4 BabyBear
                        #       prime-field functional-correctness
                        #       companions (`bbFieldAdd_correct`,
                        #       `bbFieldSub_correct`,
                        #       `bbFieldMul_correct`,
                        #       `bbFieldInv_correct`) linking the bare
                        #       `Crypto.bbField*` axioms in
                        #       `ANF/Eval.lean` to the concrete spec
                        #       defs `bbAdd / bbSub / bbMul / bbInv`.
                        #       Degree-4 extension spec functions
                        #       (`bbExt4Mul0..3`, `bbExt4Inv0..3` plus
                        #       `bbExt4Norm0/1`, `bbExt4Det`,
                        #       `bbExt4Scalar`, `bbExt4InvN0/1`
                        #       helpers) are concrete `def`s and
                        #       contribute zero axioms.
                        #     * Phase B8 (2026-05-16): concrete
                        #       `def Crypto.Spec.verifyWOTS`
                        #       (zero axioms — see Stack/Wots.lean for
                        #       the codegen-to-spec axiom).
                        #     * Phase B10 (2026-05-16): concrete `def
                        #       Crypto.Spec.verifyRabinSig_spec` (zero
                        #       axioms — see Stack/Rabin.lean for the
                        #       codegen-to-spec axiom).
                        #   1 in RunarVerification/Stack/Wots.lean
                        #     (Phase B8, 2026-05-16):
                        #     `runOps_wotsBodyOps_eq` codegen-to-spec
                        #     equivalence for the WOTS+ verifier body.
                        #     The concrete spec `Crypto.Spec.verifyWOTS`
                        #     adds zero axioms. See TRUST_MANIFEST.md
                        #     §B8 for the soundness story.
                        #   1 in RunarVerification/Stack/Rabin.lean
                        #     (Phase B10, 2026-05-16):
                        #     `runOps_rabinBodyOps_eq` codegen-to-spec
                        #     equivalence for `rabinBodyOps`
                        #     (modular squaring: `(sig² + padding) mod
                        #     pubKey == SHA256(msg)`). The axiom
                        #     abstracts over the bytes-vs-int
                        #     representation gap in `Stack.Eval.runOpcode
                        #     "OP_EQUAL"` (real Bitcoin Script
                        #     normalises ints to bytes via Script-number
                        #     coercion; the Lean model is deliberately
                        #     abstract there). Sited here (not in
                        #     `Crypto/Spec.lean`) to avoid an import
                        #     cycle through `Stack.Lower → Stack.Wots
                        #     → Crypto.Spec`.
                        #   0 in RunarVerification/Stack/TxContext.lean
                        #     (the old Tier 4.3.a `_buildPreimage`
                        #     companions were removed once BIP-143
                        #     extractors became concrete `def`s).
                        # Tier 5.3 net delta from earlier targets: −2
                        # axioms (`hash256_eq_double_sha256` in
                        # `Stack/Peephole.lean:968` and
                        # `hash160_eq_ripemd160_sha256` in
                        # `Crypto/Spec.lean` both converted to `rfl`
                        # theorems once `Crypto.hash160`/`hash256` became
                        # `def`s).
                        # Phase B4/B6/B8/B10 (2026-05-16) net delta:
                        # +16 axioms (10 EC + 4 BabyBear + 1 WOTS+
                        # + 1 Rabin), 69 → 85.
TARGET_OPAQUES=0        # Tier 2.9 (2026-05-10)
                        # converted `builtinSig` from `opaque` to a
                        # concrete `def` with 121 Rúnar builtin entries
                        # (matches TS reference table in
                        # `packages/runar-compiler/src/passes/03-typecheck.ts`
                        # except for `checkMultiSig`, which uses Sig[] /
                        # PubKey[] array operands not modelled by the
                        # closed-sum `ANFType`). Tier 5.3 (2026-05-10)
                        # converted `hash160` and `hash256` from
                        # `opaque := ByteArray.empty` to concrete `def`s
                        # (`hash160 b := ripemd160 (sha256 b)`,
                        # `hash256 b := sha256 (sha256 b)`).
                        # Tier 5.4 (2026-05-11) replaced the `sha256`
                        # and `ripemd160` fake executable defaults with
                        # the explicit `hashBackend` assumption.
                        # Tier 5.5 (2026-05-11) replaced `checkSig` and
                        # `checkMultiSigStub` executable `false` defaults
                        # with the explicit `authBackend` assumption and
                        # fail-fast codegen.
TARGET_OPAQUE_STUBS=0   # no opaque declarations under `RunarVerification/`
                        # carry executable stub bodies.
TARGET_PARTIALS=0       # 0 partials remaining: every executable in
                        # `RunarVerification/` is now a total `def`.
                        # Tier 2 item 2.6 closed the remaining 6
                        # partials on 2026-05-07: evalValue,
                        # evalBindings, runLoop (mutual block —
                        # `2 * sizeOf v` measure for evalValue/Bindings,
                        # `2 * sizeOf body + 1 + (count - i)` for
                        # runLoop fuel); fromJsonANFValue? /
                        # fromJsonANFBinding? (explicit `fuel : Nat`
                        # parameter, capped at jsonRecFuel = 10000);
                        # collectAllBindingNames (explicit `fuel : Nat`
                        # parameter, capped at 100000); absToBytesLE
                        # (`termination_by n` via `n >>> 8 < n`).
                        # Earlier on 2026-05-06: valueIsWF,
                        # bindingsAreWF, chainFoldFixpointFlat,
                        # rollPickFixpointFlat, chainFoldOp,
                        # chainFoldListTRgo, rollPickOp,
                        # rollPickListTRgo, toJsonANFValue,
                        # toJsonANFBinding.

# Helper: count grep matches even when grep returns 1 (no matches).
# `set -o pipefail` would otherwise abort the whole script on a
# zero-match grep — which is *exactly* the success case.
count_matches() {
  ( grep -rE "$1" RunarVerification/ --include='*.lean' || true ) | wc -l | tr -d ' '
}

# Real axiom declarations (start of line, in .lean files only,
# excluding declarations inside docstrings — none today; revisit if
# a future docstring uses this exact prefix).
real_axioms=$(count_matches '^axiom ')

# Opaque count (real declarations).
real_opaques=$(count_matches '^opaque ')

# Of those, how many carry an executable stub body (`:= ...` after the
# return type). Pattern: `opaque NAME ARGS : TYPE := EXPR`.
real_opaque_stubs=$(count_matches '^opaque [^:]+: [^=]+:= ')

# Partial defs (public + private).
real_partials=$(count_matches '^(private )?partial def ')

# False-positive guard: docstrings can contain lines starting with
# `opaque axioms,` (Pipeline.lean:147) or `axiom — it turned out`
# (Agrees.lean:32). Real declarations are followed by an identifier
# AND then either parameter parens `(` or a type annotation `:`.
# Pattern: `opaque IDENT [whitespace] [( or :]`. Excludes the
# `opaque WORD,` docstring shape.
real_opaques_strict=$(count_matches '^opaque [a-zA-Z_][a-zA-Z0-9_]*[[:space:]]*[(:]')
real_axioms_strict=$(count_matches '^axiom [a-zA-Z_][a-zA-Z0-9_]*[[:space:]]*[(:]')

drift=0

check() {
  local label="$1" actual="$2" target="$3"
  if [ "$actual" != "$target" ]; then
    echo "DRIFT: $label = $actual (expected $target — TRUST_MANIFEST.md says $target)" >&2
    drift=1
  else
    echo "OK   : $label = $actual"
  fi
}

check "axioms"        "$real_axioms_strict"  "$TARGET_AXIOMS"
check "opaques"       "$real_opaques_strict" "$TARGET_OPAQUES"
check "opaque stubs"  "$real_opaque_stubs"   "$TARGET_OPAQUE_STUBS"
check "partial defs"  "$real_partials"       "$TARGET_PARTIALS"

# ------------------------------------------------------------------
# Per-file inventory check — TRUST_MANIFEST.md "## Axiom Inventory".
#
# The grand-total checks above are blind to a per-file row that
# drifts while the total stays put (an axiom moving between files, or
# two rows drifting in opposite directions). Worse, before 2026-08-17
# NOTHING parsed the table at all, so every Count was unverified
# prose — and four rows had drifted (total column summed to 96, not
# 71). Parse the table and verify every row against the real
# per-file count, both directions.
#
# Rows are `| \`RunarVerification/<path>.lean\` | N | role |`.
# Rows that reach zero are KEPT (with Count = 0 and a discharge note)
# so an auditor can see an entry was discharged, not dropped.
# ------------------------------------------------------------------

MANIFEST=TRUST_MANIFEST.md

# Same strict regex as the grand total, applied to one file.
AXIOM_RE='^axiom [a-zA-Z_][a-zA-Z0-9_]*[[:space:]]*[(:]'

count_file_axioms() {
  ( grep -cE "$AXIOM_RE" "$1" || true )
}

# Slice out the table: start at the heading, take the contiguous run
# of `|` lines, stop at the first non-`|` line after the run begins.
manifest_rows=$(
  awk '
    /^## Axiom Inventory/ { intable = 1; next }
    intable && /^\|/      { seen = 1; print; next }
    intable && seen       { exit }
  ' "$MANIFEST"
)

if [ -z "$manifest_rows" ]; then
  echo "DRIFT: could not parse the '## Axiom Inventory' table in $MANIFEST" >&2
  echo "       (heading missing, or the table no longer follows it)" >&2
  drift=1
fi

manifest_sum=0
manifest_files=""

while IFS='|' read -r _lead col_file col_count _rest; do
  # Strip backticks, bold markers and whitespace.
  file=$(printf '%s' "$col_file"  | tr -d '`* ')
  count=$(printf '%s' "$col_count" | tr -d '`* ')

  # Skip the header row, the `|---|---:|---|` separator, and any
  # non-inventory row that slipped into the slice.
  case "$file" in
    RunarVerification/*.lean) ;;
    *) continue ;;
  esac

  case "$count" in
    ''|*[!0-9]*)
      echo "DRIFT: $MANIFEST row for $file has a non-numeric Count ('$count')" >&2
      drift=1
      continue
      ;;
  esac

  manifest_files="$manifest_files $file"

  if [ ! -f "$file" ]; then
    echo "DRIFT: $MANIFEST lists $file (Count $count) but that file does not exist" >&2
    drift=1
    continue
  fi

  actual=$(count_file_axioms "$file")
  manifest_sum=$((manifest_sum + count))

  if [ "$actual" != "$count" ]; then
    echo "DRIFT: $MANIFEST claims $file has $count axiom(s); the source has $actual" >&2
    if [ "$actual" -eq 0 ]; then
      echo "       -> the entry was discharged. Set the row's Count to 0 and" >&2
      echo "          note the discharge; do NOT delete the row." >&2
    fi
    drift=1
  fi
done <<EOF
$manifest_rows
EOF

# Reverse direction: an axiom-carrying file with no row at all would
# otherwise sail past both the row loop and (if the total target were
# bumped) the grand total.
while IFS= read -r hit; do
  [ -z "$hit" ] && continue
  hit_file=${hit%:*}
  hit_n=${hit##*:}
  case " $manifest_files " in
    *" $hit_file "*) ;;
    *)
      echo "DRIFT: $hit_file declares $hit_n axiom(s) but has NO row in the" >&2
      echo "       '## Axiom Inventory' table of $MANIFEST" >&2
      drift=1
      ;;
  esac
done <<EOF
$( ( grep -rEc "$AXIOM_RE" RunarVerification/ --include='*.lean' || true ) | grep -v ':0$' || true )
EOF

check "inventory sum" "$manifest_sum" "$TARGET_AXIOMS"

# ------------------------------------------------------------------
# Wave 0 Ratchets:
#   1. native_decide count ceiling + zero-new-file guard
#   2. maxHeartbeats > 400000 ceiling + file-wide guard
#   3. mfExecutableModelFiles transitive import closure guard
# ------------------------------------------------------------------
if ! python3 - <<'PY'
import glob, os, re, sys

def strip_comments_and_strings(src):
    out = []
    i, n, depth = 0, len(src), 0
    in_str = False
    while i < n:
        if depth > 0:
            if src[i:i+2] == '/-':
                depth += 1; i += 2
            elif src[i:i+2] == '-/':
                depth -= 1; i += 2
            else:
                if src[i] == '\n': out.append('\n')
                i += 1
        elif in_str:
            if src[i] == '\\' and i + 1 < n:
                i += 2
            elif src[i] == '"':
                in_str = False; i += 1
            else:
                if src[i] == '\n': out.append('\n')
                i += 1
        else:
            if src[i:i+2] == '/-':
                depth += 1; i += 2
            elif src[i:i+2] == '--':
                while i < n and src[i] != '\n': i += 1
            elif src[i] == '"':
                in_str = True; i += 1
            else:
                out.append(src[i]); i += 1
    return ''.join(out)

drift = 0

# --- Ratchet 1: native_decide ---
MAX_ND_LIB = 0
MAX_ND_TESTS = 0
ND_ALLOWLIST: set[str] = set()

nd_lib, nd_tests = 0, 0
nd_unexpected = []
for sub in ("RunarVerification", "tests"):
    for path in sorted(glob.glob(f"{sub}/**/*.lean", recursive=True)):
        code = strip_comments_and_strings(open(path, encoding="utf-8").read())
        cnt = len(re.findall(r"\bnative_decide\b", code))
        if cnt:
            if sub == "RunarVerification":
                nd_lib += cnt
            else:
                nd_tests += cnt
            if path not in ND_ALLOWLIST:
                nd_unexpected.append((path, cnt))

if nd_lib > MAX_ND_LIB:
    print(f"DRIFT: native_decide in RunarVerification/ = {nd_lib} (ceiling {MAX_ND_LIB})", file=sys.stderr)
    drift = 1
else:
    print(f"OK   : native_decide (RunarVerification/) = {nd_lib} (<= {MAX_ND_LIB})")

if nd_tests > MAX_ND_TESTS:
    print(f"DRIFT: native_decide in tests/ = {nd_tests} (ceiling {MAX_ND_TESTS})", file=sys.stderr)
    drift = 1
else:
    print(f"OK   : native_decide (tests/) = {nd_tests} (<= {MAX_ND_TESTS})")

if nd_unexpected:
    for p, c in nd_unexpected:
        print(f"DRIFT: new file uses native_decide: {p} ({c} occurrences — use decide +kernel or structural proof)", file=sys.stderr)
    drift = 1
else:
    print("OK   : native_decide allowlist (0 new files)")

# --- Ratchet 2: maxHeartbeats > 400000 + file-wide guard ---
MAX_HB_OVERRIDES = 0
FILEWIDE_HB_ALLOWLIST: set[str] = set()

hb_gt_400k = 0
hb_filewide_unexpected = []
for sub in ("RunarVerification", "tests"):
    for path in sorted(glob.glob(f"{sub}/**/*.lean", recursive=True)):
        code = strip_comments_and_strings(open(path, encoding="utf-8").read())
        for m in re.finditer(r"(?m)^[ \t]*set_option[ \t]+maxHeartbeats[ \t]+([0-9]+)([ \t]+in\b)?", code):
            val = int(m.group(1))
            has_in = m.group(2) is not None
            if val > 400000:
                hb_gt_400k += 1
            if not has_in and path not in FILEWIDE_HB_ALLOWLIST:
                hb_filewide_unexpected.append((path, val))

if hb_gt_400k > MAX_HB_OVERRIDES:
    print(f"DRIFT: set_option maxHeartbeats > 400000 count = {hb_gt_400k} (ceiling {MAX_HB_OVERRIDES})", file=sys.stderr)
    drift = 1
else:
    print(f"OK   : maxHeartbeats > 400000 = {hb_gt_400k} (<= {MAX_HB_OVERRIDES})")

if hb_filewide_unexpected:
    for p, v in hb_filewide_unexpected:
        print(f"DRIFT: file-wide set_option maxHeartbeats {v} in {p} (use scoped `set_option ... in` or refactor)", file=sys.stderr)
    drift = 1
else:
    print("OK   : file-wide maxHeartbeats allowlist (0 legacy files)")

# --- Ratchet 3: mfExecutableModelFiles transitive import closure guard ---
roots = ["RunarVerification/Pipeline/Defs.lean", "RunarVerification/ANF/Json.lean"]
closure = set()
queue = list(roots)
while queue:
    cur = queue.pop()
    if cur in closure:
        continue
    if not os.path.isfile(cur):
        print(f"DRIFT: executable closure root/import missing on disk: {cur}", file=sys.stderr)
        drift = 1
        continue
    closure.add(cur)
    code = strip_comments_and_strings(open(cur, encoding="utf-8").read())
    for m in re.finditer(r"(?m)^[ \t]*import[ \t]+(RunarVerification(?:\.[A-Za-z0-9_]+)+)", code):
        mod_path = m.group(1).replace(".", "/") + ".lean"
        if mod_path not in closure:
            queue.append(mod_path)

pg_src = open("tests/PipelineGolden.lean", encoding="utf-8").read()
m_list = re.search(r"def mfExecutableModelFiles\s*:\s*List String\s*:=\s*\[(.*?)\]", pg_src, re.S)
if not m_list:
    print("DRIFT: could not parse mfExecutableModelFiles in tests/PipelineGolden.lean", file=sys.stderr)
    drift = 1
else:
    listed = set(re.findall(r'"(RunarVerification/[^"]+\.lean)"', m_list.group(1)))
    missing = sorted(closure - listed)
    nonexistent = sorted(p for p in listed if not os.path.isfile(p))
    if missing:
        print(f"DRIFT: mfExecutableModelFiles in tests/PipelineGolden.lean is missing {len(missing)} module(s) from the Pipeline.Defs + ANF.Json import closure:", file=sys.stderr)
        for p in missing:
            print(f"       - {p}", file=sys.stderr)
        drift = 1
    if nonexistent:
        print(f"DRIFT: mfExecutableModelFiles lists nonexistent file(s): {nonexistent}", file=sys.stderr)
        drift = 1
    if not missing and not nonexistent:
        print(f"OK   : mfExecutableModelFiles covers full executable closure ({len(closure)} modules)")

# --- Ratchet 4: zero unproved `@[implemented_by]` compiler twins (Wave 52) ---
# Only the 2 permanent oracle axioms (`authBackend`, `preimageBackend` in
# `RunarVerification/ANF/Eval/Defs.lean`) may use `implemented_by`; all
# runtime optimizations must use kernel-proved `@[csimp]` theorems.
MAX_IMPLEMENTED_BY = 2
IMPLEMENTED_BY_ALLOWLIST = {"RunarVerification/ANF/Eval/Defs.lean"}
ib_count = 0
ib_unexpected = []
for sub in ("RunarVerification", "tests"):
    for path in sorted(glob.glob(f"{sub}/**/*.lean", recursive=True)):
        code = strip_comments_and_strings(open(path, encoding="utf-8").read())
        hits = re.findall(r"\bimplemented_by\b", code)
        ib_count += len(hits)
        if hits and path not in IMPLEMENTED_BY_ALLOWLIST:
            ib_unexpected.append((path, len(hits)))

if ib_count > MAX_IMPLEMENTED_BY:
    print(f"DRIFT: implemented_by count = {ib_count} (ceiling {MAX_IMPLEMENTED_BY}; use kernel-proved @[csimp])", file=sys.stderr)
    drift = 1
else:
    print(f"OK   : implemented_by = {ib_count} (<= {MAX_IMPLEMENTED_BY}, oracle axioms only; 0 unproved compiler twins)")

if ib_unexpected:
    for p, cnt in ib_unexpected:
        print(f"DRIFT: unproved implemented_by ({cnt}) in {p} (migrate to @[csimp])", file=sys.stderr)
    drift = 1

sys.exit(drift)
PY
then
  drift=1
fi

if [ "$drift" -eq 1 ]; then
  echo "" >&2
  echo "TCB drift detected. Either:" >&2
  echo "  (a) a new axiom/opaque/partial def was added — update" >&2
  echo "      TRUST_MANIFEST.md's counts and §3/§4 inventory." >&2
  echo "  (b) the manifest is stale — refresh." >&2
  echo "" >&2
  echo "Per-file rows ('## Axiom Inventory' in TRUST_MANIFEST.md) are" >&2
  echo "checked too, and must sum to TARGET_AXIOMS. A discharged entry" >&2
  echo "keeps its row with Count = 0 and a discharge note — deleting the" >&2
  echo "row hides the discharge from auditors." >&2
  echo "" >&2
  echo "Per remediation plan (Q1.4): no new opaque-with-stub" >&2
  echo "declarations are permitted. Convert to real def or to bare" >&2
  echo "axiom (function symbol with no body)." >&2
  exit 1
fi

echo ""
echo "TCB counts match TRUST_MANIFEST.md."
