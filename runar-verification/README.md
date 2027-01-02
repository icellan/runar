# Runar Lean 4 Verification

Lean 4 formal verification package for the Rúnar compiler pipeline:
`AST → ANF → [ConstantFold + Prune] → Stack IR → Peephole → Emit → Bitcoin Script`.

The package serves three roles:

1. **Zero-compiler-axiom formal proofs** (`native_decide in TCB: false`, 0 `sorry`)
   proving accept/reject equivalence from Core AST (Pass 4) and ANF IR through
   constant folding, stack lowering, peephole optimization, script emission,
   script parsing, and Bitcoin Script VM execution;
2. **Byte-exact regression checking** (`pipelineGolden`, currently 105/106
   conformance fixtures byte-exact against `expected-script.hex`, 22
   live-regenerated crypto anchors, 0 inherited, 0 inert); and
3. **On-demand translation validation & differential fuzzing** (`runarVerify`,
   `scripts/verify-with-lean.sh`, `scripts/fuzz-verify-lean.sh`,
   `scripts/verify-control-flow-suite.sh`) certifying real compiler outputs in
   both Fold-OFF and Fold-ON modes.

## Current Status

| Area | Status |
|---|---:|
| Conformance fixtures discovered (Lean-recognised) | 106/106 (dynamic `readDir`) |
| ANF parse + well-formedness (`goldenLoad`) | 106/106 |
| ANF JSON round-trip | 106/106 |
| Default byte-exact gate (`pipelineGolden`) | 105/106 byte-exact (83 baseline + 1 Go-only + 22 crypto-pending; default mode live-compiles all 22 crypto anchors, 22 regen-live, 0 inherited, 0 inert; 1/106 DEFERRED `bn254-pairing`) |
| Formal-evidence gate (`pipelineConformance`) | **105/106 VERIFIED-modulo** (**54 `VERIFIED-direct` + 51 `VERIFIED-parametric-ctor` + 0 `VERIFIED-canonical-ctor`**) in Fold-OFF (0 compiler/codegen axioms, 0 `native_decide` repo-wide; modulo ONLY `authBackend` & `preimageBackend`), 1/106 DEFERRED (`bn254-pairing`, 9.45 MB Go-only) |
| Strict verifier & Fold-ON certification (`foldParity`, `runarVerify --self-test`) | **105/105 certified** (all in-scope fixtures incl. `bytestring-index`; **54 `direct` + 51 `parametric-ctor` + 0 `canonical-ctor`**, split as measured by `pipelineConformance` in Fold-OFF) via kernel-proved `VerifierSoundness.checkStrictVerifyKind` + Waves 88/90/94/97–98/102/109 `ParametricCtor`/`ParametricCtorStateful`/`ParametricCtorComplete` & `LargeScriptCheckers` (0 unproved `>50 KB` shortcuts or skips across `runarVerify` & `frontendVerify`: all 7 tail-recursive O(N)-time, O(1)-stack `MINIMALDATA`, `CLEANSTACK`, `OP_RETURN`, and path-sensitive deployed BSV static checkers proved identically equal to the reference definitions in `LargeScriptCheckers.lean`; `schemaVersion: 2`, per-method `methodTheorems`, exact typed ctor validation `readonlyCtorArgValidB` + exact byte re-encoding, universal WOTS+ `parametricCtor_wotsTail_splice_acceptAgrees`, universal Fold-ON capstones, universal `CLEANSTACK` `checkCleanStackParsed_canon_subst`, post-Genesis `OP_RETURN` composition, Wave 97 zero-`PushTxOracleConsistentFor` tx-bound SDK `runBsvConsensusBytes` capstones, AND Wave 98/109 honest template vs bound-program reporting: on unbound templates, **105/105** live byte-exact vs `expected-script.hex`, **105/105** `minimalData`, **105/105** `pinAligned`, **`fullWrapper=79/105`**, **`cleanStack=78/105`** — unbound parametric-ctor templates do NOT claim full-wrapper/clean-stack until bound with concrete typed constructor arguments via `--verify-deployed` → `bound-program-and-assembly`) + **13/13 live fee-paying wire-level `scriptSig \|\| scriptPubKey` strict-BSV ECDSA spend witnesses (44/44 total exported rows) + 14/14 path-sensitive static BSV lifting checks** (`P2PKH.unlock` incl. compiled-ANF tx-bound converse `compiled_p2pkh_txBound_any_wire_spend_implies_authorized`, `Auction.{bid,close}`, `SimpleNFT.{transfer,burn}`, `FungibleToken.{transfer,send,merge}` incl. Wave 103 F-0229 3322B `0xfd` multi-byte varint + `vout ≤ 1` + `0x61ab` prologue 2-signed-input FT merge with independent bad-sig rejection on both inputs, Wave 101 `FungibleTokenMultiByte.mint->transfer(0xfd)->merge` real 3-tx chain where `txTransfer` has a ~6.8 KB `0xfd`-varint `scriptSig` parsed on-chain by `txMerge`, `Escrow.release`, `CovenantVault.spend` incl. mid-script `OP_CODESEPARATOR` offset tracking, AND Wave 93/95 `StatefulBindingAll.bump` current 617B `0x43` + legacy 660B `0x41` `@bindingVariant all` Chronicle `nVersion = 2` accepted + `nVersion = 1` rejected + wrong continuation rejected; BIP-62 `LOW_S` + `SIGPUSHONLY` + `MINIMALDATA`, `totalIn > totalOut`, 30/30 tampered/v1 rejections, gated in `ci.yml`, Waves 72/74–75/78/93/95–96/101–103/110–111) + hardened `--verify-spend <spend-spec.json>` (independent `consensusStatus`/`policyStatus` `"accepted"\|"rejected"\|"unsupported"` aligned to `bitcoin-sv v1.2.3`, `SIGHASH_CHRONICLE` `0x20` → `unsupported`, 65B uncompressed SEC1 pubkey, `9 ≤ sig.size ≤ 73` strict DER cap, top-first `OP_CHECKMULTISIG`, signed 32-bit `nVersion`, uint32 checks, `totalOut ≤ totalIn`, `SIGPUSHONLY`) & `--dump-concrete-witnesses` CLI modes (Waves 91/95/101/110) + strict `--verify-deployed` translation validation (derives `constructorSlots`/`codeSepIndexSlots`/`codePartLenSlots` directly from IR, enforces typed ctor arg validation `readonlyCtorArgValidB` + exact byte re-encoding & mutable `stateFields`/raw-state schema against the Lean `sdkGetLockingScript`/`sdkSerializeState` model, upgrades bound instances to `bound-program-and-assembly`, AND runs unconditional `LargeScriptCheckers.checkPathStaticDeployedForIrTR` gating `staticBsvAligned` across all script sizes — cross-checked externally against **all 7 SDKs** via `verify-7sdk-deployed.sh` + CI Zig 0.16 job: TS, Go, Rust, Python, Ruby, Java, Zig 0.16 — and wired into all **7 SDKs** + `packages/runar-cli`, Waves 74/77/85/89/91/94/98/100/102/109/112) + **60/60 live 6-compiler `--verify-lean` bridge** (`verify-native-compilers-lean.sh`: Go, Rust, Python, Ruby, Java, TS, + Zig 0.16 in CI, Waves 92/100/109) |
| Complex control flow & chained private helpers (`controlFlowVerify`, `verify-control-flow-suite.sh`) | **62/62 source contracts (Fold-OFF & Fold-ON) + 3/3 F-0052 `--ir` contracts PASSED** (60/62 + 3/3 certified incl. Wave 84 `f0052-zero-mutable-csoh`, `f0048-gss-keep-bool`, `x0005-arm-local`, `x0005-arm-local-param`; `x0004-reassign` & `f0130-param-rebound` rejected by design as immutable-param guards) + concrete differential tests including **Wave 65 Bug A & Bug B `sinkBelow` fixes** across all 7 compiler tiers + `Lower.lean` |
| Front-end Pass 3 + Pass 4 + Pass 4.5 EC opt (`Frontend/*`, `verify-frontend-ast.sh --include-large`, `verify-go-frontend-ast.sh`) | **103/104** Pass-3 typed (only intentional NEW-008 `oversize-bigint-shift` excluded), **104/104 (232/232 checks)** byte-exact TS AST → Lean `compileHexSafe` parity with **0 `canonical-ctor`** (Wave 102 universal `ParametricCtor` certification wired directly into `tests/FrontendVerify.lean`), **771/771 eligible (0 skipped, 0 failed)** multi-language Go Pass 1–3 AST → Lean `frontendVerify` byte-exact + certified parity across **all 9 surface languages** (`.runar.{go,rs,ts,py,sol,move,rb,zig,java}`, every `frontendVerify` error treated as a hard failure, wired into `ci.yml` + `fuzzer-nightly.yml`, Waves 73–74/78/80/100/102), **unconditional** secp256k1 group-order & 7-stage capstones (Wave 53a), first-principles `OP_PUSH_TX` ECDSA verification + **kernel-proved Tonelli–Shanks point decompression** (`ecDecompressPubKeyRaw_ecEncodeCompressed`, `ecdsaVerifyDerSecp256k1_sign_sound`) + explicit cryptographic assumption `Hash256NoModNCollision` / `EcdsaVerifySoundForTxHash` (NOT Lean theorems) + concrete kernel non-vacuity witness `ecdsaVerifyDerSecp256k1_concrete_txHash_witness` (`Secp256k1Ecdsa.lean`, `ConcreteSpendWitnesses.lean`, Waves 61/66–67/72/75/77/97), tx-indexed `authBackend`/`preimageBackend` with lossless `encodeTxAuthKey` & multi-tx noncontradiction (Wave 67), pre-deserialization stateful entry typing (`PreDeserializeEntry.lean`, Wave 57), **72+** compiled-byte security invariants incl. Wave 103 upgraded shipped `FungibleToken` (`transfer`+`send`+`merge` with F-0229 `0xfd` multi-byte varints up to `scriptSig.size < 65536`, `companionVout ∈ {0, 1}`, and `0x61ab` prologue check, proved in `ShippedContractInvariants.lean` + `MultiTxProtocolInvariants.lean`: `parseCompanionParentTxOutput_serializeSpendingTx`, `parseCompanionParentTxOutput1_serializeSpendingTx`, `companionParentOutput_derives_otherBalance`, `ftPoolTrace_supply_conserved`) + Wave 101 `FtMultiByteMerge`, `Auction`, `SimpleNFT`, `Escrow`, `CovenantVault`, `CrossCovenantRef`, `OrdinalNFT`/`BSV21Token` — ALL migrated off legacy single-tx `PushTxOracleConsistent` onto per-tx `AuthBackendTxBound` + `EcdsaVerifySoundForTxHash` (`ShippedContractInvariants.lean`, `ShippedCovenantInvariants.lean`, `StatefulCorpusInvariants.lean`, `FtMultiByteMerge.lean`, Waves 56/59/64/68–69/71/76–77/101/103), **outpoint-linked `k`-step multi-tx inductive protocol invariants** bound to per-tx `AuthBackendTxBound` (`MultiTxProtocolInvariants.lean`, Waves 64/69/71/77/103), zero-`hAnfCommit` single-`SpendingTx` exact `tx.outputs` + per-output `satoshis` export capstones (`StatefulOutputCapstones.lean`, Waves 59/68/71/77/97, under explicit `Hash256CollisionFreeAt`) + **Wave 99 universal compiler epilogue theorem** (`lowerStatefulMethodIn_continuation_hasHashOutputsEpilogue` & wire-level `bsvWireSpend_{nonPushOnly,extraItems,dispatch_invalidSelector}_rejected`, `WireUnlockConverse.lean`), and exact `packages/runar-sdk` `getLockingScript()` + active-pin compiler-template bridge (`sdkBuildCodeScript_withPinSlots_eq_patchDirectEmit`, incl. F-0141 `codePartLenSlots`-only artifacts) + full static valid+invalid-selector deployed capstone (`sdkGetLockingScript_bsvConsensus_txBound_verifyOnly_full_capstone` & Wave 97 `parametricCtor_stateful*_sdkGetLockingScript_bsvConsensus_txBound_acceptAgrees`, ZERO `BsvConsensusBytesAligned` and ZERO `PushTxOracleConsistentFor` premises, `DeployedLockingScriptCapstone.lean`, `ParametricCtorComplete.lean`, Waves 60/70–71/76–77/80/97) |
| Project axioms (`scripts/check-tcb-drift.sh`) | **2** (was 125 → 40 → 2; **0 compiler/codegen axioms** — ONLY `authBackend` & `preimageBackend` in `ANF/Eval/Defs.lean`) |
| Unproved `@[implemented_by]` compiler twins (Ratchet 4) | **0** (all 33 fast-path twins migrated to kernel-proved `@[csimp]` in Wave 52; `implemented_by = 2`, oracle axioms only) |
| Opaque defaults / `partial def` (`RunarVerification/`) / `sorry` / `native_decide` / Lean warnings | **0 / 0 / 0 / 0 / 0** (across all tracked modules, `RUNAR_LEAN_STRICT=1` enforced in PR CI, Waves 87/90/93/98–112; Waves 109–112 close all remaining open/partial findings `F1`, `F3`, `F4`, `F5`, `F6`, `F8`, `F9`, `F10`, `F12` of external re-review `69d21cf5`: honest unbound template reporting `cleanStack=78/105` & `fullWrapper=79/105` vs bound-program certification `--verify-deployed` → `bound-program-and-assembly`, typed ctor validator `readonlyCtorArgValidB`, `bitcoin-sv v1.2.3` consensus-vs-policy `BsvExecFlags.forBsvProfile` + `9 ≤ sig.size ≤ 73` DER cap + universal 65B uncompressed SEC1 pubkey `ecDecompressPubKey_uncompressed_65B_valid` + top-first `OP_CHECKMULTISIG` + `SIGHASH_CHRONICLE` → `unsupported`, real-compiler tx-bound P2PKH converse `compiled_p2pkh_txBound_any_wire_spend_implies_authorized` + general stateless strict-VM transfer `compileHexSafe_complete_stateless_strictBsv_acceptAgreesClean`, fail-closed `ANFMethod.sigHashType` + non-vacuous `sighashNone_terminal_wf_and_reachable`, real-`SpendingTx` disjointness-enforced `FtLedgerStep`/`FtLedgerTrace`, fail-closed CLI `abiSha256`/`hardeningTarget`/`verifierVersion` + SDK `requireAbiSha256 = true` & broadcast output-0 guard, and 44/44 live per-row `--verify-spend` + 16/16 strict-sig differential matrix vs `bsvs`) |
| 4-way VM differential & concrete-spend oracle (`verify-vm-differential.sh`, `verify-bsvs-concrete-spends.sh`, `fuzz-vm-differential.sh`) | **196/196 v2 + 21/21 strict v1** adversarial vectors + **1,600+/1,600+** random programs across **16** opcode families (incl. `opreturn_codesep`, `OP_BIN2NUM` on `.vBool`, v1 `SIGPUSHONLY`, Chronicle v2 `SIGPUSHONLY`/`NULLFAIL`/`NULLDUMMY` relaxation, & push-opcode `MINIMALDATA`) vs `@bsv/sdk` `Spend`, Go `go-sdk v1.2.21` (`script/interpreter`), AND **CI-gated** external black-box `bsv-script-lean` (`bsvs`, `bitcoin-sv v1.2.3` `--config sv` & `--config teranode`, built from pinned public commit `c349e9d9bd2319fc37cfd80bcb99da42731bc8e4` into `/tmp` & cached in `~/.cache/bsvs/` with `RUNAR_REQUIRE_BSVS_ORACLE=1` on every PR in `ci.yml`, invoked strictly as an external subprocess with zero Open BSV License v5 code imported into MIT `runar`, Waves 104 & 112) + **44/44 real compiled Rúnar spend transactions** (14 valid accepted + 30 tampered/v1 rejected, exact 44-ID set, run LIVE per-row through `runarVerify --verify-spend`) + **16/16 strict-sig & consensus-vs-policy differential vectors** (65B uncompressed pubkey, 74B DER, top-first multisig, `NULLFAIL`, `SIGPUSHONLY`, v1 consensus vs policy divergence + `SIGHASH_CHRONICLE=unsupported`) 100% verdict-matched against `bsvs corpus` (`sv` & `teranode`, **0 unexpected drifts**); unified BSV consensus VM (`runBsvConsensusBytesStrict` + `scriptAcceptsBsv`: byte-exact `OP_CODESEPARATOR` slicing, post-Genesis `OP_RETURN`, exact `BsvExecFlags.forBsvProfile` consensus vs policy separation, `9 ≤ sig.size ≤ 73` strict DER cap, 65B uncompressed SEC1 pubkey, top-first `OP_CHECKMULTISIG`, version-gated `SIGPUSHONLY`, push-opcode + numeric `MINIMALDATA`, optional `MINIMALIF`, BIP-146 `NULLFAIL`, BIP-147 `NULLDUMMY`, `SIGHASH_FORKID`, Chronicle `nVersion` malleability gate `enforceNonMalleability` / `bsvExecFlagsForTxVersion` / `ecdsaVerifyDerSecp256k1ForVersion`, Waves 58/61/63/66/78/93/95–96/100–104/110–112) |
| Multi-SDK & Multi-CLI Lean certificates (Waves 62, 89, 91, 92, 100) | **All 7 SDKs** (`packages/runar-{sdk,go,rs,py,rb,java,zig}`) implement `verifyLeanCertificate` / `assertValidLeanCertificate` / `verifyContractInstance` / `buildLeanDeployedVerifySpec` (incl. `parametric-ctor` + nested `FixedArray` state derivation + live `runarVerify --verify-deployed` tests across all 7 SDKs via `verify-7sdk-deployed.sh` + CI Zig 0.16) passing the shared 14-vector suite (`conformance/lean-certificate-vectors.json`); **all 7 compiler CLIs** support `--verify-lean` and `--verify-lean-direct` (60/60 live 6-compiler + CI Zig 0.16 end-to-end verified via `verify-native-compilers-lean.sh` & `ci.yml`) |
| BSV resource & spendability profile (`runarVerify`, `scripts/report-resource-profile.sh`) | **13/13** flagship contracts profiled (script size, accurate multisig `sigOpCount`, `maxStackEstimate`, opcode counts, deploy + spending-tx fee estimates at 1 sat/KB, 10 MB post-Genesis policy cap, Waves 56/57) |
| Crypto codegen-to-spec proofs (0 axioms, 0 `native_decide`) | **13 primitive families** (note `F-0164`: SLH-DSA 192/256 use SHA-256 on BSV Script since BSV lacks `OP_SHA512`; 128s/128f match standard FIPS 205 SHA-256) + **1,408 external KATs** (`tests/CryptoSpecKat.lean`) |

All 106 discovered fixtures in the 106-fixture corpus (currently 106) parse and
round-trip cleanly; **105/106 are byte-exact** and **105/106 VERIFIED**-modulo with zero
compiler axioms, zero `native_decide`, zero unproved `@[implemented_by]` compiler
twins, and zero Lean warnings (modulo only the 2 external VM oracle axioms
`authBackend` and `preimageBackend`), while 1/106 DEFERRED (`bn254-pairing`) is
Go-only and awaits a Lean lowering port.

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
`source.json`, all seven must produce byte-identical ANF IR and
byte-identical Bitcoin Script hex. Frontend parity (parse-only) holds
across all nine surface formats with no per-fixture opt-out. This is
enforced in repository CI by `conformance/runner/runner.ts`
(`runAllParserOnlyChecks` plus the ANF-IR / hex parity matrix) and
provides the empirical bridge between the verified Lean compiler model
and the seven production compiler implementations (all former Lean
codegen-soundness axioms were discharged in Waves 1–24).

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

All **105/105** in-scope conformance fixtures (`bn254-pairing` is Go-only and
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
106 fixtures (discovered dynamically via `readDir`); current report is
**105/106 VERIFIED**-modulo (+ 1/106 DEFERRED, `bn254-pairing`)
with **0 compiler/codegen axioms**, **0 `native_decide` repo-wide**, and
**0 unproved `@[implemented_by]` compiler twins** (sound conditional only on
the 2 permanent VM oracle axioms `authBackend` and `preimageBackend` in
`TRUST_MANIFEST.md`). Every domain predicate the harness checks
(`AreRunarEmittableWithIf`, `peepholePassAllFlat_preconditions`,
`ValidTxContext`, and the `CompSim` / `ConstantFold` / `Frontend` structural
predicates) is `Decidable` in the canonical Boolean-checker style.

Phase B + Waves 1–5 complete (zero-axiom codegen-to-spec for all 13 crypto
primitive families): SHA-256 compress/finalize, RIPEMD-160, hash160, hash256,
BLAKE3, secp256k1 (10/10 including `ecMul`/`ecMulGen`), NIST P-256 / P-384
(14/14), ECDSA, BabyBear base field + degree-4 extension, Merkle root, WOTS+ &
RFC 8391 WOTS+, SLH-DSA (all 6 FIPS 205 SHA-2 parameter sets), and Rabin are
all proved directly in Lean (`Stack/CompSim/`) against their concrete/spec
definitions in `Crypto/Spec.lean` with **0 codegen axioms** and **0
`native_decide` in TCB**. Compound builtins (`extractOutputHash`,
`buildChangeOutput`, `computeStateOutput`, `super`) and 11 math/byte builtins
(`safediv`, `safemod`, `divmod`, `clamp`, `sign`, `mulDiv`, `percentOf`,
`pow`, `sqrt`, `gcd`, `log2`) ship as concrete `def`s.

Phase D + Wave 5b complete: `Pipeline.lean` has **0 axioms** (the final 3
compiler axioms — `crypto_call` residual, `ecMul`/`ecMulGen`, and `asm-raw-script` —
were retired in Wave 5b). All **105/106 VERIFIED** (modulo only the 2 VM oracle
axioms `authBackend` & `preimageBackend`)
fixtures are discharged directly by zero-compiler-axiom `CompSim` end-to-end
theorems in `Stack/CompSim/EndToEnd.lean` and `ANF/ConstantFoldEndToEnd.lean`.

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

For every in-scope fixture in `conformance/tests/`, the Lean 4 kernel
mechanically derives observational consensus acceptance (`acceptAgrees` /
`acceptAgreesClean`) from Pass-3 typechecked Core AST (Pass 3–4.5) and ANF
IR through constant folding, EC algebraic optimization, stack lowering,
peephole optimization, script emission, script parsing, and Bitcoin Script VM
execution — modulo only the documented **2-axiom** external VM oracle trust base
(`authBackend`, `preimageBackend`; **0 compiler/codegen axioms**,
**0 `native_decide` repo-wide**, **0 unproved `@[implemented_by]` compiler twins**;
see `TRUST_MANIFEST.md` §"v1 Trust Boundary"), backed by the project's 7-tier
cross-compiler conformance suite and `@bsv/sdk` VM differential fuzzer. The result is:

105/106 fixtures (discovered dynamically) classified **105/106 VERIFIED**
(1/106 DEFERRED `bn254-pairing`) by `tests/PipelineConformance.lean` and
**104/105** certified (`fullWrapper`, `cleanStack`, `minimalData`, `pinAligned`)
by `runarVerify --self-test`, gated in CI on every PR.

Concretely:

* **Full-stack unbroken 7-stage `Pass-3 → AST → Fold → EcOpt → compileHexSafe` theorems**
  (`Frontend/{Pass3Verify,Pass3MethodsVerify,StatefulPass3Verify,StatefulPass3MethodsVerify,LowerProof,StatefulProof,FullPipelineCapstone}.lean`,
  `Stack/CompSim/{CompileHexSafeFullWrappers,CompileHexSafeActivePins,CompileHexSafeComplete,CompileHexSafeEcUnified,CompileHexSafePass3MUnified}.lean`):
  `#audit_axioms`-gated capstones (`native_decide in TCB: false`) composing Pass 3
  typechecking (stateless & stateful, arbitrary-depth private helpers), Pass 4 AST→ANF
  lowering, Pass 4.25 constant folding, Pass 4.5 EC algebraic optimization, full-wrapper
  and active-pin `compileHexSafe`, and BIP-62 `CLEANSTACK` + `MINIMALDATA`.
* **Zero-compiler-axiom `ANF → [Fold] → Script` capstones**
  (`Stack/CompSim/EndToEnd.lean`, `ANF/ConstantFoldEndToEnd.lean`):
  straight-line, arbitrary-depth control-flow & chained private helper calls,
  multi-method dispatch, stateful `OP_PUSH_TX` low-S contracts, WOTS+ tails, and
  `asm-raw-script`.
* **72+ compiled-byte security invariants** (`Stack/CompSim/{ContractInvariants,ProductionInvariants,CorpusInvariantBindings,StatefulCorpusInvariants,FlagshipSecurityInvariants,FlagshipSecurityInvariants2,ShippedContractInvariants,ShippedCovenantInvariants,MultiTxProtocolInvariants}.lean`):
  P2PKH, dual-key escrow, Counter/HTLC dispatch, hybrid P-256/k1 wallet, TokenNFT,
  Auction, TokenFT split conservation, 2-of-3 MultiSig, R-122 replay-guarded active-pin
  covenant, Oracle+Merkle, RFC 8391 WOTS+, FIPS 205 SLH-DSA-128s, Schnorr ZKP, Rabin
  oracle, and NIST P-384 wallet.
* **13 crypto primitive families proved directly** (0 codegen axioms) + **1,408 external KATs**
  (`tests/CryptoSpecKat.lean`): SHA-256, RIPEMD-160, hash160, hash256, BLAKE3, secp256k1
  (10/10), NIST P-256 / P-384 (14/14), ECDSA, BabyBear field + degree-4 extension, Merkle
  root, WOTS+ & RFC 8391 WOTS+, SLH-DSA (all 6 FIPS 205 SHA-2 parameter sets), and Rabin.
* **Mechanically checked, minimal trust footprint.** Only **2 axioms** remain in
  `TRUST_MANIFEST.md` (reduced from 125 → 40 → 2; **0 compiler/codegen axioms**,
  **0 `native_decide` repo-wide**, **0 unproved `@[implemented_by]` compiler twins**),
  ratchet-enforced via `scripts/check-tcb-drift.sh` (Ratchets 1–4) and
  `RUNAR_LEAN_STRICT=1 ./scripts/lean-verify.sh` (**0 warnings** across all tracked modules).
* **On-demand translation validator & differential fuzzers** (`runarVerify`,
  `scripts/verify-with-lean.sh`, `scripts/verify-frontend-ast.sh`,
  `scripts/verify-vm-differential.sh`, `scripts/fuzz-vm-differential.sh`,
  `scripts/fuzz-ast-lean.sh`, `scripts/verify-control-flow-suite.sh`) certifying real
  compiler outputs in both Fold-OFF and Fold-ON modes and fuzzing the VM against `@bsv/sdk`.
* **CI integration** — every PR runs `RUNAR_LEAN_STRICT=1 ./scripts/lean-verify.sh`,
  `scripts/check-tcb-drift.sh`, `goldenLoad`, `roundtrip`, `pipelineGolden`
  (94/106 byte-exact), `scripts/run-pipeline-conformance.sh`, `foldParity`,
  `runarVerify --self-test`, `controlFlowVerify`, `frontendVerify`, `cryptoSpecKat`, and
  `wotsPlusKat`.

## Active References

* `TRUST_MANIFEST.md` is the authoritative trusted-computing-base and
  assumption inventory.
* `CORRECTNESS.md` summarizes the end-to-end verification architecture,
  theorem inventory, and real compiler bugs caught by the Lean validator.
