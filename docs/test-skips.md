# Test Skip Inventory

This file is the audit of every explicit test-skip in the Rúnar test corpus, classified
by category. It exists so a reviewer can tell at a glance which skips are intentional
preconditions ("Environmental"), which are placeholders for unimplemented work
("Gap"), and which are leftover obsolete guards ("Stale"). The expectation is that
the **Stale** column stays empty: any new stale skip should be removed in the same PR
as the change that made it obsolete, and any new Gap skip must reference the tracker
issue that owns the missing piece.

## How to add a skip

A skip not in this file is a bug. If you must skip a test:

1. Add a row to the inventory below with `file:line`, the skip mechanism, and a
   precise reason. If the precondition is reproducible (regtest node, env var,
   build artifact), say exactly what to flip to make the test execute. The
   `file:line` is machine-checked: a row whose location cannot be parsed is a
   hard failure, because such a row documents nothing and is invisible to the
   orphan/stale reconciliation.
2. Pick a category (Environmental / Gap / Stale) — the set is closed and
   checked. Stale skips should be deleted in the same PR that made them
   obsolete — the only valid `Stale` row is one that's about to be removed. A
   `Gap` row must name the tracker issue (`#<number>`) that owns the missing
   piece, and the `### Gap skips` / `### Stale skips` sections must state a
   count that matches the table. A footer that says "None" while a `Gap` row
   exists is a hard failure: that exact contradiction once let a reader
   conclude there were zero deferred defects while an S0 was open.
3. Never add a silent skip. The Zig integration suite previously contained 162
   `catch |err| { std.log.warn("skipping"); return; }` blocks that the test
   runner reported as PASSED. They were all converted to `try` (real failures
   surface) or to negative-test patterns that return `error.TestUnexpectedResult`
   on unexpected success. CI lints for the surface markers — see
   `.github/workflows/ci.yml` job `lint-no-silent-skips`.

## Anchor accuracy

The `file:line` in each row is the **only sound anchor**. `scripts/audit-test-skips.py`
matches a live skip to its row by exact `file:line` first; only if that fails does it
fall back to pairing leftovers within the same file by whole-token overlap between the
skip snippet and the row's cells.

That fallback is a churn-tolerance heuristic, not a check. It exists so a skip whose
line merely drifted is not reported as an orphan skip and a stale row at the same time.
It cannot tell "the same skip, moved" from "a different skip, added in the same file",
so a row whose line number is stale is a real defect even while the audit is green:
it means the audit is pairing on prose instead of on the anchor. Keep the line numbers
current in the same PR that moves them.

The predicate this fallback used compared tokens as **substrings** of the row's
concatenated prose, which made it near-vacuous — a two-character token such as `it`
matches inside the word "with". Measured, it paired a mean of 38.2 of 87 rows per
snippet and let 164 of 164 sites be swapped for an undocumented skip.

### Anchoring is by SCOPE; `file:line` is advisory

The audit now anchors each skip to the **named scope it lives in** — the test,
helper, class or module that `enclosing_scope` resolves from the source — and
matches that against the names a row states in its first column. The recorded
`file:line` is **advisory**: reported when it disagrees, never load-bearing. A
commit that shifts every line in a test file therefore changes nothing, because
the scope moves with its code.

Write the row's first column so it NAMES the scope. These shorthands are
understood, because the table already used them:

| written in the row | also matches |
| --- | --- |
| `` `TestFoo_Bar` `` | exactly that scope |
| `` `TestFoo_Bar` `` (+ `` `_Baz` ``) | `TestFoo_Bar_Baz` |
| `` `TestFoo_Bar` `` / `` `_Baz` `` | `TestFoo_Baz` |
| `` `TestSourceCompile_*` `` | any scope with that prefix |
| `` `e2e FixedArray: X ...` `` | any scope with that prefix |
| a multi-word `describe` title | a scope whose every word appears in the cell |

A class-scoped skip (a JUnit `@EnabledIfEnvironmentVariable` on the class) is
anchored by naming the class **or** any test method declared in it.

### The un-anchored ratchet

`UNANCHORED_PIN` in `scripts/audit-test-skips.py` is the **exact** number of
skips whose file is documented but whose scope no row names. It is exact, not a
maximum:

* Adding a skip whose scope no row names pushes the count up and **fails**.
  Name the scope in this file — do not raise the pin.
* Repairing an anchor pushes the count down and also **fails**, so the
  decrement is a deliberate, reviewed line in the same commit. The pin only
  ever ratchets down.

**The pin is currently 0** — every skip in the corpus is anchored, so an
un-anchored skip fails the build outright rather than joining a backlog.

It was 58 when scope anchoring landed. That backlog was anchor rot in two
independent dimensions at once: rows naming tests that had been renamed away
(`TestCLI_SP1FriIRGuard` had become `TestCLI_IRPath_RefusesUnsoundSP1FriVerifier`,
`TestIntegrationCompiler` had become `TestTStoGoIntegration`), and bulk rows
citing many lines while naming a single `describe`. Both were invisible for as
long as the predicate matched on prose, which is the reason to keep the pin at 0
rather than let a new backlog accumulate.

`scripts/audit-test-skips.py --self-test` pins the floors: an unrelated snippet
must not pair, a row naming the wrong scope must not pair, a scope name that is
only a substring of a row token must not pair, and a drifted skip must still
pair with its own row.

## Categories

- **Environmental** — the test depends on a precondition that the local machine may
  not satisfy (live regtest node, BRC-100 wallet endpoint, optional toolchain, large
  fixture file regenerated out of band, `-short` flag for >10 s tests, missing
  optional examples directory). The skip is correct; running the test under the
  documented precondition makes it execute.
- **Gap** — functionality is not yet implemented. The skip masks a real gap and
  must reference the tracker issue that owns the missing piece. Open issue first;
  link to it in the inventory row.
- **Stale** — the skip is obsolete; the test should run unconditionally. The audit
  removes these and replaces them with the actual assertion.

## Inventory

| Test | File:line | Category | Rationale |
|---|---|---|---|
| `TestWOTS_ScriptExecution` (+ `_TamperedSig`, `_WrongMessage`) | `conformance/script_execution_test.go:1093,1123,1154` | Environmental | WOTS+ script execution is several seconds per test. Run with `go test -count=1 ./...` (no `-short`) to enable. |
| `TestStatefulWOTSGate_ScriptExecution` (+ `_TamperedSig`) | `conformance/script_execution_test.go:1218,1326` | Environmental | Composes the stateful preimage/continuation covenant with a WOTS+ verify in one script (`examples/ts/stateful-wots-gate/StatefulWOTSGate.runar.ts`); same WOTS+ cost as the plain `TestWOTS_ScriptExecution` rows. Drop `-short` to enable. |
| `TestSLHDSA_ScriptExecution` (+ `_TamperedSig`, `_WrongMessage`) | `conformance/script_execution_test.go:1432,1483,1521` | Environmental | SLH-DSA-SHA2-128s generates a ~248 KB script; running it through the BSV interpreter takes minutes. Drop `-short` to enable. |
| `TestSLHDSA128f_ScriptExecution` (+ `_TamperedSig`, `_WrongMessage`) | `conformance/script_execution_test.go:2249,2263,2281` | Environmental | SLH-DSA-SHA2-128f generates a ~534 KB script. Drop `-short` to enable. Accept test: the compiled script must accept a valid signature (the pre-existing `emitSLHHmsg` multi-block CAT-order codegen bug is now fixed, audit #2). |
| `TestSLHDSA192s_ScriptExecution` (+ `_TamperedSig`, `_WrongMessage`) | `conformance/script_execution_test.go:2313,2327,2345` | Environmental | SLH-DSA-SHA2-192s generates a ~277 KB script. Drop `-short` to enable. Accept test: script must accept a valid signature (the `emitSLHHmsg` + `emitSLHFors` a=14 codegen bugs are now fixed, audit #2). |
| `TestSLHDSA192f_ScriptExecution` (+ `_TamperedSig`, `_WrongMessage`) | `conformance/script_execution_test.go:2363,2377,2395` | Environmental | SLH-DSA-SHA2-192f generates a ~788 KB script; the largest of the six parameter sets. Drop `-short` to enable. Accept test: script must accept a valid signature (the `emitSLHHmsg` codegen bug is now fixed, audit #2). |
| `TestSLHDSA256s_ScriptExecution` (+ `_TamperedSig`, `_WrongMessage`) | `conformance/script_execution_test.go:2413,2427,2445` | Environmental | SLH-DSA-SHA2-256s generates a ~369 KB script. Drop `-short` to enable. Accept test: script must accept a valid signature (the `emitSLHHmsg` + `emitSLHFors` a=14 codegen bugs are now fixed, audit #2). |
| `TestSLHDSA256f_ScriptExecution` (+ `_TamperedSig`, `_WrongMessage`) | `conformance/script_execution_test.go:2463,2477,2495` | Environmental | SLH-DSA-SHA2-256f generates a ~734 KB script; minutes on the go-sdk interpreter. Drop `-short` to enable. Accept test: script must accept a valid signature (the `emitSLHHmsg` codegen bug is now fixed, audit #2). |
| `TestWOTS_ValidSpend` / `TestWOTS_TamperedSig_Rejected` / `TestWOTS_WrongECDSASig_Rejected` | `integration/go/wots_test.go:168,219,268` | Environmental | Same WOTS+ slowness; integration suite already requires `-tags=integration` + regtest, dropping `-short` enables. |
| `TestSLHDSA_*` regtest tests | `integration/go/slhdsa_test.go:173,219,263` | Environmental | Same SLH-DSA cost note as conformance row. |
| `TestGroth16WA_Regtest_Deploy_SP1` / `TestGroth16WA_Regtest_ValidSpend_SP1` / `TestGroth16WA_Regtest_TamperedProofA_Rejected` / `TestGroth16WA_Regtest_TamperedGradient_Rejected` | `integration/go/groth16_wa_test.go:418,437,459,506` | Environmental | Witness-assisted Groth16 verifier produces a ~470 KB locking script; full deploy + spend round-trip is multi-second. |
| `TestGroth16WASDK_*` | `integration/go/groth16_wa_sdk_test.go:113,187` | Environmental | Same Groth16 WA cost. |
| `TestSchnorr_ValidProof` / `TestSchnorr_InvalidS_Rejected` | `integration/go/schnorr_zkp_test.go:289,343` | Environmental | Schnorr verifier exercises full secp256k1 EC scalar-mul on the interpreter; multi-second. |
| `TestCLI_Groth16WA_SP1` | `compilers/go/groth16_wa_cli_test.go:22` | Environmental | Builds the compiler binary and runs an end-to-end CLI invocation against the SP1 v6.0.0 fixture (~10 s). |
| `TestCLI_Groth16WAVKFlag_UnreachableWithoutIt` / `TestCLI_Groth16WAVKFlag_CompilesWithIt` / `TestCLI_Groth16WAVKFlag_CompilesWithIt_IRPath` | `compilers/go/groth16_wa_vk_flag_cli_test.go:37,55,97` | Environmental | Same CLI-binary-build + SP1 v6.0.0 fixture cost as `TestCLI_Groth16WA_SP1`; this trio instead exercises the `--groth16-wa-vk` flag on the main `--source`/`--ir` compile path (F-305). |
| `TestGroth16WA_EndToEnd_SP1Proof_Script` | `packages/runar-go/bn254witness/sp1_script_test.go:207` | Environmental | Script execution of the Groth16-WA verifier against the SP1 fixture is minutes-long on the go-sdk interpreter. |
| `TestF0050_GrothWA_Threshold2048_TamperedWitnessRejected` | `packages/runar-go/bn254witness/f0050_threshold_e2e_test.go:75` | Environmental | `if testing.Short()` guard — runs the raw witness-assisted Groth16 verifier at ModuloThreshold 2048 on the trivial instance once per case on the go-sdk interpreter (honest control, Miller gradient +1 at first/middle/last, wrong residue coefficient, wrong in-range scaling index, swapped prepared-inputs point, false public input), each forgery required to fail on a verify opcode rather than a resource abort (F-0050). The sibling `TestF0050_GrothWA_Threshold2048_HonestProofAccepts` has no guard and always runs. Drop `-short` (default `go test ./...`) to enable. |
| `gk005CaseThr` (reached through `gk005Case` by `TestGKBUG005_WithMSM` / `TestGKBUG005_Raw` / `TestGKBUG005_WithMSMOptimized` at ModuloThreshold 0, and directly by `TestF0050_GKBUG005_WithMSMOptimized_Threshold2048` / `TestF0050_GKBUG005_Raw_Threshold2048` at 2048) | `compilers/go/codegen/gk_bug_005_forged_power_witness_test.go:333` | Environmental | `if testing.Short()` guard — every subtest executes the full witness-assisted Groth16 verifier (SP1 v6.0.0 fixture, ~1.5 MB) on the go-sdk interpreter, 39 executions in all (honest proof, false statements and forged residue witnesses, GK-BUG-005). F-0050 moved the guard from `gk005Case` into `gk005CaseThr`, which `gk005Case` now wraps with threshold 0. Drop `-short` (default `go test ./...`) to enable. |
| `TestF0050_SP1_WithMSMOptimized_Threshold2048_TamperedRejected` | `compilers/go/codegen/f0050_threshold2048_sp1_test.go:46` | Environmental | `if testing.Short()` guard — runs the optimised MSM-bound witness-assisted Groth16 verifier at ModuloThreshold 2048 (SP1 v6.0.0 VK + proof) on the go-sdk interpreter several times: honest control plus a wrong mid-loop Miller gradient, a negated proof A and a mismatched on-chain public input, each of which must be rejected by a verify opcode (F-0050). Drop `-short` (default `go test ./...`) to enable. |
| `TestGKBUG005_HonestNonZeroScalingAccepted` | `compilers/go/codegen/gk_bug_005_forged_power_witness_test.go:522` | Environmental | `if testing.Short()` guard — executes the raw, WithMSM and optimised WithMSM Groth16 verifiers on synthetic honest proofs whose residue scaling index is 1 and 2 (six full-verifier runs on the go-sdk interpreter, GK-BUG-005). Drop `-short` to enable. |
| `TestGKGAP009_WAVerifierRejectsAliasedCoordinates` | `compilers/go/codegen/gk_gap_009_wa_coordinate_alias_test.go:33` | Environmental | `if testing.Short()` guard — executes the full witness-assisted Groth16 verifier (SP1 v6.0.0 fixture) on the go-sdk interpreter once per aliased proof / prepared-input coordinate (GK-GAP-009). Drop `-short` to enable. |
| `TestGKBUG005_CompiledArtifact_ResidueWitness` | `compilers/go/compiler/gk_bug_005_compiled_artifact_test.go:44` | Environmental | `if testing.Short()` guard — spends the deployed CompileGroth16WA artifact for the SP1 v6.0.0 VK (~1.5 MB) with a real owner signature on the go-sdk interpreter, five times (honest proof and residue-witness forgeries, GK-BUG-005). Drop `-short` to enable. |
| `TestSp1FriVerifier_PerQueryFoldsMatchReference` / `TestSp1FriVerifier_PerQueryConditionalFoldsMatchReference` arity-skip branches (was `TestSp1Fri_FoldRow`, renamed) | `compilers/go/codegen/sp1_fri_test.go:1274,1600` | Environmental | Test only handles arity = 2; SP1 fixtures use arity = 2, so the skip is a future-proof guard for higher-arity SP1 builds. |
| `TestWalletClient_LiveEndpoint_RoundTrip` | `packages/runar-go/sdk_wallet_client_integration_test.go:130` | Environmental | Set `RUNAR_WALLET_ENDPOINT` to a BRC-100 wallet URL to enable. Optional `RUNAR_WALLET_AUTH`, `RUNAR_WALLET_BASKET`. CI runs it in the `integration` job against the in-repo mock BRC-100 wallet (`integration/mock-wallet/`, N-480). |
| `BRC-100 WalletClient live endpoint` | `packages/runar-sdk/src/__tests__/wallet-client.spec.ts:47` | Environmental | Same `RUNAR_WALLET_ENDPOINT` precondition as Go. CI runs it in the `integration` job against the in-repo mock BRC-100 wallet (`integration/mock-wallet/`, N-480). |
| `BRC-100 WalletClient live endpoint round-trip` | `packages/runar-zig/src/sdk_wallet_client_integration_test.zig:96,97` | Environmental | `return error.SkipZigTest` when `RUNAR_WALLET_ENDPOINT` is unset; same precondition as Go. CI runs it in the `integration` job against the in-repo mock BRC-100 wallet (`integration/mock-wallet/`, N-480). |
| `walletClientLiveRoundTrip` | `packages/runar-java/src/test/java/runar/lang/sdk/WalletClientIntegrationTest.java:44` | Environmental | `@EnabledIfEnvironmentVariable("RUNAR_WALLET_ENDPOINT")` — same precondition as Go. CI runs it in the `integration` job against the in-repo mock BRC-100 wallet (`integration/mock-wallet/`, N-480). |
| `test_wallet_client_live_round_trip` | `packages/runar-py/tests/test_wallet_client_integration.py:61` | Environmental | Same `RUNAR_WALLET_ENDPOINT` precondition as Go. CI runs it in the `integration` job against the in-repo mock BRC-100 wallet (`integration/mock-wallet/`, N-480). |
| `wallet_client_live_round_trip` | `packages/runar-rs/tests/wallet_client_integration.rs:47` | Environmental | `#[ignore]` annotation (fails closed, not silently, if selected via `--ignored` without the endpoint); run with `cargo test -- --ignored` and `RUNAR_WALLET_ENDPOINT` set. Same precondition as Go. CI runs it in the `integration` job against the in-repo mock BRC-100 wallet (`integration/mock-wallet/`, N-480). |
| `HttpWalletClient` class (BRC-100 live endpoint round-trip) | `integration/ruby/spec/wallet_client_spec.rb:107` | Environmental | One RSpec `skip 'reason'` call (the `before do` gate at :107; the vacuous sentinel example that was the second skip was deleted, N-484); same `RUNAR_WALLET_ENDPOINT` precondition as Go. CI runs it in the `integration` job against the in-repo mock BRC-100 wallet (`integration/mock-wallet/`, N-480). |
| `Cross-compiler: TS IR -> Go Script` / `Cross-compiler: all examples TS IR -> Go` / `Cross-compiler conformance: Go output vs golden hex` / `Cross-compiler: all examples TS IR -> Rust` / `Cross-compiler conformance: Rust output vs golden hex` / `Cross-compiler: all three compilers produce identical hex` (+ Rust / Python / Zig / Ruby / Java suites, 11 `describe.skipIf(...)` blocks); and per-tier `it.skipIf(tier.skip)` cases (GK-GAP-011) under `Cross-compiler: mutable Rabin state is a fixed 8-byte word in all 7 tiers`, `TS reads the live state section, not the deploy-time placeholder (reference)`, `TS: the control without a var-length sibling does not provision _codePart (reference)` and `Cross-compiler: a mixed add/sub constant chain is byte-identical in all 7 tiers`; and per-tier `it.skipIf(tier.skip)` cases (D15) under `D15: Preimage{Write,Read} state fields are refused on the IR path in every tier` | `packages/runar-compiler/src/__tests__/cross-compiler.test.ts:610,687,821,940,994,1038,1088,1133,1176,1217,1259,1604,1740,1761,1861,1931` | Environmental | CI-strict: the `ts-compiler` CI job sets `RUNAR_REQUIRE_ALL_COMPILERS=1` and installs every toolchain the matrix references, so a missing compiler hard-fails the suite via `cross-compiler.test.ts:283-304`. Local devs without a given toolchain see a one-line WARNING and the suite skips. Set `RUNAR_REQUIRE_ALL_COMPILERS=1` locally to upgrade to hard-fail. The per-tier cases used to be `if (tier.skip) continue` inside one `it`, which dropped a missing tier while the case still reported PASSED (GK-GAP-011); each tier is now its own case and shows as SKIPPED. |
| `assembleMultiContractCall — regtest integration` | `packages/runar-sdk/src/__tests__/multi-contract-call.regtest.test.ts:285` | Environmental | `describe.skipIf(!nodeUp)` — the accept/reject on-chain paths need a live BSV regtest node (probed by `isNodeAvailable()`). Skipped when no node is up; the 11 in-process `Spend`-validated unit tests in `multi-contract-call.test.ts` are the always-on gate. CI's `integration` job runs a regtest node. |
| `CurlHttpTransport live GET hits httpbin` / `StdHttpTransport live GET hits httpbin` | `packages/runar-zig/src/sdk_http_client.zig:343,355` | Environmental | `return error.SkipZigTest` unless `RUN_LIVE_HTTP=1`; `RUN_LIVE_HTTP_BASE` picks the target (default `https://httpbin.org`, manual runs only). CI runs them in the `integration` job's Zig step against the in-repo echo server (`integration/mock-http/`, N-485). |
| `e2e FixedArray: TicTacToe v2 ...` / `e2e MultiSig2of3 ...` | `compilers/zig/src/tests/e2e.zig:657,663,765` | Environmental | Skips if the example source can't be opened — only fires when the Zig test binary runs from outside `compilers/zig/` (e.g. an extracted module without `examples/`). |
| `TestRubyCompilerParity::test_ruby_compiler_parity_all` | `compilers/python/tests/test_source_compile.py:169` | Environmental | Defensive guard for `.runar.rb` source missing — fires only if a conformance fixture's `source.json` doesn't list `.runar.rb`. Today every fixture has Ruby coverage, so the skip never fires. |
| `test_compile_check_accepts_valid_p2pkh` | `packages/runar-py/tests/test_compile_check.py:16` | Environmental | Defensive guard for `examples/python/p2pkh/P2PKH.runar.py` missing — fires only when the package is consumed without the examples tree. |
| `IntegrationBase.ensureNode` (Java) | `integration/java/src/test/java/runar/integration/helpers/IntegrationBase.java:43` | Environmental | `Assumptions.assumeTrue(System.getProperty("runar.integration") == "true")`. Run with `gradle test -Drunar.integration=true` and a regtest node up. |
| `@RequiresIntegration` meta-annotation (Java) | `integration/java/src/test/java/runar/integration/helpers/RequiresIntegration.java:27` | Environmental | `@EnabledIfSystemProperty(named = "runar.integration", matches = "true")` composed annotation applied to `IntegrationBase`. Same precondition as the row above; this is the JUnit-5 declarative gate that complements the imperative `Assumptions.assumeTrue` check inside `@BeforeAll`. |
| `ANF interpreter parity (<sdk> SDK)` (per-SDK suite) | `conformance/anf-interpreter/cross-interpreter.test.ts:284` | Environmental | `describe.skipIf(!isDriverAvailable(cfg))` gates each non-TS SDK driver on its built binary/script. The shared gate (`conformance/anf-interpreter/driver-gate.ts`, N-166) hard-fails on a missing driver under CI (`CI` set to any value but ''/'0'/'false', or `GITHUB_ACTIONS=true`) or `RUNAR_ANF_DRIVERS_STRICT=1` (also set by the `conformance-anf-parity` job). Local devs without all toolchains see a one-line WARNING per missing driver naming it and its setup hint, and only the available drivers run. Set `RUNAR_ANF_DRIVERS_STRICT=1` locally to mirror CI. |
| Java integration suite (run-all.sh) | `integration/run-all.sh:129` | Environmental | When Gradle ≥ 8 is not on `PATH`, `pnpm run integration:all` prints `--- Java: SKIPPED ---` and exits green so local devs without Gradle can still run the rest of the suite. `pnpm run test:ci` sets `RUNAR_INTEGRATION_STRICT=1` so the skip path is upgraded to a hard failure in the CI driver. CI also bypasses run-all.sh and invokes `gradle test -Drunar.integration=true` directly. Set `RUNAR_INTEGRATION_STRICT=1` to upgrade the local skip into a hard failure. |
| `_requires_slhdsa` module marker, gating `test_spend` / `test_tampered_slhdsa_sig` / `test_slhdsa_signed_wrong_message` / `test_spend_multiple_messages` (SPHINCS wallet) | `examples/python/sphincs-wallet/test_sphincs_wallet.py:22` | Environmental | `pytest.mark.skipif(not _HAS_SLHDSA)` — the optional `slh-dsa` PyPI package is not installed. CI's `python-sdk` and `integration` jobs both install `slh-dsa` so these tests run their real-crypto path under the standard invocation. Tests are also marked `@_slow` (~10 s each) for the keygen + sign cost. **Note:** `runar.slhdsa_impl.slh_keygen` is fail-closed (raises `RuntimeError` when `slh-dsa` is missing). Verification no longer needs the package: since F-133 `slh_verify` and every `verify_slh_dsa_sha2_*` builtin run the stdlib repo-variant verifier in `runar/slh_dsa.py`. |
| `_requires_slhdsa` module marker, gating `test_arbitrary_message_passes_anyone_can_spend` | `examples/python/post-quantum-slhdsa-naive-INSECURE/test_post_quantum_slhdsa_naive_insecure.py:20` | Environmental | Same `pytest.mark.skipif(not _HAS_SLHDSA)` precondition as the SPHINCSWallet rows; pedagogy fixture demonstrating an "anyone-can-spend" flaw under naive SLH-DSA usage. CI installs `slh-dsa` so the test runs its real-crypto path. |
| `test_keygen_sign_round_trips_through_repo_verifier` (F-133) | `packages/runar-py/tests/test_slh_dsa_repo_variant.py:130` | Environmental | `pytest.mark.skipif(not _HAS_SLHDSA)` — `slh_keygen`/`sign` need the optional `slh-dsa` PyPI package; CI's `python-sdk` job installs it. Only the keygen round trip is gated: every verify assertion in the file runs without the package. |
| `TestSLHDSA_SelfConsistency` (-short) | `packages/runar-go/crypto_kat_test.go:313` | Environmental | `t.Skip` under `go test -short` — the SLH-DSA keygen+sign+verify round-trip costs ~seconds. Runs by default (no `-short`); it is the proof that the SLH-DSA ACVP xfail (`TestOfficialKAT_SLHDSA_ACVP`, an always-running enforcing assertion — NOT a skip, so it is intentionally absent from this inventory) is an impl bug, not a harness bug (identical API/format round-trips fine). |
| ANF strict-mode parity (per-SDK suite) | `conformance/anf-interpreter/cross-interpreter-strict.test.ts:272` | Environmental | Same `describe.skipIf(!isDriverAvailable(cfg))` gate and shared `driver-gate.ts` policy as lenient parity (hard-fail under CI or `RUNAR_ANF_DRIVERS_STRICT=1`, named WARNING locally). Drivers run in `--mode=strict` against the strict-fixtures inputs. |
| ANF real-crypto parity (per-SDK suite) | `conformance/anf-interpreter/cross-interpreter-real-crypto.test.ts:272` | Environmental | Same `describe.skipIf(!isDriverAvailable(cfg))` gate and shared `driver-gate.ts` policy (hard-fail under CI or `RUNAR_ANF_DRIVERS_STRICT=1`, named WARNING locally). Drivers run in `--mode=on-chain` against the real-crypto fixtures. |
| N-197 checkSig encoding-abort (per-SDK suite) | `conformance/anf-interpreter/checksig-encoding-abort.test.ts:204` | Environmental | Same `describe.skipIf(!isDriverAvailable(cfg))` gate and shared `driver-gate.ts` policy (hard-fail under CI or `RUNAR_ANF_DRIVERS_STRICT=1`, named WARNING locally). Drivers run in `--mode=on-chain` over `checksig-encoding/vectors.json`; the Spend oracle and the TS SDK reference in the same file never skip. |
| N-259 on-chain checkMultiSig (per-SDK suite) | `conformance/anf-interpreter/checkmultisig-onchain.test.ts:236` | Environmental | Same `describe.skipIf(!isDriverAvailable(cfg))` gate and shared `driver-gate.ts` policy (hard-fail under CI or `RUNAR_ANF_DRIVERS_STRICT=1`, named WARNING locally). Drivers run in `--mode=on-chain` over `checkmultisig-onchain/vectors.json`; the Spend oracle and the TS SDK reference in the same file never skip. |
| `D11: sha256Finalize over the witness rows (<sdk> SDK)` (per-SDK suite) | `conformance/anf-interpreter/sha256-finalize-domain.test.ts:173` | Environmental | Same `describe.skipIf(!isDriverAvailable(d))` gate and shared `driver-gate.ts` policy (hard-fail under CI or `RUNAR_ANF_DRIVERS_STRICT=1`, named WARNING locally). Each SDK driver replays every row of `conformance/witnesses/real-crypto/sha256-finalize.json`, including the `[0, 2^64)` bit-length refusals; the TS SDK leg has no driver gate and always runs. |
| `reverseBytes 520-byte bound (<sdk> SDK)` (per-SDK suite) | `conformance/anf-interpreter/reverse-bytes-bound.test.ts:133` | Environmental | Same `describe.skipIf(!isDriverAvailable(d))` gate and shared `driver-gate.ts` policy (hard-fail under CI or `RUNAR_ANF_DRIVERS_STRICT=1`, named WARNING locally). Each SDK driver must refuse a 521-byte reverseBytes input; the Spend-engine check and the TS SDK leg in the same file never skip. |
| `D16: sha256Compress over the witness rows (<sdk> SDK)` (per-SDK suite) | `conformance/anf-interpreter/sha256-compress-domain.test.ts:171` | Environmental | Same `describe.skipIf(!isDriverAvailable(d))` gate and shared `driver-gate.ts` policy (hard-fail under CI or `RUNAR_ANF_DRIVERS_STRICT=1`, named WARNING locally). Each SDK driver replays every row of `conformance/witnesses/real-crypto/sha256-compress.json`, including the F-114 state / block size refusals; the TS SDK leg has no driver gate and always runs. |
| `TestCLI_ParseOnly_ValidSource` / `_InvalidSource` / `_RequiresSourceFlag` | `compilers/go/cli_parse_only_test.go:27,75,112` | Environmental | `if testing.Short()` guard — these tests build the Go compiler binary and invoke it as a subprocess to exercise `--parse-only` (success, failure, missing-flag paths), so they're skipped under `go test -short`. Drop `-short` (default `go test ./...`) to enable. |
| `Tier 2: conformance fixtures` directory-missing guard | `packages/decompiler/__tests__/roundtrip.test.ts:131` | Environmental | `if (!existsSync(FIXTURES_DIR))` guard — `it.skip(...)` fires only when `conformance/sdk-codegen/fixtures/` is absent (e.g. the decompiler is consumed as an extracted module without the conformance tree). When the repo is checked out normally the directory exists and every fixture is exercised. |
| `analyzerMatchesGolden` (Java analyzer ↔ golden) | `packages/runar-java/src/test/java/runar/lang/analyzer/FixtureConformanceTest.java:62` | Environmental | `@EnabledIf("repoLayoutAvailable")` — the parameterized analyzer-vs-golden conformance test is disabled when the surrounding repo layout (`conformance/tests/`, `conformance/analyzer/` goldens) isn't resolvable, e.g. when the Java package is consumed as an extracted artifact. Runs in a normal checkout / CI. The generic JUnit `@EnabledIf` form is now part of the audit's `SKIP_PATTERNS`, so this site is discovered like every other and its `file:line` is machine-checked rather than tracked by hand. |
| `TestCLI_Debug_TrivialScript` / `_RequiresInput` / `_FailingScript` / `_Artifact` / `_ConflictingFlags` / `_Artifact_SourceMap` | `compilers/go/cli_debug_test.go:21,56,78,105,150,202` | Environmental | `if testing.Short()` guard — each `debug`-subcommand smoke test builds the Go compiler binary and invokes it as a subprocess, so they're skipped under `go test -short`. Drop `-short` (default `go test ./...`) to enable. |
| `Runar.compile_check accepts a path to a valid .runar.rb contract` | `packages/runar-rb/spec/sdk/compile_check_spec.rb:22` | Environmental | RSpec `skip "...not found"` guard — fires only when `examples/ruby/p2pkh/P2PKH.runar.rb` is absent (e.g. the gem is consumed without the examples tree). When the repo is checked out normally the fixture exists and the spec runs the real frontend. |
| `TestEmitVerifyRabinSig_RejectsMalleatedSignature/FlipHighBitOfSig` | `compilers/go/codegen/rabin_adversarial_test.go:381` | Environmental | `t.Skip` defensive guard for `sig.BitLen() - 2 < 1` — only fires if the generated Rabin signature is pathologically tiny (< 3 bits), in which case there is no high bit to flip. Real Rabin signatures under the test key are hundreds of bits, so the skip never fires in practice; the other three mutation subtests still run unconditionally. |
| `test_fixture_byte_identical` (Python analyzer conformance) | `packages/runar-py/tests/analyzer/test_conformance.py:42,44` | Environmental | `pytest.skip` guards for a missing `conformance/tests/<fixture>/expected-script.hex` or `conformance/analyzer/<fixture>/expected-analyzer-report.json` — same conformance-fixture-missing pattern as the Go compiler guards. When the repo is checked out normally every fixture exists and all parameterized cases run. |
| `produces byte-identical JSON for <fixture>` (Ruby analyzer conformance) | `packages/runar-rb/spec/analyzer/conformance_spec.rb:25,26` | Environmental | RSpec `skip` guards for the same missing `expected-script.hex` / `expected-analyzer-report.json` preconditions as the Python analyzer row above. When the repo is checked out normally every fixture exists and all specs run. |
| `marks the ABI method usesCodePart and prefixes the unlock with codePart` (Issue #100 — terminal var-len state read gets _codePart) | `packages/runar-rb/spec/sdk/issue100_spec.rb:71` | Environmental | RSpec `skip 'Ruby compiler CLI unavailable'` guard — fires only when `compilers/ruby/bin/runar-compiler-ruby` is absent (e.g. the gem is consumed without the monorepo compiler tree); a present CLI whose compile fails raises `RubyCompilerCli::CompileFailed` (spec FAILS, never skips), and `RUNAR_INTEGRATION_STRICT=1` (set by the CI `ruby-sdk` job) makes absence fail too. When the repo is checked out normally the CLI exists and the spec compiles `StateRead` and asserts the codePart-prefixed unlock. |
| `is not corrupted by a second concurrent compile sharing the same tmp path` (CK18-FU8 — issue100_spec tmp-path collision regression) | `packages/runar-rb/spec/sdk/issue100_spec.rb:120` | Environmental | RSpec `skip 'Ruby compiler CLI unavailable'` guard — same precondition as the row above (`compilers/ruby/bin/runar-compiler-ruby` absent). Failing compiles raise and strict mode fails on absence, as above. When the repo is checked out normally the CLI exists and the spec forces a second writer onto the legacy shared tmp path and asserts the compile under test is unaffected by it. |
| `encodes EMPTY_SIG as OP_0 (empty signature push)` / `GREEN: [nil, EMPTY_SIG] leaves the failing branch OP_0 (empty)` / `RED baseline: [nil, nil] fills the failing branch with a non-empty sig` (Issue #106) | `packages/runar-rb/spec/sdk/issue106_empty_sig_spec.rb:120,131,144` | Environmental | RSpec `skip 'Ruby compiler CLI unavailable'` guards — fire only when `compilers/ruby/bin/runar-compiler-ruby` is absent (e.g. the gem is consumed without the monorepo compiler tree); a present CLI whose compile fails raises `RubyCompilerCli::CompileFailed` (spec FAILS, never skips), and `RUNAR_INTEGRATION_STRICT=1` (set by the CI `ruby-sdk` job) makes absence fail too. When the repo is checked out normally the CLI exists and the specs compile the OR-CHECKSIG contract and assert `EMPTY_SIG` encodes as an empty (OP_0) push that satisfies NULLFAIL in the failing branch. |
| `ABI advertises SINGLE FORKID (0x43) so the SDK builds the matching preimage` (Issue #123 — per-method SIGHASH mode) | `packages/runar-rb/spec/sdk/issue123_sighash_spec.rb:124` | Environmental | RSpec `skip 'Ruby compiler CLI unavailable'` guard — fires only when `compilers/ruby/bin/runar-compiler-ruby` is absent (e.g. the gem is consumed without the monorepo compiler tree); a present CLI whose compile fails raises `RubyCompilerCli::CompileFailed` (spec FAILS, never skips), and `RUNAR_INTEGRATION_STRICT=1` (set by the CI `ruby-sdk` job) makes absence fail too. When the repo is checked out normally the CLI exists and the spec compiles the SINGLE\|FORKID (0x43) contract and asserts the SDK builds the matching preimage. |
| `needs_script_vm` marker (MockProvider script-execution layer) | `packages/runar-py/tests/test_mock_broadcast_validation.py:49` | Environmental | `MockProvider`'s SCRIPT-EXECUTION validation layer needs the optional `bsv-sdk`. Install with `pip install 'bsv-sdk>=2.5.0'` (or `pip install 'runar[dev]'`) to enable. CI never skips it silently: the provider raises `BroadcastValidationUnavailable` when `$CI` is set, so the script layer cannot vanish unnoticed. The structural / non-vacuity / value-conservation layers are still exercised by the unmarked tests in the same module. Same precedent as `packages/runar-py/tests/test_script_vm.py`. |
| `test_gk_gap_008_covenant_carveout.py` module `pytestmark` (MockProvider covenant validation, GK-GAP-008; carve-out removed once bsv-sdk 2.5.0 fixed py-sdk#247) | `packages/runar-py/tests/test_gk_gap_008_covenant_carveout.py:36` | Environmental | Module-level `pytest.mark.skipif` on the optional `bsv-sdk`: every case drives MockProvider's SCRIPT-EXECUTION layer, which needs it (bsv-sdk >= 2.5.0; an older one makes the provider raise `BroadcastValidationUnavailable`, in CI and locally). Same precondition and the same CI guarantee as the `needs_script_vm` row above: CI installs `bsv-sdk`, and the provider raises `BroadcastValidationUnavailable` when `$CI` is set. |
| D25 twin-input execution: module `pytestmark` | `packages/runar-py/tests/test_d25_twin_input.py:46` | Environmental | Module-level `pytest.mark.skipif(not _bsv_sdk_available())`: every case replays SDK-built calls (and the twin-input attacks) through MockProvider's SCRIPT-EXECUTION layer, which needs the optional `bsv-sdk` (>= 2.5.0). Same precondition and CI guarantee as the GK-GAP-008 row above: CI installs `bsv-sdk`, and the provider raises `BroadcastValidationUnavailable` when `$CI` is set. |
| `TestCodePartHijack_VarLenState_SplitPointCollision` / `TestCodePartHijack_SplitPointCollision` | `conformance/codepart_authenticity_test.go:713,811` | Environmental | `t.Skip` fires only if the compiled fixture happens to carry NO interior `0x6a` byte, in which case there is no offset to forge a split-point collision at and the test has nothing to assert. Both fixtures do carry such bytes today (message-board: 512, 724; stateful-counter: 506, 597, 1185, 1280), so both tests execute and drive a full BIP-143 spend at every collision offset. The skip exists so a future codegen change that removes the collisions reports "nothing to forge" instead of silently passing a vacuous loop. |
| `TestCLI_IRPath_RefusesUnsoundSP1FriVerifier` / `TestCLI_IRPath_OrdinaryContractUnaffected` (was `TestCLI_SP1FriIRGuard`, renamed) | `compilers/go/cli_sp1_fri_ir_guard_test.go:51,115` | Environmental | `if testing.Short()` guard — each builds the Go compiler binary and invokes it as a subprocess. Drop `-short` (default `go test ./...`) to enable. Same pattern as the `cli_debug_test.go` row above. |
| `TestCompile_NormalRequestStillSucceeds` (was `TestMainDoS`, renamed) | `examples/end2end-example/webapp/main_dos_test.go:159` | Environmental | `t.Skipf` fires only when the reference TypeScript source for the webapp contract cannot be read (e.g. the Go module is consumed without the surrounding examples tree). In a normal checkout the source resolves and the case runs. |
| `ec-mulgen-linear: TS/Go hex parity` | `packages/runar-compiler/src/__tests__/ec-mulgen-linear-parity.test.ts:96` | Environmental | `describe.skipIf(!hasGo)` — the cross-tier parity block shells out to the Go compiler. Install a Go toolchain (CI always has one) to enable. |
| `TestCLI_PrintsValidatorWarnings` / `_WarningDoesNotChangeExitCodeOrBytes` / `_ParseOnlyPrintsValidatorWarnings` | `compilers/go/cli_warnings_test.go:89,125,154` | Environmental | `if testing.Short()` guard — each builds the Go compiler binary and runs it as a subprocess to assert validator warnings reach stderr without changing the exit code or the emitted bytes. Drop `-short` (default `go test ./...`) to enable. Same pattern as the `cli_debug_test.go` / `cli_parse_only_test.go` rows above. |
| `TestCLI_F220_EmitIRPrintsTheSameWarningsAsHex` / `TestCLI_F220_EmitIRWithSourceMapPrintsTheWarningOnce` | `compilers/go/cli_warnings_test.go:240,273` | Environmental | `if testing.Short()` guard — each builds the Go compiler binary and runs it as a subprocess to assert `--emit-ir` prints the same warnings as `--hex` (F-220), and prints each once with `--emit-source-map`. Drop `-short` (default `go test ./...`) to enable. Same pattern as the row above. |
| `TestCLI_SourceAndIR_Conflict_Refused` / `TestCLI_HexAndAsm_Conflict_Refused` / `TestCLI_EmitIR_WithSourceMap_WritesSourceMap` (F-183) | `compilers/go/cli_flag_precedence_test.go:65,101,127` | Environmental | `if testing.Short()` guard — each builds the Go compiler binary and runs it as a subprocess to assert `--source`+`--ir` and `--hex`+`--asm` are refused together, and that `--emit-ir`+`--emit-source-map` actually writes the source map file. Drop `-short` (default `go test ./...`) to enable. Same pattern as the `cli_debug_test.go` / `cli_parse_only_test.go` rows above. |
| `TestR161_TheIssue99ReferenceSurvives` | `compilers/go/codegen/r161_branch_balance_guard_test.go:76` | Environmental | `t.Skip` fires only when the guard string `to balance a NON-EMPTY else arm` is absent from `compilers/go/codegen/stack.go` — in which case `TestR161_PaddingItselfIsGuarded`, directly above, has already failed on that same string, and this test has no window to search for the `#99` citation in. The guard is present today, so the skip does not fire and the citation is asserted. |
| `test_go_compiles_our_anf_to_the_same_script` (Python N-094) | `compilers/python/tests/test_n094_sighash_ir_wire_format.py:213` | Environmental | `pytest.skip` when `compilers/go/runar-go` is not built — this case feeds Python's `--emit-ir` output to the Go CLI and compares the script both tiers emit. Build with `cd compilers/go && go build -o runar-go .` to enable. The Python-side wire-format assertions in the same module run unconditionally. |
| `test_no_method_is_defined_twice_in_the_same_body` | `compilers/ruby/test/codegen/test_n078_single_method_definition.rb:36` | Environmental | Minitest `skip` when `RubyVM::AbstractSyntaxTree` is unavailable — it is a CRuby-only API, so the duplicate-`def` sweep over `compilers/ruby/lib/**` cannot run on JRuby / TruffleRuby. CRuby (what CI and `RunarCompiler::MINIMUM_RUBY_VERSION` require) always has it, so the sweep runs. |
| `test_go_compiles_our_anf_to_the_same_script` (Ruby N-094) | `compilers/ruby/test/test_n094_sighash_ir_wire_format.rb:199` | Environmental | Same missing-`compilers/go/runar-go` precondition as the Python N-094 row above; same build command enables it. |
| `N-086 every available tier compiles the same FixedArray @sighash script` | `compilers/zig/src/tests/n086_cross_tier_sighash_fixed_array.zig:363` | Environmental | `return error.SkipZigTest`, and it fires on exactly one condition: `peers_found == 0`. A tier counts as a peer when its probe path exists and, for the interpreted tiers, its interpreter answers `--version` (`unavailableReason`). Go, Rust and Java need a built artifact; Python and Ruby need only an interpreter, because their probes (`runar_compiler/__main__.py`, `bin/runar-compiler-ruby`) are checked-in sources. So the skip path is the clean local checkout with no tier built — not CI, where the runner image supplies python3 and ruby and the comparison runs. Only the cross-tier agreement claim is dropped when it does fire; the zig-tier sighash-byte assertions earlier in the test always run, and the diagnostic names every unreachable tier with the exact command that would build it. A peer that IS reachable and then disagrees, refuses, or prints no hex fails hard — availability is never an excuse. `RUNAR_CROSS_TIER_MIN=<n>` (default 0) converts the skip into a failure; the count excludes Zig itself, so a job building all six peers sets 6 (verified: with 5 peers built, `RUNAR_CROSS_TIER_MIN=5` passes and `=7` fails with "demands 7 peer tier(s), only 5 available"). **The caveat worth stating:** a job that sets no floor compares against whatever peers its runner image happens to provide, so the comparison can narrow — losing exactly the compiled tiers most likely to diverge — while the job stays green. |
| `R-095: the code-part length pin equals the deployed length, in every tier` / `R-010: clauses 8a/8b match the deployed remainder, in every tier` | `conformance/codepart-pin/codepart-pin-parity.test.ts:217,368` | Environmental | `const run = tier.cmd === null ? it.skip : it` — a tier's case is skipped when its compiler binary is not built. Not silent: `codepart-pin-parity.test.ts:203-209` runs unconditionally and asserts at least two tiers are available locally, and under `CI=true` asserts that NO tier is missing, so CI hard-fails instead of skipping. |
| `ec-add-negate-cancel{,-reversed}: cross-tier parity via --ir` (per-tier suite) / `CONTROL: ecAdd over two different points does not fold` | `packages/runar-compiler/src/__tests__/r034-ec-negate-cancel-parity.test.ts:324` | Environmental | `describe.skipIf(tier.binary === null)` — the per-tier `--ir` hex-parity block is skipped when that tier's compiler binary is not built. Build the tier (`compilers/<tier>/`) to enable. The TS-side lowering and reachability assertions in the same file run unconditionally. |
| `N-354: ecAdd(g, ecNegate(g)) over a constant point folds from source in every tier` (per-tier suite) / `TS: the ecAdd is gone from the ANF and the script is far smaller than the unfolded one` | `packages/runar-compiler/src/__tests__/r034-ec-negate-cancel-parity.test.ts:492` | Environmental | `describe.skipIf(tier.binary === null)` — the per-tier `--source` hex-parity block is skipped when that tier's compiler binary is not built. Build the tier (`compilers/<tier>/`) to enable. The TS-side fold assertion in the same describe runs unconditionally. |
| `N-104 operand gate: cross-tier parity via --ir` (per-tier suite) / `the rewrite still elides the builtin: each TS script is under 1 KB` | `packages/runar-compiler/src/__tests__/n104-ec-operand-gate-parity.test.ts:330` | Environmental | `describe.skipIf(tier.binary === null)` — the per-tier `--ir` hex-parity block for the four gated EC rules is skipped when that tier's compiler binary is not built. Build the tier (`compilers/<tier>/`) to enable. The TS shape pin and the ec-rules.json gate-declaration check in the same file run unconditionally. |
| `F-269: every native tier resolves aliases exactly as TS does (--ir parity)` (per-tier suite) | `packages/runar-compiler/src/__tests__/f269-ec-alias-resolution.test.ts:509` | Environmental | `describe.skipIf(tier.binary === null)` — the per-tier `--ir` hex-parity block for the aliased EC-rule probes is skipped when that tier's compiler binary is not built. Build the tier (`compilers/<tier>/`) to enable. The TS optimized-ANF pins and the rebinding/cycle negatives in the same file run unconditionally. |
| `N-112 EC fusion helper names: cross-tier --emit-ir parity` (per-tier suite) | `packages/runar-compiler/src/__tests__/n112-ec-fusion-helper-name-parity.test.ts:234` | Environmental | `describe.skipIf(tier.binary === null)` — the per-tier `--source --emit-ir` ANF-parity block for the EC scalar-fusion helper names is skipped when that tier's compiler binary (or toolchain) is not built. Build the tier (`compilers/<tier>/`) to enable. The TS reference-name pins in the same file run unconditionally. |
| `F-115 EC optimizer fixed point: cross-tier parity via --ir` (per-tier suite) | `packages/runar-compiler/src/__tests__/f115-ec-optimizer-fixed-point.test.ts:356` | Environmental | `describe.skipIf(tier.binary === null)` — the per-tier `--ir` hex-parity block is skipped when that tier's compiler binary is not built. Build the tier (`compilers/<tier>/`) to enable. The TS-side fixed-point-shape assertions in the same file run unconditionally. |
| `F-276: native-compiler script hex matches the TS reference (offline)` (java / ruby blocks) | `tests/f276-integration-source-parity.test.ts:174,211` | Environmental | `describe.skipIf(javaBinary === null)` / `describe.skipIf(rubyBinary === null)` — each tier's block is skipped when that tier's compiler is not built (Java: `cd compilers/java && ./gradlew jar`; Ruby: a `ruby` interpreter on PATH). The suite asserts at least one of the two is built unconditionally, so a zero-tier run fails rather than proving nothing. |
| `F-0107: tier-compiled bytes match the TS reference (offline)` (ruby / python blocks) | `tests/f0107-integration-native-compile.test.ts:174,198` | Environmental | `describe.skipIf(rubyBinary === null)` / `describe.skipIf(!pythonOk)` — each tier's block is skipped when that tier's compiler is not reachable (Ruby: a `ruby` interpreter on PATH; Python: `import runar_compiler` from `compilers/python`). The suite asserts at least one of the two is available unconditionally, so a zero-tier run fails rather than proving nothing. The static half of the file (no integration spec shells out to the TS compiler) never skips. |
| `TestMockAgreesWithEmitter` slow rows | `packages/runar-go/mock_script_agreement_test.go:565` | Environmental | `t.Skip` on `c.slow && testing.Short()` — the rows of the mock-vs-emitter differential sweep whose scripts take seconds on the go-sdk interpreter. Drop `-short` (default `go test ./...`) to enable. The case table is asserted non-empty first, so the sweep cannot pass vacuously. |
| `R-166: no tier ships an empty source map` (per-tier cases) | `tests/r166-source-map-not-empty.test.ts:130` | Environmental | `const maybe = available.includes(tier) ? it : it.skip` — a tier's cases are skipped when its compiler binary is not built. The suite asserts `available.length >= 2` unconditionally, so a one-tier run fails rather than quietly proving nothing. |
| `R-212: SOURCE_DATE_EPOCH is honoured by every tier that stamps a time` (per-tier cases) | `tests/r212-source-date-epoch-parity.test.ts:212` | Environmental | `const run = tier.cmd === null ? it.skip : it` — same not-built precondition. `TIERS` is the built subset and the suite asserts `TIERS.length >= 2` unconditionally, so a one-tier run fails. |
| `R-277: the webapp contract copy still means what the reference means` (compile cases) | `tests/r277-webapp-contract-copy-in-sync.test.ts:81` | Environmental | `const maybe = javaAvailable ? it : it.skip` — the compile-and-compare case shells out to the Java tier, so it is skipped when no Java compiler jar is found. Build with `cd compilers/java && ./gradlew jar` to enable. The both-files-present and not-a-symlink cases run unconditionally, so the copy cannot silently disappear. |
| `R-289: a malformed synthetic-array run is refused, not silently ungrouped` (per-tier cases, Java included) | `tests/r289-partial-synthetic-array-run.test.ts:180` | Environmental | `it.skip` for a tier whose compiler binary is not built (`:180`); Java runs through the same per-tier loop and is skipped there when no Java jar is found. The suite asserts `available.length >= 2` unconditionally, so a one-tier run fails rather than proving nothing. Build the missing tier (`compilers/<tier>/`; Java via `./gradlew jar`) to enable. |
| `artifact ABI params agree across tiers` (per-tier cases) | `tests/abi-cross-tier-parity.test.ts:130` | Environmental | `it.skip` for a tier whose compiler binary is not built. The suite asserts `available.length >= 2` unconditionally, so a one-tier run fails rather than proving nothing, and every tier — skipped or not — is graded against the checked-in seven-tier ANF golden rather than against its peers, so a run with tiers missing still cannot pass by agreement. Build the missing tier (`compilers/<tier>/`; Java via `./gradlew jar`) to enable. |
| `artifact ABI is identical across every surface of a StatefulContext fixture (native tiers)` (per-tier cases) | `tests/abi-surface-parity.test.ts:186` | Environmental | `it.skip` for a tier whose compiler binary is not built, locally only: when `CI` is set the case runs and throws "binary not built", so it fails instead of skipping. The suite asserts `availableNative.length >= 2` unconditionally, so a run with fewer than two native tiers fails rather than proving nothing, and the TypeScript-tier describe in the same file needs no binary. Build the missing tier (`compilers/<tier>/`; Java via `./gradlew jar`) to enable. |
| `N-070: requireOutputP2PKH in a private helper, every tier` (per-tier cases) | `tests/n070-require-output-p2pkh-via-helper.test.ts:160` | Environmental | `it.skip` for a tier whose compiler binary is not built. The suite asserts `available.length >= 2` unconditionally, so a one-tier run fails rather than proving nothing, and every tier's fold-OFF bytes are graded against the checked-in `intent-output-p2pkh` seven-tier golden rather than against its peers, so a run with tiers missing still cannot pass by agreement. Build the missing tier (`compilers/<tier>/`; Java via `./gradlew jar installDist`) to enable. |
| `N-315: extractPrevOutputScript in a private helper, every tier` (per-tier cases) | `tests/n315-extract-prev-output-script-via-helper.test.ts:198` | Environmental | `it.skip` for a tier whose compiler binary is not built. The suite asserts `available.length >= 2` unconditionally, so a one-tier run fails rather than proving nothing, and every tier's fold-OFF bytes are graded against the checked-in `intent-prev-output-script` seven-tier golden rather than against its peers, so a run with tiers missing still cannot pass by agreement. Build the missing tier (`compilers/<tier>/`; Java via `./gradlew jar installDist`) to enable. |
| `test_cli_debug.py` / `test_f092_poseidon2_merkle_root_binds_every_limb.py` module skip (F-324) | `compilers/python/tests/test_cli_debug.py:75,83`, `compilers/python/tests/test_f092_poseidon2_merkle_root_binds_every_limb.py:81,82` | Environmental | Module-level `pytest.importorskip("bsv", ...)` plus `pytest.importorskip("runar.sdk.script_vm", ...)` — both gate the optional `bsv-sdk` package AND `packages/runar-py` being on `PYTHONPATH` (the CLI `debug` subcommand's tests subprocess into `runar_compiler` and need `runar.sdk.script_vm` importable there). Before F-324, `ci.yml`'s `python-compiler` job (`cd compilers/python && python -m pytest tests/ -v`) installed `pytest` only and set no `PYTHONPATH`, so these 14 tests (4 in `test_cli_debug.py`, 10 parameterized in the Poseidon2 file) silently skipped on every CI run with no visible signal — and `grep -c importorskip scripts/audit-test-skips.py` was 0, so this audit could not have caught it either. F-324 adds `pip install bsv-sdk` and `PYTHONPATH=../../packages/runar-py` to that job (see `.github/workflows/ci.yml`) and widens the Python `SKIP_PATTERNS` regex to `pytest.importorskip(...)` generally, so both modules now run their real path in CI. The audit is a static source scan: it now sees this `importorskip` site and requires this row, but it cannot observe what a CI job installs — it does not re-detect a future drop of the `bsv-sdk`/`PYTHONPATH` lines above. N-209 closes that durability gap by porting `test_script_vm.py:25-33`'s `$CI`-is-set hard-fail guard (T-8) to both modules, for both of the optional dependencies each one gates on — a future CI change dropping either the `bsv-sdk` install or the `PYTHONPATH` setup now fails loud instead of silently skipping. |
| `test_script_vm.py` / `test_local_signer_sighash_spend.py` module skip | `packages/runar-py/tests/test_script_vm.py:36`, `packages/runar-py/tests/test_local_signer_sighash_spend.py:40` | Environmental | Module-level `pytest.importorskip("bsv", ...)` — the optional `bsv-sdk` package (`runar[script-vm]` extra). CI's `python-sdk` job installs `bsv-sdk` so both modules run their real ScriptVM path there; `test_script_vm.py` additionally hard-fails under `$CI` if `bsv-sdk` is missing (T-8), so a CI regression there is loud, not silent. Locally, `pip install bsv-sdk` (or `pip install 'runar[dev]'`) enables them. Discovered as a skip site only because F-324 widened the Python `SKIP_PATTERNS` regex to `pytest.importorskip(...)` generally. |
| `test_send_to_script_covenant_input0_validates_through_spend` / `test_local_signer_bsv_backend_matches_ts_reference` | `packages/runar-py/tests/test_g1_raw_outputs_spend.py:143`, `packages/runar-py/tests/test_bip143_interop.py:128` | Environmental | Per-test `pytest.importorskip("bsv")` guard inside the test body (not module-level) — same optional `bsv-sdk` precondition as the module-level `bsv` rows above. CI's `python-sdk` job installs `bsv-sdk` so both tests run their real path there. |
| `test_broadcast_accepts_real_deploy_and_call` | `packages/runar-py/tests/test_mock_broadcast_validation.py:178` | Environmental | `compiler = pytest.importorskip('runar_compiler.compiler')` inside this one test's body — same `runar_compiler.compiler` defensive guard as the ten-file row below, scoped to this test only (NOT the same guard as the `needs_script_vm` row above, which is a `bsv-sdk` `skipif` on a different line in this file). `packages/runar-py/tests/conftest.py` puts `compilers/python` on `sys.path`, so under a normal checkout the import always succeeds and the skip never fires. |
| `test_c19_prepared_sighash.py` / `test_codegen_intent_witness.py` / `test_continuation_satoshis.py` / `test_empty_sig.py` / `test_f024_continuation_amount.py` / `test_f045_token_wallet.py` / `test_f239_codegen_satoshis_none.py` / `test_f247_finalizecall_missing_sig.py` / `test_g1_raw_outputs_spend.py` / `test_sighash_sdk.py` / `test_n213_oppushtxsig_dead_field.py` / `test_n227_zero_mutable_field_fee_floor.py` / `test_n258_zero_mutable_field_merge.py` / `test_n433_stateless_oppushtx_no_sign.py` / `test_pr_b_state_rollback.py` / `test_d25_twin_input.py` module-level `compiler = pytest.importorskip(...)` guards | `packages/runar-py/tests/test_c19_prepared_sighash.py:45`, `packages/runar-py/tests/test_codegen_intent_witness.py:37`, `packages/runar-py/tests/test_continuation_satoshis.py:29`, `packages/runar-py/tests/test_empty_sig.py:27`, `packages/runar-py/tests/test_f024_continuation_amount.py:26`, `packages/runar-py/tests/test_f045_token_wallet.py:38`, `packages/runar-py/tests/test_f239_codegen_satoshis_none.py:45`, `packages/runar-py/tests/test_f247_finalizecall_missing_sig.py:34`, `packages/runar-py/tests/test_g1_raw_outputs_spend.py:49`, `packages/runar-py/tests/test_sighash_sdk.py:22`, `packages/runar-py/tests/test_n213_oppushtxsig_dead_field.py:40`, `packages/runar-py/tests/test_n227_zero_mutable_field_fee_floor.py:53`, `packages/runar-py/tests/test_n258_zero_mutable_field_merge.py:37`, `packages/runar-py/tests/test_n433_stateless_oppushtx_no_sign.py:30`, `packages/runar-py/tests/test_pr_b_state_rollback.py:23`, `packages/runar-py/tests/test_d25_twin_input.py:44` | Environmental | Module-level `compiler = pytest.importorskip("runar_compiler.compiler")` defensive guard — fires only if `compilers/python` (the package under test) isn't importable. `packages/runar-py/tests/conftest.py` inserts `compilers/python` onto `sys.path`, so under a normal checkout — including the `python-sdk` CI job (`cd packages/runar-py && python -m pytest`) — the import always succeeds and the skip never fires. Discovered as a skip site only because F-324 widened the Python `SKIP_PATTERNS` regex to `pytest.importorskip(...)` generally (previously blind to this mechanism entirely); same genre as the `test_compile_check_accepts_valid_p2pkh` / `TestRubyCompilerParity` defensive-guard rows above. |
| `test_checked_in_manifest_and_lockfile_are_consistent` (F-334) | `compilers/ruby/test/test_dependency_manifest.rb:48` | Environmental | `skip "no Gemfile to check" unless File.exist?(GEMFILE)` — guards the real consistency check from reporting a confusing bundler error if the checked-in Gemfile is ever removed; `test_gemfile_exists` above it already fails hard on exactly that. CI and any checkout with the Gemfile present always runs the real check. |
| `test_checked_in_manifest_and_lockfile_are_consistent` (F-334) | `compilers/ruby/test/test_dependency_manifest.rb:49` | Environmental | `skip "no Gemfile.lock to check" unless File.exist?(LOCKFILE)` — same guard for the checked-in Gemfile.lock; `test_lockfile_exists` above it already fails hard on exactly that. CI and any checkout with the lockfile present always runs the real check. |

### Stale skips

None — the audit found no stale skips. Every skip in the corpus either guards an
environmental precondition or marks a known gap.

### Gap skips

None — the audit found no gap skips. The Java tier has explicit allowlists in
conformance fixtures (`source.json` with `"compilers"` field) for crypto codegen
modules that are intentionally Go-only (BabyBear, KoalaBear, Poseidon2, BN254,
FiatShamirKb, Merkle, FRI / SP1 FRI), which is **not** a skip — those are
opt-outs at the conformance-runner level, not test-level skips. See
`conformance/README.md` for the per-fixture allowlist.

### Pre-existing breakages found during the audit (now fixed)

- **SLH-DSA codegen miscompile, 5 of 6 FIPS 205 SHA2 parameter sets (audit #2)** —
  `conformance/script_execution_test.go` `TestSLHDSA128f_ScriptExecution`,
  `TestSLHDSA192s_ScriptExecution`, `TestSLHDSA192f_ScriptExecution`,
  `TestSLHDSA256s_ScriptExecution`, `TestSLHDSA256f_ScriptExecution`. Adding
  real script-execution coverage for the five SLH-DSA parameter sets that
  previously had only self-produced byte goldens (128s was already executed)
  surfaced that the compiled script REJECTED a genuinely valid signature for
  all five — funds-lockable, and green because nothing ever executed it.
  Root-caused to TWO independent bugs in the SLH-DSA verify emitter, byte-ported
  into all 7 tiers (non-allowlisted fixtures ⇒ cross-tier hex parity guaranteed
  all shared the defect):
  1. `emitSLHHmsg`'s final MGF1 block was appended in reversed order
     (`block || resultAcc` via a spurious `swap`) whenever the digest needs
     more than one 32-byte SHA-256 block (`digestLen > 32`) — every set except
     128s (digestLen=30). Fixed to `resultAcc || block` (bare `OP_CAT`).
  2. `emitSLHFors`'s FORS-index bit-window capped `take` at 2 bytes; the correct
     bound is `ceil((bitOffset + a) / 8)`, which needs 3 bytes for `a=14`
     (192s/256s) at `bitOffset ∈ {4,6}`. `a ≤ 8` sets and 128s's lucky `a=12`
     alignment never needed a 3rd byte. Fixed to the ceil form.
  **Now FIXED** across all 7 tiers (TS reference + byte-identical Go/Rust/Python/
  Ruby/Zig/Java ports); the five affected `expected-script.hex` goldens were
  regenerated fold-OFF and re-verified byte-identical across all tiers, and the
  five accept tests now assert the script ACCEPTS a valid signature (verified on
  the go-sdk interpreter). Scope: this fixed INTERNAL consistency (runar signer
  ↔ on-chain verifier). #137 has since fixed EXTERNAL conformance too, for the
  128-bit sets: the native verifier and the emitted script both accept the NIST
  ACVP `SLH-DSA-SHA2-128s` vector (tgId 31 / tcId 422). True FIPS-205
  conformance for 192/256 additionally needs SHA-512 (FIPS 205 §11.2.2/11.2.3),
  which Bitcoin Script cannot express (no `OP_SHA512`), so those four parameter
  sets remain SHA-256-only and self-consistent rather than standard-conformant.

- `examples/sol/go-dsl-bytestring-literal/GoDslBytestringLiteral.runar.sol` —
  Sol parser rejected the capitalised `Int` type alias used in the cross-format
  Go-DSL fixture. Added `Int` / `Uint` to the type-name table in
  `packages/runar-compiler/src/passes/01-parse-sol.ts`.
- `examples/ruby/conditional-data-output/ConditionalDataOutput.runar.rb` — Ruby
  parser didn't recognise the `Bool` type alias. Added `Bool` to the type-name
  table in `packages/runar-compiler/src/passes/01-parse-ruby.ts`.
- `examples/ruby/if-without-else-multi-temp/StackTrackerReproV10min.runar.rb` —
  Ruby parser tracked declared locals globally per method, so a fresh
  `name = expr` inside a sibling `if` branch was emitted as an
  `assignment` against an out-of-scope local, triggering a spurious
  "Undefined variable" typecheck error. Fixed by snapshotting / restoring
  `declaredLocals` around each `if` / `elsif` / `else` / `unless` / `for`
  body so per-branch lexical scoping matches the typechecker's model.
- `packages/runar-sdk/src/__tests__/anf-interpreter-strict.spec.ts` — the
  pre-existing TDD spec imported `executeStrict` and `AssertionFailureError`
  from `anf-interpreter`, neither of which existed. Implemented the strict
  mode in `packages/runar-sdk/src/anf-interpreter.ts` so the spec now
  passes: `executeStrict()` mirrors `computeNewStateAndDataOutputs()` but
  throws `AssertionFailureError(methodName, bindingName)` on the first
  falsy `assert` predicate (handles both the dedicated `assert` ANF node
  and the `call(assert, ...)` lowering path). Crypto built-ins still
  mock-return `true`.
- `compilers/rust/tests/multiformat_tests.rs` and
  `compilers/rust/tests/parser_format_tests.rs` — every conformance-fixture
  driven test had a `eprintln!("SKIP: ...") + return` guard. In
  `multiformat_tests.rs` the `read_conformance_format` helper looked for
  `<test>/<test>.runar.<ext>` (which never existed — sources live in
  `examples/...` and are referenced via `source.json`), so every
  format-dispatch test, structure-check test, and cross-format consistency
  loop silently skipped — `cargo test` reported green without running any
  parser assertion. Replaced the helper with the same `source.json` resolver
  that `parser_format_tests.rs` uses (now `panic!`-ing on a missing fixture
  rather than returning `None`) and removed every `Some(s) => s, None => return`
  guard. The `parser_format_tests.rs` resolver was already correct, but its
  "parser produced no contract" fallbacks were also silent returns: those
  branches were dead (every parser produces a contract for the conformance
  fixture today), so they were converted to `panic!` so a future regression
  fails loudly. Net effect: 28 Rust parser tests now actually exercise their
  assertions; the suite still reports the same passing count, but is no
  longer a false-positive.
- `integration/zig/src/*_test.zig` — 162 `catch |err| { std.log.warn("...skipping..."); return; }`
  blocks plus 4 `else { std.log.warn("unexpectedly succeeded"); }` patterns
  across 28 files. The Zig test runner reports a function that catches an
  error and bare-returns as PASSED, so the suite was reporting pass without
  running its assertions. Converted every `compileContract` catch to `try`
  (the contracts compile fine — the catch was leftover scaffolding from an
  earlier compiler-completeness gap), every contract.call positive-test
  silent skip to `try` (real failures now surface as test errors), and every
  silent-pass-on-unexpected-success to `return error.TestUnexpectedResult`.
  CI gains a `lint-no-silent-skips` job that fails on reintroduction of any
  of these surface markers. See `.github/workflows/ci.yml`.

## How to verify locally

```bash
# Slow crypto tests (drop `-short` to opt in):
cd compilers/go && go test ./... -count=1
cd integration/go && go test -tags=integration ./... -count=1

# BRC-100 wallet round-trip across all 7 SDKs, against the in-repo mock wallet
# (what CI's integration job does; or point RUNAR_WALLET_ENDPOINT at a real one).
# wallet-client:ruby also needs the regtest node (integration/ruby's spec_helper).
integration/mock-wallet/mock-wallet.sh start
RUNAR_WALLET_ENDPOINT=http://127.0.0.1:18480 pnpm run wallet-client:all
integration/mock-wallet/mock-wallet.sh stop

# Cross-compiler vitest suites (require all toolchains; skip-with-warning locally,
# hard-fail in CI):
CI=true npx vitest run
```
