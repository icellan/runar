# Rúnar — TypeScript-to-Bitcoin Script Compiler

## Project Overview

Rúnar compiles a strict subset of TypeScript into Bitcoin SV Script. Developers write smart contracts as TypeScript classes extending `SmartContract` (stateless) or `StatefulSmartContract` (stateful), and the compiler produces Bitcoin Script locking scripts.

Seven independent compiler implementations (TypeScript, Go, Rust, Python, Zig, Ruby, Java) ship in the repo. Two invariants are deliberately separate:

1. **Frontend parity (no exceptions).** All seven compilers parse all nine `.runar.{ts,sol,move,go,rs,py,zig,rb,java}` extensions for every fixture in the conformance suite. Contracts can be written in TypeScript, Solidity-like, Move-style, Go, Rust DSL, Python, Zig, Ruby, or Java syntax — every frontend lowers them to the same AST. Enforced in CI by `--parser-only` mode of `conformance/runner/runner.ts` (`runAllParserOnlyChecks` / CI step "Run all-tier parser-only coverage"): every available compiler runs `--parse-only` against every (fixture, format) pair, and the per-fixture `compilers` allowlist is intentionally ignored at this layer (the allowlist scopes ANF-IR / hex parity ONLY).
2. **ANF-IR + hex parity (scoped).** For any conformance fixture whose `source.json` does **not** declare a `"compilers"` allowlist, all seven compilers produce byte-identical canonical **ANF** IR (pass 4) and byte-identical Bitcoin Script hex. Those two are what the runner captures and compares. **Stack IR is not serialized by any tier and is not compared** — the claim that it is was removed under R-096; closing that gap means agreeing a canonical Stack-IR serialization across seven CLIs, which is a deliberate piece of work and not done. Fixtures that carry a `"compilers"` allowlist explicitly opt out of one or more tiers — the listed tiers are still required to match each other.

**EVM/STARK proof-system primitives are scoped to the Go tier by project policy — which is a statement about what is CONFORMANCE-TESTED, not about where code exists (R-130).** Baby Bear field, KoalaBear, Poseidon2 (KoalaBear + Merkle), BN254 + Groth16, Merkle / `merkleRootSha256`, SP1 FRI verifier, and FiatShamir-KB power Mode-3 STARK / FRI verification flows that the project has explicitly scoped to the Go reference compiler, and only the Go tier is a conformance target for them.

This paragraph used to say those families "ship Stack-IR codegen in the **Go tier only**", which is factually wrong and has been measured: compiling a BabyBear contract (`conformance/go-only-parity/GoOnlyBabyBear.runar.ts`) produces `9504010000789700…` — the SAME bytes — in go, rust, python, zig and ruby; only the Java tier refuses ("Java tier carries no BabyBear codegen"). TypeScript additionally ships `babybear-codegen.ts`, `koalabear-codegen.ts`, `merkle-codegen.ts`, `bn254-codegen.ts`, `poseidon2-*-codegen.ts` and `fiat-shamir-kb-codegen.ts`, each with its own unit tests. So five or six tiers carry real, agreeing implementations of families the doc called Go-only, and a reviewer taking the old wording at face value would have classified a divergence in them as out of scope.

What the policy actually governs is the conformance ALLOWLIST: fixtures exercising these primitives carry an explicit `"compilers": ["go"]` entry in `source.json` (or a near-Go subset for hybrid fixtures), so cross-tier hex/ANF parity is not REQUIRED of the other tiers — while their parsers are still exercised by `multi-format.test.ts` and the all-tier parser-only matrix. The ports that exist are held to "refuse it, or match Go byte for byte" by `conformance/go-only-parity/` (R-037); whether to promote them to full conformance targets or delete them is an open policy question recorded there. See `conformance/README.md` ⇒ "Per-fixture compiler allowlist" for the current opt-outs.

Every other codegen family (SLH-DSA, SHA-256, BLAKE3, EC/secp256k1, NIST P-256/P-384, WOTS+) MUST ship in all 7 tiers and is a real conformance gap if missing.

## Repository Structure

```
packages/
  runar-lang/          # Language: base classes, types, builtins (developer imports)
  runar-compiler/      # TypeScript compiler: parser → validator → typecheck → ANF → stack → emit
  runar-ir-schema/     # Shared IR type definitions and JSON schemas
  runar-testing/       # TestContract API, Script VM, interpreter, fuzzer
  runar-sdk/           # Deployment SDK (providers, signers, contract interaction)
  runar-cli/           # CLI tool
  runar-go/            # Go package: types, mock crypto, real hashes, CompileCheck(), deployment SDK
  runar-rs/            # Rust crate: prelude types, mock crypto, real hashes, compile_check(), deployment SDK
  runar-rs-macros/     # Rust proc-macro crate: #[runar::contract], #[runar::stateful_contract] (strip #[readonly])
  runar-py/            # Python package: types, mock crypto, real hashes, EC operations, deployment SDK
  runar-zig/           # Zig package: types, mock crypto, real hashes, deployment SDK
  runar-rb/            # Ruby gem: types, mock crypto, real hashes, deployment SDK
  runar-java/          # Java package: types, mock crypto, real hashes, deployment SDK, contract simulator
  decompiler/          # Bitcoin Script -> Rúnar decompiler; powers `runar decompile` and the CI `decompiler-roundtrip` job
compilers/
  go/                 # Go compiler implementation
  rust/               # Rust compiler implementation
  python/             # Python compiler implementation
  zig/                # Zig compiler implementation
  ruby/               # Ruby compiler implementation
  java/                # Java compiler implementation (Java 17, javax.tools + com.sun.source.tree)
conformance/          # Cross-compiler conformance test suite (multi-format)
examples/
  ts/                 # TypeScript contracts + vitest tests
  go/                 # Go contracts + go test (native Go tests + Rúnar compile checks)
  rust/               # Rust contracts + cargo test (native Rust tests + Rúnar compile checks)
  sol/                # Solidity-like contracts + vitest tests
  move/               # Move-style contracts + vitest tests
  python/             # Python contracts + pytest tests
  java/                # Java contracts + JUnit 5 tests (native Java tests + Rúnar compile checks)
  sdk-usage/          # SDK usage reference docs (not runnable)
  end2end-example/    # End-to-end example (ts, go, rust, sol, move, python, ruby, zig, webapp, webapp-blackjack)
spec/                 # Language specification (grammar, semantics, type system)
docs/                 # User-facing documentation
  formats/            # Format-specific guides (solidity.md, move.md, go.md, rust.md, python.md, java.md)
integration/          # On-chain integration tests (ts, go, rust, python, ruby, zig, java) + regtest tooling
tests/                # Repo-root research vectors (babybear/koalabear/bn254/merkle/FRI) + vitest tests that consume them
go.work              # Go workspace: compilers/go + conformance + examples/end2end-example/go + examples/end2end-example/webapp + examples/end2end-example/webapp-blackjack + examples/go + integration/go + packages/runar-go
```

## Build & Test

```bash
pnpm install                                    # Install dependencies
pnpm run build                                  # Build all packages (turbo)
npx vitest run                                  # Run all TypeScript tests (packages + all format examples)
cd compilers/go && go test ./...                # Run Go compiler tests
cd compilers/rust && cargo test                 # Run Rust compiler tests
cd packages/runar-go && go test ./...           # Run Go SDK + mock package tests
cd packages/runar-rs && cargo test              # Run Rust SDK + crate tests
cd examples/go && go test ./...                 # Run Go contract tests (business logic + Rúnar compile check)
cd examples/rust && cargo test                  # Run Rust contract tests (business logic + Rúnar compile check)
cd packages/runar-py && python3 -m pytest       # Run Python SDK + package tests
cd examples/python && PYTHONPATH=../../packages/runar-py python3 -m pytest  # Run Python contract tests
cd compilers/zig && zig build test              # Run Zig compiler tests (cross-tier note below)
cd compilers/ruby && rake test                  # Run Ruby compiler tests (Ruby >= 2.7; see RunarCompiler::MINIMUM_RUBY_VERSION)
cd packages/runar-zig && zig build test         # Run Zig SDK + package tests
cd compilers/java && ./gradlew test             # Run Java compiler tests (wrapper pinned at Gradle 8.5; first run downloads it)
cd packages/runar-java && ./gradlew test        # Run Java SDK + package tests
cd examples/java && ./gradlew test              # Run Java contract tests (business logic + Rúnar compile check)
```

**Fast local loop (default for fixes).** Run only what a change can break, and let CI run the full suite:

```bash
scripts/dev/affected-tests.py          # print the tests that cover the changed files (vs origin/main)
scripts/dev/affected-tests.py --run    # run them, stop at the first failure
scripts/dev/warm-worktree.sh status    # pool of pre-built worktrees (.worktrees/warm-N)
scripts/dev/warm-worktree.sh claim <branch>   # reset a free one to origin/main on <branch>, rebuild incrementally
scripts/dev/warm-worktree.sh release <warm-N>
```

Batch several fixes into one PR and watch CI. Run the full battery locally only for byte-moving codegen changes, where the golden sweep has to happen before CI (CI cannot restamp goldens); `affected-tests.py` flags those. PR CI does not run the full conformance job (it is nightly-only), so for a byte-moving change either run conformance locally or dispatch it on the branch: `gh workflow run ci.yml --ref <branch>`.

**No build order is required — each tier's suite stands alone.** One Zig test,
`compilers/zig/src/tests/n086_cross_tier_sighash_fixed_array.zig`, additionally shells
out to whichever peer compilers happen to be built and asserts every one of them emits a
byte-identical script. Those peers are opportunistic, never required: when none is
available the test reports itself as **skipped** — visible in the `zig build test
--summary all` counts — and prints the build command for each tier it could not reach,
rather than passing and certifying an agreement it never checked. A peer that IS built
and then disagrees, refuses, or prints nothing still fails hard. Set
`RUNAR_CROSS_TIER_MIN=<n>` to require n peers and fail instead of skip; a job that builds
all six should set 6.

## Compiler Pipeline

Each pass is a pure function in `packages/runar-compiler/src/passes/`:

1. **01-parse.ts** — Source → Rúnar AST (`ContractNode`). Auto-dispatches by file extension:
   - `.runar.ts` → TypeScript parser (ts-morph)
   - `.runar.sol` → Solidity-like parser (hand-written recursive descent)
   - `.runar.move` → Move-style parser (hand-written recursive descent)
   - `.runar.py` → Python parser (hand-written tokenizer with INDENT/DEDENT + recursive descent)
   - `.runar.java` → Java surface parser (`01-parse-java.ts`)
2. **02-validate.ts** — Language subset constraints (no mutation of the AST)
3. **03-typecheck.ts** — Type consistency verification. Rejects calls to non-Rúnar functions (Math.floor, console.log, etc.)
4. **03b-expand-fixed-arrays.ts** — Expands every `FixedArray<T, N>` property into N scalar siblings `<base>__<i>` (recursively for nested arrays) and rewrites `this.arr[i]` reads/writes; distributes array-literal initializers and validates their length AND element types. A real pass with its own diagnostics, run by `index.ts` between typecheck and ANF lowering, and ported to all seven tiers (R-196 — it used to be missing from this list, and from `packages/runar-compiler/README.md`, in a repo where "the documented pipeline" is what reviewers count passes from).
5. **04-anf-lower.ts** — AST → A-Normal Form IR (flattened let-bindings)
6. **05-stack-lower.ts** — ANF → Stack IR (Bitcoin Script stack operations)
7. **06-emit.ts** — Stack IR → hex-encoded Bitcoin Script

The constant folding optimizer (`src/optimizer/constant-fold.ts`) runs between passes 4 and 5 and is **enabled by default** in the user-facing TS / Go / Rust / Python / Zig / Ruby / Java compilers (every CLI ships a `--disable-constant-folding` opt-out for byte-exact replay against the checked-in fold-OFF goldens). The checked-in `expected-ir.json` and `expected-script.hex` files were stamped under fold-OFF. The CI `conformance` job ("Conformance Tests", ~170 min) runs **nightly only**, once a day on main plus manual dispatch, not on pull requests; it exercises **both modes**: the legacy multi-format step passes `--disable-constant-folding` (and verifies cross-tier hex + ANF parity *and* equality with the goldens), and a companion step (`RUNAR_DISABLE_CONSTANT_FOLDING=0`) re-runs the same fixtures with folding ON, enforces cross-tier parity across all 7 tiers, and skips the golden comparison. Any future fold-on cross-tier divergence must either (a) fix the divergent compiler or (b) be allowlisted with a per-fixture justification in `conformance/fold-on-allowlist.json` (see `conformance/README.md`).
The peephole optimizer (`src/optimizer/peephole.ts`) runs on Stack IR between passes 5 and 6 (always enabled).

Go, Rust, Python, Zig, Ruby, and Java compilers have their own parser dispatch:
- Go: `frontend.ParseSource()` handles `.runar.ts`, `.runar.sol`, `.runar.move`, `.runar.go`, `.runar.py`, `.runar.java`
- Rust: `parser::parse_source()` handles `.runar.ts`, `.runar.sol`, `.runar.move`, `.runar.rs`, `.runar.py`, `.runar.java`
- Python: `parse_source()` handles `.runar.ts`, `.runar.sol`, `.runar.move`, `.runar.go`, `.runar.rs`, `.runar.py`, `.runar.java`
- Zig and Ruby: equivalent dispatchers covering the same set including `.runar.java`
- Java: `ParserDispatch.parse()` (`compilers/java/src/main/java/runar/compiler/frontend/ParserDispatch.java`) routes by file extension across all 9 formats; `Cli.java` invokes it for both `--source` and `--ir` modes

## Key Conventions

### AST Types Are Defined in Two Places
`packages/runar-compiler/src/ir/runar-ast.ts` and `packages/runar-ir-schema/src/runar-ast.ts` must stay in sync. Both define `ContractNode`, `PropertyNode`, `MethodNode`, etc.

### The Artifact Type Is Defined in THREE Places
`RunarArtifact` and the ABI types are declared independently in:

- `packages/runar-compiler/src/ir/artifact.ts`
- `packages/runar-compiler/src/artifact/assembler.ts`
- `packages/runar-ir-schema/src/artifact.ts`

All three must declare the same fields. TypeScript will not tell you when they
drift: it is structurally typed, so an object carrying a field still satisfies a
narrower interface, and the field simply cannot be read or set through the view
that is missing it — which is how `unsoundPrimitives` came to be declared in the
schema and read by the SDKs while both compiler-side copies lacked it (R-245).

The artifact is the wire format the seven SDKs read and the conformance suite
compares across tiers, so a field that exists in one declaration and not the
others is a cross-tier gap, not a local tidiness question.
`tests/r245-artifact-definition-sync.test.ts` gates the three against each other.

### Adding a New ANF Value Kind
When adding a new ANF IR node (like `add_output`), update ALL of these:
- `packages/runar-compiler/src/ir/anf-ir.ts` — add interface + union member
- `packages/runar-compiler/src/passes/04-anf-lower.ts` — emit the new node
- `packages/runar-compiler/src/passes/05-stack-lower.ts` — handle in `lowerBinding` dispatch + `collectRefs`
- `packages/runar-compiler/src/optimizer/constant-fold.ts` — add to `foldValue`, `collectRefsFromValue`, `hasSideEffect`
- `compilers/go/ir/types.go` — add fields to `ANFValue` struct
- `compilers/go/ir/loader.go` — add to `knownKinds`
- `compilers/go/codegen/stack.go` — add to `collectRefs` + `lowerBinding` dispatch
- `compilers/go/frontend/anf_lower.go` — emit the new node
- `compilers/rust/src/ir/mod.rs` — add enum variant to `ANFValue`
- `compilers/rust/src/ir/loader.rs` — add to `KNOWN_KINDS` + `kind_name`
- `compilers/rust/src/codegen/stack.rs` — add to `collect_refs` + `lower_binding` dispatch
- `compilers/rust/src/frontend/anf_lower.rs` — emit the new node
- `compilers/python/runar_compiler/ir/types.py` — add to ANF value types
- `compilers/python/runar_compiler/frontend/anf_lower.py` — emit the new node
- `compilers/python/runar_compiler/codegen/stack.py` — add to `collect_refs` + `lower_binding` dispatch
- `compilers/zig/src/ir/types.zig` — add to ANF value types
- `compilers/zig/src/passes/anf_lower.zig` — emit the new node
- `compilers/zig/src/passes/stack_lower.zig` — add to `collectRefs` + `lowerBinding` dispatch
- `compilers/ruby/lib/runar_compiler/ir/types.rb` — add to ANF value types
- `compilers/ruby/lib/runar_compiler/frontend/anf_lower.rb` — emit the new node
- `compilers/ruby/lib/runar_compiler/codegen/stack.rb` — add to `collect_refs` + `lower_binding` dispatch
- `compilers/java/src/main/java/runar/compiler/ir/anf/` — add a new ANF node class (e.g. `AddOutput.java`) and add it to the `AnfValue` sealed interface
- `compilers/java/src/main/java/runar/compiler/passes/AnfLower.java` — emit the new node
- `compilers/java/src/main/java/runar/compiler/passes/StackLower.java` — handle in the `lowerBinding` dispatch + `collectRefs`
- `compilers/java/src/main/java/runar/compiler/passes/AnfLoader.java` — add to the loader's known-kinds set so `--ir` JSON inputs deserialize

### Adding a New Input Format Parser
When adding a new frontend format parser:
- Add the parser file in `packages/runar-compiler/src/passes/01-parse-{format}.ts`
- Add dispatch case in `01-parse.ts` based on file extension
- Export from `packages/runar-compiler/src/index.ts`
- Add equivalent parser in Go (`compilers/go/frontend/parser_{format}.go`), Rust (`compilers/rust/src/frontend/parser_{format}.rs`), Python (`compilers/python/runar_compiler/frontend/parser_{format}.py`), Zig (`compilers/zig/src/passes/parse_{format}.zig`), Ruby (`compilers/ruby/lib/runar_compiler/frontend/parser_{format}.rb`), and Java (`compilers/java/src/main/java/runar/compiler/frontend/{Format}Parser.java` — the existing Java surface parser is `JavaParser.java`; add a peer for the new format)
- Add dispatch in Go `ParseSource()`, Rust `parse_source()`, Python `parse_source()`, Zig `parseSource()`, and Ruby `parse_source()`. For Java, add a case in `compilers/java/src/main/java/runar/compiler/Cli.java#compileSource` (or a new `ParserDispatch.java` helper if the cross-format dispatcher has landed by then — today `Cli` calls `JavaParser.parse` directly)
- Auto-generated constructors MUST include `super()` as the first statement
- Type names must map to Rúnar primitives (e.g., `int` → `bigint`, `Int` → `bigint`)
- Add format docs in `docs/formats/`

### Seven Compilers Must Stay in Sync
Any language feature change must be implemented in TypeScript, Go, Rust, Python, Zig, Ruby, AND Java. Cross-compiler tests in `packages/runar-compiler/src/__tests__/cross-compiler.test.ts` validate consistency. The conformance suite in `conformance/` has golden-file tests (including WOTS+, SLH-DSA, and EC primitives) that all 7 compilers must pass once the Java compiler's cross-format parsers and deferred crypto codegen modules land. The SDK output conformance suite in `conformance/sdk-output/` verifies all 7 SDKs produce identical deployed locking scripts.

### Seven SDKs Must Stay in Sync (wire-protocol primitives)
The deployment SDKs in `packages/runar-{ts,go,rs,py,zig,rb,java}` are seven independent implementations of the same on-chain surface (deploy / call / state-serialize / sign / verify). **Wire-protocol primitives — anything whose bytes cross a tier boundary — must be byte-identical across all seven SDKs.** Today that covers:
- **`canonicalJson`** — RFC 8785 / JCS-compliant serializer. Used to hash payloads before signing. Two implementations producing different bytes for the same JSON value silently break every cross-tier signature.
- **`SignedEnvelope` + `signEnvelope` + `verifyEnvelope`** — the signed-broadcast wire protocol. Any two tiers that sign and verify each other's envelopes must agree on the bytes; a divergence is a silent cross-tier signature failure, not a visible error. All seven SDKs must accept the same envelope shape, produce signatures verifiable by every other tier, and return the same `VerifyEnvelopeReason` for the same rejection case.

Convenience wrappers around tier-local primitives (`pubkeyToPKH`, `estimateFeeForArtifact`, `LocalSigner`, provider classes) do NOT need cross-tier parity — they're per-tier ergonomic surface. Sync the **wire bytes**, not the API shape.

Cross-tier interop tests live in `conformance/sdk-envelope/` (a single TS-signed envelope fixture + a known-bad envelope per rejection reason, replayed against every tier's `verifyEnvelope`). Any envelope-related code change must round-trip through this fixture.

### Contract Model
- `SmartContract` — stateless, all properties `readonly`, developer writes full logic
- `StatefulSmartContract` — compiler auto-injects `checkPreimage` at method entry and state continuation at exit
- `this.addOutput(satoshis, ...values)` — multi-output intrinsic; values are positional matching mutable properties in declaration order
- `this.addRawOutput(satoshis, scriptBytes)` — raw output intrinsic; creates an output with caller-specified script bytes instead of the contract's own codePart
- `UnsafeSmartContract` — stateless, plus the `asm({ body, in_arity, out_arity })` escape hatch, which splices verbatim opcode bytes and lowers to a `raw_script` node the compiler does NOT interpret. DCE must not remove it, the stack model cannot verify its declared arity, and no type information crosses it. Exercised by the `asm-raw-script` example in all nine formats; see `docs/language-reference.md` and `spec/grammar.md`
- `parentClass` field on `ContractNode` discriminates between the three base classes
- Only Rúnar built-in functions and contract methods are allowed — the type checker rejects calls to unknown functions like `Math.floor()` or `console.log()`
- **Property initializers**: Properties can have `= value` defaults (literal values only: BigIntLiteral, BoolLiteral, ByteStringLiteral). Initialized properties are excluded from auto-generated constructors. Go/Rust DSL formats use a private `init()` method pattern instead of inline syntax. The AST `PropertyNode` has an optional `initializer` field; ANF `initialValue` is populated from it.

### Testing Contracts

**TypeScript** (vitest):
```typescript
import { TestContract } from 'runar-testing';

const counter = TestContract.fromSource(source, { count: 0n });
counter.call('increment');
expect(counter.state.count).toBe(1n);

// Multi-format: pass fileName to select parser
const solCounter = TestContract.fromSource(solSource, { count: 0n }, 'Counter.runar.sol');
```

**Go** (go test):
```go
func TestCounter_Increment(t *testing.T) {
    c := &Counter{Count: 0}
    c.Increment()
    if c.Count != 1 { t.Errorf("expected 1, got %d", c.Count) }
}

func TestCounter_Compile(t *testing.T) {
    if err := runar.CompileCheck("Counter.runar.go"); err != nil {
        t.Fatalf("Rúnar compile check failed: %v", err)
    }
}
```

**Rust** (cargo test):
```rust
#[path = "Counter.runar.rs"]
mod contract;
use contract::*;

#[test]
fn test_increment() {
    let mut c = Counter { count: 0 };
    c.increment();
    assert_eq!(c.count, 1);
}

#[test]
fn test_compile() {
    runar::compile_check(include_str!("Counter.runar.rs"), "Counter.runar.rs").unwrap();
}
```

**Python** (pytest):
```python
from conftest import load_contract
from runar import hash160, mock_sig, mock_pub_key

contract_mod = load_contract("P2PKH.runar.py")
P2PKH = contract_mod.P2PKH

def test_unlock():
    pk = mock_pub_key()
    c = P2PKH(pub_key_hash=hash160(pk))
    c.unlock(mock_sig(), pk)
```

**Java** (JUnit 5):
```java
import runar.lang.runtime.ContractSimulator;
import runar.lang.sdk.CompileCheck;

@Test
void testIncrement() {
    Counter c = new Counter(0L);
    c.increment();
    assertEquals(1L, c.count);
}

@Test
void testCompile() throws Exception {
    CompileCheck.run(Path.of("Counter.runar.java"));
}
```

`TestContract` uses the interpreter (not the VM) — it tests business logic. Its crypto is a MIXTURE, not a blanket mock (R-112): `checkSig` and `verifyRabinSig` are REAL (ECDSA over a fixed test message; real Rabin), `checkPreimage` is stubbed to `true`, and `checkMultiSig` REFUSES — it throws rather than answer, because it cannot verify a signature set without array values. Use `ScriptVM` when you need the real OP_CHECKMULTISIG. Go, Rust, Python, Zig, Ruby, and Java tests run contracts as native code with mock types from the `runar` package/crate/gem/jar. The Java SDK additionally ships an off-chain `ContractSimulator` (`packages/runar-java/src/main/java/runar/lang/runtime/ContractSimulator.java`) that runs contracts as native Java with real hashes + real secp256k1 and mocked signature-verify; its `callStateful` builds the spending transaction from the contract's compiled artifact and rejects any preimage that is not that transaction's BIP-143 preimage (`preimageFor` builds the honest one); a stateless method's explicit `checkPreimage` is checked the same way against the transaction `callWithSpend` describes (`spendPreimage` builds it), and throws when none is described.

The `CompileCheck` / `compile_check` functions run the contract through the Rúnar frontend (parse → validate → typecheck) to verify it's valid Rúnar that will compile to Bitcoin Script.

### Off-chain Script VM (`ScriptVM`)

`ScriptVM` executes raw Bitcoin Script bytes off-chain (one-shot `execute` / `executeHex` plus a step-mode debugger API). It is **not a custom VM** in any tier — each tier wraps an upstream BSV SDK's script interpreter:

- **TypeScript** — `packages/runar-testing/src/vm/script-vm.ts`. Wraps `@bsv/sdk`'s `Spend`, driven one opcode at a time via `Spend.step()` (the TS analogue of the Go tier's `Debugger` hook), against a synthetic single-input tx context. Full execute + step API. Used by `runar-cli debug` and by the source-vs-script differential oracle. **No mock crypto:** `OP_CHECKSIG`/`OP_CHECKMULTISIG` are real secp256k1 — there is no `checkSigCallback`. `success` = "no evaluation error and truthy top of stack"; the consensus wrappers `Spend.validate()` adds (clean-stack, push-only unlocking, minimal-push) are applied by `oracle/tri-modal-execution.ts` and `oracle/real-crypto-execution.ts`, not here, so that bare opcode fragments remain runnable.
- **Go** — `packages/runar-go/script_vm.go`. Wraps `github.com/bsv-blockchain/go-sdk/script/interpreter` via its `Debugger` hook. Full execute + step API.
- **Rust** — `packages/runar-rs/src/sdk/script_vm.rs`. Wraps `bsv-sdk`'s `Spend`. **Execute-only**: the upstream `Spend` keeps its stack / program-counter `pub(crate)`, so per-opcode stepping is not observable from a downstream crate. Documented divergence.
- **Python** — `packages/runar-py/runar/sdk/script_vm.py`. Wraps the bsv-blockchain `bsv-sdk` (`bsv.script.spend.Spend`). Full execute + step API. Requires the optional `bsv-sdk` dependency — install with `pip install runar[script-vm]`; the module imports lazily and ScriptVM tests `importorskip` it.
- **Zig, Ruby, Java** — **no ScriptVM.** No canonical upstream BSV SDK script interpreter is usable: there is no `bsv-blockchain` Ruby or Java SDK, and the Zig `bsvz` library's `script/engine.zig` does not compile under the repo's Zig 0.16 toolchain (`unreachable else prong` at `engine.zig:1172`) — and `packages/runar-zig/zig-pkg/` is a gitignored fetch cache, not patchable in-repo. Per project policy these tiers do **not** ship a hand-written Script VM; off-chain contract verification is covered instead by the ANF interpreter + (Java) `ContractSimulator`, with cross-tier byte-level correctness gated by the conformance suite.

### Deployment SDK (7 languages)

All seven languages have equivalent deployment SDKs for interacting with compiled contracts on-chain:

**TypeScript** (`packages/runar-sdk/`): `RunarContract`, `MockProvider`, `WhatsOnChainProvider`, `LocalSigner` (wraps @bsv/sdk for ECDSA + BIP-143), `buildDeployTransaction`, `buildCallTransaction`, state serialization.

**Go** (`packages/runar-go/sdk_*.go`): `RunarContract`, `MockProvider`, `LocalSigner` (wraps go-sdk for ECDSA + BIP-143), `MockSignerImpl`/`ExternalSigner`, `BuildDeployTransaction`, `BuildCallTransaction`, state serialization.

**Rust** (`packages/runar-rs/src/sdk/`): `RunarContract`, `MockProvider`, `LocalSigner` (k256 ECDSA + manual BIP-143), `MockSigner`/`ExternalSigner`, `build_deploy_transaction`, `build_call_transaction`, state serialization.

**Python** (`packages/runar-py/runar/sdk/`): `RunarContract`, `MockProvider`, `MockSigner`/`ExternalSigner`, `build_deploy_transaction`, `build_call_transaction`, state serialization. Zero required dependencies (hashlib is stdlib). `LocalSigner` uses bsv-sdk if installed for speed; otherwise falls back to the bundled pure-Python ECDSA implementation. Python contracts use snake_case names which the parser converts to camelCase in the AST.

**Zig** (`packages/runar-zig/src/sdk_*.zig`): `RunarContract`, `MockProvider`, `WhatsOnChainProvider`, `GorillaPoolProvider`, `LocalSigner`/`MockSigner`/`ExternalSigner`, BSV-20/BSV-21 ordinals, `deployWithWallet`, ANF interpreter.

**Ruby** (`packages/runar-rb/lib/runar/sdk/`): `RunarContract`, `MockProvider`, `LocalSigner`, `MockSigner`/`ExternalSigner`, deploy/call transaction builders, state serialization.

**Java** (`packages/runar-java/src/main/java/runar/lang/sdk/`): `RunarContract`, `RunarArtifact`, `MockProvider`, `RpcProvider`, `WhatsOnChainProvider`, `GorillaPoolProvider`, `WalletProvider` (BRC-100 `BRC100Wallet`), `LocalSigner`/`MockSigner`/`ExternalSigner`, `TransactionBuilder`, `StateSerializer`, `UtxoSelector`, `FeeEstimator`, `CompileCheck` (frontend wrapper, throws `CompileException`), `AnfInterpreter`, multi-signer `PreparedCall` API, BSV-20/BSV-21 mint/transfer helpers (`ordinals/Bsv20.java`, `ordinals/Bsv21.java`, `ordinals/TokenWallet.java`), 1sat ordinals envelope (`Inscription`). Composite-builds the `compilers/java` Gradle project so `CompileCheck.run(Path)` and `CompileCheck.check(source, fileName)` invoke the real frontend.

Key SDK concepts:
- `RunarContract` wraps a compiled artifact + constructor args, manages state and UTXO tracking
- `Provider` interface abstracts blockchain access (UTXO lookup, tx broadcast)
- `Signer` interface abstracts key management (sign, get pubkey, get address)
- State is serialized as Bitcoin Script push data after an OP_RETURN separator
- Constructor args are spliced into the locking script at byte offsets specified by `constructorSlots`
- UTXO selection uses largest-first strategy with fee-aware iteration
- Fee estimation uses actual script sizes (not hardcoded P2PKH assumptions)

### Module Resolution
- pnpm workspace packages are not hoisted to root `node_modules`. The `vitest.config.ts` at root provides aliases so `examples/` tests can import `runar-testing` by name.
- `go.work` at the project root connects `compilers/go`, `conformance`, `examples/end2end-example/go`, `examples/end2end-example/webapp`, `examples/end2end-example/webapp-blackjack`, `examples/go`, `integration/go`, and `packages/runar-go` so `import runar "github.com/icellan/runar/packages/runar-go"` resolves everywhere.
- Rust example tests use `Cargo.toml` at `examples/rust/` with `[[test]]` entries pointing to each contract's `_test.rs` file.

## Style

- No decorators in the Rúnar language (except Python format which uses `@public`) — TypeScript's own keywords (`public`, `private`, `readonly`) provide all expressiveness
- Python contracts use snake_case identifiers which the parser converts to camelCase in the AST (`pub_key_hash` → `pubKeyHash`, `check_sig` → `checkSig`). Uses `Readonly[T]` for readonly properties in stateful contracts, `//` for integer division, `and`/`or`/`not` for boolean operators, and `assert_(expr)` or `assert expr` for assertions
- One contract class per source file
- Constructor must call `super(...)` as first statement, passing all properties
- Public methods are spending entry points; private methods are inlined helpers
- `assert()` is the primary control mechanism — scripts fail if any assert is false
- Only Rúnar built-in functions are allowed — no arbitrary function calls (Math, console, etc.)
- Built-in math functions: `abs`, `min`, `max`, `within`, `safediv`, `safemod`, `clamp`, `sign`, `pow`, `mulDiv`, `percentOf`, `sqrt`, `gcd`, `divmod`, `log2`, `bool`
- Built-in EC (secp256k1) functions: `ecAdd`, `ecMul`, `ecMulGen`, `ecNegate`, `ecOnCurve`, `ecModReduce`, `ecEncodeCompressed`, `ecMakePoint`, `ecPointX`, `ecPointY`
- `Point` type: 64-byte ByteString subtype (x[32] || y[32], big-endian unsigned, no prefix byte). EC constants: `EC_P`, `EC_N`, `EC_G` (from `runar-lang/src/ec.ts`)
- Shift operators `<<` and `>>` compile to `OP_LSHIFT` and `OP_RSHIFT`
- Bitwise operators (`&`, `|`, `^`, `~`) work on both `bigint` and `ByteString` operands
- `sha256Compress(state, block)` and `sha256Finalize(state, remaining, msgBitLen)` for partial SHA-256 verification
- `this.addRawOutput(satoshis, scriptBytes)` creates outputs with arbitrary script bytes (not stateful continuations)
- OP_CODESEPARATOR is automatically inserted for stateful contracts; artifact includes `codeSeparatorIndex` and `codeSeparatorIndices` fields
- Post-quantum signature verification (experimental): `verifyWOTS` (one-time, ~10 KB script), `verifySLHDSA_SHA2_*` (6 parameter sets, 200-900 KB scripts). FIPS 205 specifies SHA-256 for SLH-DSA-SHA2-128s/128f; the 192s/192f/256s/256f sets are a SHA-256-only variant, not FIPS 205, because FIPS 205 needs SHA-512 there and Bitcoin Script has none (#137)
- SLH-DSA codegen lives in a separate module: `packages/runar-compiler/src/passes/slh-dsa-codegen.ts` (TS), `compilers/go/codegen/slh_dsa.go` (Go), `compilers/rust/src/codegen/slh_dsa.rs` (Rust), `compilers/python/runar_compiler/codegen/slh_dsa.py` (Python), `compilers/zig/src/passes/helpers/pq_emitters.zig` (Zig), `compilers/ruby/lib/runar_compiler/codegen/slh_dsa.rb` (Ruby), `compilers/java/src/main/java/runar/compiler/codegen/SlhDsa.java` (Java)
- RFC 8391 WOTS+ (`verifyWOTSPlus(msg32, sig2144, pubkey104)`, XMSS-leaf public key, ~40 KB script) codegen lives in a separate module: `packages/runar-compiler/src/passes/wots-plus-codegen.ts` (TS), `compilers/go/codegen/wots_plus.go` (Go), `compilers/rust/src/codegen/wots_plus.rs` (Rust), `compilers/python/runar_compiler/codegen/wots_plus.py` (Python), `compilers/zig/src/passes/helpers/pq_emitters.zig` (Zig), `compilers/ruby/lib/runar_compiler/codegen/wots_plus.rb` (Ruby), `compilers/java/src/main/java/runar/compiler/codegen/WotsPlus.java` (Java). Graded against the RFC reference implementation's own vectors (`tests/vectors/wots-rfc8391/`); the legacy `verifyWOTS` is a simplified, non-RFC WOTS+ and stays for existing outputs
- EC codegen lives in a separate module: `packages/runar-compiler/src/passes/ec-codegen.ts` (TS), `compilers/go/codegen/ec.go` (Go), `compilers/rust/src/codegen/ec.rs` (Rust), `compilers/python/runar_compiler/codegen/ec.py` (Python), `compilers/zig/src/passes/helpers/ec_emitters.zig` (Zig), `compilers/ruby/lib/runar_compiler/codegen/ec.rb` (Ruby), `compilers/java/src/main/java/runar/compiler/codegen/Ec.java` (Java)
- SHA-256 codegen lives in a separate module: `packages/runar-compiler/src/passes/sha256-codegen.ts` (TS), `compilers/go/codegen/sha256.go` (Go), `compilers/rust/src/codegen/sha256.rs` (Rust), `compilers/python/runar_compiler/codegen/sha256.py` (Python), `compilers/zig/src/passes/helpers/sha256_emitters.zig` (Zig), `compilers/ruby/lib/runar_compiler/codegen/sha256.rb` (Ruby), `compilers/java/src/main/java/runar/compiler/codegen/Sha256.java` (Java)
- NIST P-256 / P-384 codegen (`compilers/java/src/main/java/runar/compiler/codegen/P256P384.java`) and Blake3 codegen (`compilers/java/src/main/java/runar/compiler/codegen/Blake3.java`) ship alongside their 6 peer-compiler equivalents. WOTS+ (`Wots.java`) and Rabin (`Rabin.java`) codegen modules also ship for the Java tier.
