# Rúnar Example Contracts

**A collection of example smart contracts demonstrating Rúnar patterns and features.**

Examples are organized by input format under `ts/`, `sol/`, `move/`, `go/`, `rust/`, `ruby/`, `python/`, `zig/`, and `java/`. Each directory contains contract sources for that frontend.

---

## Contract Index

**Scale, measured rather than remembered (R-199).** The catalogue is far larger
than the table below, which lists the contracts worth reading FIRST, not the
whole set:

| tree | contract directories | sources |
| --- | --- | --- |
| `ts/` | 92 | 96 `.runar.ts` |
| `sol/` | 89 | 92 `.runar.sol` |
| `move/` | 89 | 92 `.runar.move` |
| `go/` | 89 | 92 `.runar.go` |
| `rust/` | 89 | 92 `.runar.rs` |
| `python/` | 89 | 92 `.runar.py` |
| `ruby/` | 89 | 92 `.runar.rb` |
| `zig/` | 91 | 95 `.runar.zig` |
| `java/` | 86 (Gradle layout: `src/main/java/runar/examples/<name>/`) | 87 `.runar.java` |
| `end2end-example/` | one app in nine surfaces + two webapps ([test networks only](#the-webapps-are-for-test-networks-only)) | 11 |

A contract directory here is a directory holding at least one tracked
`.runar.*` source. This README previously claimed "21 contracts" with a "16-contract sol/move subset",
and left `ruby/` and `java/` out of the testing sections entirely. The counts above are pinned by
`tests/f0838-examples-readme-counts.test.ts`, which recomputes them from
`git ls-files`; adding or removing an example fails that test until the table
is updated.

The table is a curated starting set. Every row below exists in all nine trees
(`ts/`, `sol/`, `move/`, `go/`, `rust/`, `python/`, `ruby/`, `zig/` and `java/`;
the Java tree keeps its contracts under `src/main/java/runar/examples/`):

| Contract | Directory | Pattern | Complexity | Description |
|---|---|---|---|---|
| **P2PKH** | `*/p2pkh/` | Stateless | Beginner | Pay-to-Public-Key-Hash. The simplest possible contract: verify a signature against a hashed public key. |
| **Escrow** | `*/escrow/` | Stateless, Multi-method | Beginner | Three-party escrow with buyer, seller, and arbiter. Two spending paths, each needing two signatures: `release` (seller + arbiter) and `refund` (buyer + arbiter). |
| **Counter** | `*/stateful-counter/` | Stateful (OP_PUSH_TX) | Intermediate | On-chain counter that persists across transactions. Uses `StatefulSmartContract` for automatic state management. |
| **Fungible Token** | `*/token-ft/` | Stateful, Token | Intermediate | Fungible token with UTXO splitting and merging. Three spending paths: transfer/split (1 input to 2 outputs), send (full balance transfer), and merge (N inputs to 1 output). State tracks owner and balance. |
| **Non-Fungible Token** | `*/token-nft/` | Stateful, Token | Intermediate | NFT with transfer and burn operations. Immutable token ID and metadata, mutable owner. |
| **Oracle Price Feed** | `*/oracle-price/` | Oracle (Rabin) | Advanced | Contract that settles based on an oracle-signed price. Uses Rabin signatures for cheap on-chain verification. |
| **Auction** | `*/auction/` | Stateful, Multi-method | Advanced | On-chain auction with bidding and closing phases. Tracks highest bidder and bid amount. Enforces deadline via locktime. |
| **Covenant Vault** | `*/covenant-vault/` | Covenant | Advanced | Vault that restricts spending with covenant rules. Owner must authorize, and the transaction must have exactly one P2PKH output to the recipient paying exactly `minAmount` satoshis. |
| **R1-K1 Wallet** | `*/r1-k1-wallet/` | Stateless, Multi-method, P-256 | Advanced | Hardware-backed P-256 primary spending with a private per-output salt and an independent mnemonic-derived secp256k1 recovery path. |
| **Math Demo** | `*/math-demo/` | Stateful (OP_PUSH_TX) | Beginner | Demonstrates built-in math functions (abs, min, max, sqrt, pow, etc.). |
| **EC Demo** | `*/ec-demo/` | Stateless, EC | Intermediate | Demonstrates EC point operations (ecAdd, ecMul, ecMulGen, etc.). |
| **Property Initializers** | `*/property-initializers/` | Stateful (OP_PUSH_TX) | Beginner | Demonstrates default values on contract properties. |
| **Function Patterns** | `*/function-patterns/` | Stateful (OP_PUSH_TX) | Intermediate | Demonstrates private helper methods and function call patterns. |
| **Post-Quantum Wallet** | `*/post-quantum-wallet/` | Stateless, PQ | Advanced | WOTS+ (Winternitz One-Time Signature) wallet for post-quantum security. |
| **SPHINCS+ Wallet** | `*/sphincs-wallet/` | Stateless, PQ | Advanced | SLH-DSA-SHA2-128s (SPHINCS+) wallet for stateless post-quantum signatures. |
| **SchnorrZKP** | `*/schnorr-zkp/` | Stateless, EC | Advanced | Schnorr zero-knowledge proof using EC point operations. |
| **Convergence Proof** | `*/convergence-proof/` | Stateless | Advanced | Demonstrates convergence proof patterns. |
| **P2Blake3PKH** | `*/p2blake3pkh/` | Stateless, BLAKE3 | Intermediate | Pay-to-public-key-hash variant using BLAKE3 instead of HASH160. |
| **Tic-Tac-Toe** | `*/tic-tac-toe/` | Stateful game | Advanced | Two-player stateful game with turn tracking and board validation. |
| **BLAKE3 Test** | `*/blake3/` | Stateless, BLAKE3 | Intermediate | Exercises the `blake3Compress` and `blake3Hash` builtins. |
| **SHA-256 Compress** | `*/sha256-compress/` | Stateless, SHA-256 | Intermediate | Exercises the SHA-256 compression builtin directly. |
| **SHA-256 Finalize** | `*/sha256-finalize/` | Stateless, SHA-256 | Intermediate | Exercises the SHA-256 finalize builtin directly. |

### Examples that are not in every tree (R-195)

`nested-if-multi-reassign/` exists only under `ts/`. `companion-verifier/` exists
under `ts/` and `zig/`. Measured, not remembered — `examples/ts/*/` compared
against the eight peer trees:

| Directory | Contracts | Why it is not in the other trees |
|---|---|---|
| `companion-verifier/` | `CompanionVerifier`, `AttributedToken` | A two-input CROSS-CONTRACT covenant: two contracts in one directory, spent together in a single transaction. It does not fit the one-contract-per-directory shape the other trees use, and neither `runStatefulSpend` nor the sdk-output driver protocol can compose a two-input spend; `tests/f0917-companion-verifier-spend.test.ts` executes it instead. The pattern itself is documented in [cross-covenant-pattern.md](../docs/cross-covenant-pattern.md). |
| `nested-if-multi-reassign/` | `StackTrackerRepro` | A REGRESSION REPRO for issue #34 (the ANF parameter-type lookup that searched every method's parameters, lowering `1n + x` to OP_CAT instead of OP_ADD). It pins a defect that lived in one pass of one tier; a translation into eight more surfaces would exercise eight more parsers on a contract whose point is what happens AFTER parsing. Its test (added by R-106) asserts the ANF node, a concrete spend, and interpreter/ScriptVM agreement on that spend. |

Neither is missing because of anything the other tiers cannot do.
Both compile in all seven tiers today from their `.runar.ts` source — verified
by compiling `CompanionVerifier`, `AttributedToken` and `StackTrackerRepro` with
the go, rust and java compilers and getting byte-identical hex. What is missing
there is the SURFACE translations, not tiers of support.

`compiler-directives/` used to be listed here: until N-093 the `@embedAlways` and
`@sighash` directives could only be spelled as `.runar.ts` comments. Every
surface now has a native spelling (see `docs/formats/`), and the directory is
ported to all eight peer trees (`Directives`, plus `EmbedTags` everywhere but
Java, which cannot spell `FixedArray`).

`tests/r195-ts-only-examples.test.ts` keeps this list honest: a new
TypeScript-only example that is not listed here fails the suite.

The Solidity-like and Move-style trees are NOT a 16-contract subset — each carries 89 contract directories, essentially the whole catalogue (R-199). The frontend-parity claim in CLAUDE.md is what that breadth is for: every fixture in `conformance/tests` is parsed from all nine surfaces by the `--parser-only` matrix.

---

## SDK Usage Reference

The `sdk-usage/` directory contains reference programs showing how to compile, deploy and spend eight representative contracts with the deployment SDK in TypeScript, Go, and Rust:

- `sdk-usage-typescript.ts` — TypeScript SDK usage (`runar-sdk`)
- `sdk-usage-go.go` — Go SDK usage (`packages/runar-go`); `cd examples/sdk-usage && go run sdk-usage-go.go`
- `sdk-usage-rust.rs` — Rust SDK usage (`runar::sdk`); `cd examples/rust && cargo run --example sdk_usage_rust`

Each one deploys and spends against its SDK's validating `MockProvider`. `tests/f0103-sdk-usage-references-compile.test.ts` typechecks and runs the TypeScript and Go files, and checks every method name and argument count against the compiled ABIs; CI compiles the Rust one with `cargo test` in `examples/rust`. Python, Zig, Ruby and Java usage references do not exist yet.

---

## How to Compile Examples

### Single Contract

```bash
runar compile examples/ts/p2pkh/P2PKH.runar.ts --output artifacts/
```

### All TypeScript Contracts

```bash
runar compile examples/ts/**/*.runar.ts --output artifacts/
```

### Single Zig Contract

```bash
cd compilers/zig
zig build run -- compile ../../examples/zig/p2pkh/P2PKH.runar.zig
```

---

## How to Test Examples

### TypeScript (vitest)

Each TypeScript example can be tested using `TestContract` from `runar-testing`:

```typescript
import { TestContract, ALICE, signTestMessage } from 'runar-testing';
import { readFileSync } from 'node:fs';

const source = readFileSync('P2PKH.runar.ts', 'utf8');

describe('P2PKH', () => {
  it('accepts a valid unlock', () => {
    const contract = TestContract.fromSource(source, { pubKeyHash: ALICE.pubKeyHash });
    const result = contract.call('unlock', {
      sig: signTestMessage(ALICE.privKey),
      pubKey: ALICE.pubKey,
    });
    expect(result.success).toBe(true);
  });
});
```

Stateful contracts track state across calls:

```typescript
const source = readFileSync('Counter.runar.ts', 'utf8');
const counter = TestContract.fromSource(source, { count: 0n });

counter.call('increment');
expect(counter.state.count).toBe(1n);
```

Run all TypeScript tests:

```bash
npx vitest run
```

### Go (go test)

Go examples are tested as native Go code with `runar.CompileCheck` for Runar validation:

```bash
cd examples/go && go test ./...
```

### Rust (cargo test)

Rust examples are tested as native Rust code with `runar::compile_check` for Runar validation:

```bash
cd examples/rust && cargo test
```

### Python (pytest)

Python examples are tested as native Python code with mock types from the `runar` package:

```bash
cd examples/python && PYTHONPATH=../../packages/runar-py python3 -m pytest
```

### Zig

Run the native Zig example suite:

```bash
cd examples/zig && zig build test
```

The Zig example runner imports `packages/runar-zig` as the `runar` module and executes the adjacent `*_test.zig` files under each example directory. Today that suite mixes compile checks, direct contract execution on the simpler examples, and helper/runtime-backed tests while the more complex Zig-native execution model continues to mature.

Compile a Zig example through the Zig compiler:

```bash
cd compilers/zig && zig build run -- compile ../../examples/zig/p2pkh/P2PKH.runar.zig
```

### Ruby (rspec)

R-199: this section, and the one below it, were missing entirely — two of the
nine example trees had no documented way to run them.

```bash
cd examples/ruby && bundle exec rspec
```

Each contract directory holds `<Name>.runar.rb` beside a `*_spec.rb` that runs
the contract as native Ruby against the mock types in `packages/runar-rb`, plus
a Rúnar compile check.

### Java (Gradle + JUnit 5)

```bash
cd examples/java && ./gradlew test
```

The Java tree uses the Gradle source layout rather than one directory per
contract at the top level: sources live under
`src/main/java/runar/examples/<contract>/<Name>.runar.java`, with the JUnit
tests beside them under `src/test/java/`. `CompileCheck.run(Path)` invokes the
real Java frontend through the composite build.

Run the Zig compiler verification suite:

```bash
cd compilers/zig && zig build test && zig build conformance
```

---

## The Webapps Are for Test Networks Only

`end2end-example/webapp` (PriceBet) and `end2end-example/webapp-blackjack` keep all private keys in the memory of the server process and write them nowhere. When the server stops or restarts, the keys are lost, and the coins in open contracts and in the demo wallets can never be spent. Run them on regtest or testnet. Never use mainnet coins.

Both servers listen on all network interfaces, and have no authentication and no CSRF protection. Anyone who can reach the port, or a web page open in a browser that can, may start games that draw coins from the node wallet. PriceBet also compiles the source sent to `/api/compile`, and the blackjack server returns any transaction its node knows through `/api/tx`. Run them only on a machine and network you trust.

## How to Deploy Examples to Testnet

1. Get testnet coins from a BSV faucet.

2. Deploy:

```bash
runar deploy ./artifacts/P2PKH.json \
  --network testnet \
  --key <your-testnet-WIF> \
  --satoshis 10000 \
  --args <pubKeyHash>
```

3. Verify the deployment:

```bash
runar verify <txid> --artifact ./artifacts/P2PKH.json --network testnet
```

---

## Complexity Guide

### Beginner

Start with `p2pkh/`, `escrow/`, and `math-demo/`. These contracts have straightforward spending conditions (`p2pkh/` and `escrow/` are stateless; `math-demo/` is stateful but focuses on demonstrating builtins). They demonstrate:

- Basic contract structure (`SmartContract`, constructor, public methods)
- `readonly` properties
- `assert`, `checkSig`, `hash160`
- Multiple public methods (escrow has `release` and `refund`, each requiring two signatures)
- Built-in math functions (`abs`, `min`, `max`, `sqrt`, `pow`, etc.)

### Intermediate

Move to `stateful-counter/`, `token-ft/`, `token-nft/`, and `function-patterns/`. These add state management and code organization:

- `StatefulSmartContract` for automatic preimage verification and state continuation
- Mutable properties for on-chain state
- `this.txPreimage` for accessing preimage fields (e.g. `extractLocktime`)
- State chaining across transactions
- Private helper methods

### Advanced

Tackle `oracle-price/`, `auction/`, `covenant-vault/`, `post-quantum-wallet/`, and `sphincs-wallet/`. These combine multiple patterns:

- Rabin signature verification for oracle data
- Locktime-based deadlines
- Covenant rules constraining transaction outputs
- Complex state transitions with multiple spending paths
- WOTS+ one-time post-quantum signatures
- SLH-DSA (SPHINCS+) stateless post-quantum signatures
