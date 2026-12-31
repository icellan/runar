# Rúnar

*Old Norse plural for "runes" (rún = secret/script/mystery). Pronounced ROO-nar.*

**Write Bitcoin smart contracts in TypeScript, Go, Rust, Java, Ruby, Python, Zig, Solidity, or Move. Compile to Bitcoin Script.**

<!-- Badges -->
[![CI](https://github.com/icellan/runar/actions/workflows/ci.yml/badge.svg)](https://github.com/icellan/runar/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/license-MIT-blue)
![version](https://img.shields.io/badge/version-1.0.0--rc.1-orange)

---

## Write Once, Compile Anywhere

Rúnar lets you write Bitcoin SV smart contracts in the language you already know. All nine surface formats parse into the same AST and run the same pipeline, and the seven compilers are held to byte-identical Bitcoin Script on the conformance corpus, except for fixtures explicitly scoped to some tiers. That is a tested property of the corpus, not a proof for every source: compare the script hex before relying on two compilers agreeing on your contract.

<table>
<tr>
<td>

**TypeScript**
```typescript
class P2PKH extends SmartContract {
  readonly pubKeyHash: Addr;

  constructor(pubKeyHash: Addr) {
    super(pubKeyHash);
    this.pubKeyHash = pubKeyHash;
  }

  public unlock(sig: Sig, pubKey: PubKey) {
    assert(hash160(pubKey) === this.pubKeyHash);
    assert(checkSig(sig, pubKey));
  }
}
```
</td>
<td>

**Go**
```go
type P2PKH struct {
    runar.SmartContract
    PubKeyHash runar.Addr `runar:"readonly"`
}

func (c *P2PKH) Unlock(sig runar.Sig, pubKey runar.PubKey) {
    runar.Assert(runar.Hash160(pubKey) == c.PubKeyHash)
    runar.Assert(runar.CheckSig(sig, pubKey))
}
```
</td>
</tr>
<tr>
<td>

**Rust**
```rust
#[runar::contract]
pub struct P2PKH {
    #[readonly]
    pub pub_key_hash: Addr,
}

impl P2PKH {
    pub fn unlock(&self, sig: &Sig, pub_key: &PubKey) {
        assert!(hash160(pub_key) == self.pub_key_hash);
        assert!(check_sig(sig, pub_key));
    }
}
```
</td>
<td>

**Solidity-like**
```solidity
pragma runar ^0.1.0;

contract P2PKH is SmartContract {
    Addr immutable pubKeyHash;

    constructor(Addr _pubKeyHash) {
        pubKeyHash = _pubKeyHash;
    }

    function unlock(Sig sig, PubKey pubKey) public {
        require(hash160(pubKey) == pubKeyHash);
        require(checkSig(sig, pubKey));
    }
}
```
</td>
</tr>
<tr>
<td>

**Ruby**
```ruby
class P2PKH < Runar::SmartContract
  prop :pub_key_hash, Addr

  def initialize(pub_key_hash)
    super(pub_key_hash)
    @pub_key_hash = pub_key_hash
  end

  runar_public sig: Sig, pub_key: PubKey
  def unlock(sig, pub_key)
    assert hash160(pub_key) == @pub_key_hash
    assert check_sig(sig, pub_key)
  end
end
```
</td>
<td>

**Python**
```python
from runar import (SmartContract, Addr, PubKey,
    Sig, hash160, check_sig, assert_, public)

class P2PKH(SmartContract):
    pub_key_hash: Addr

    def __init__(self, pub_key_hash: Addr):
        super().__init__(pub_key_hash)
        self.pub_key_hash = pub_key_hash

    @public
    def unlock(self, sig: Sig, pub_key: PubKey):
        assert_(hash160(pub_key) == self.pub_key_hash)
        assert_(check_sig(sig, pub_key))
```
</td>
</tr>
<tr>
<td colspan="2">

**Move-style**
```move
module P2PKH {
    use runar::types::{Addr, PubKey, Sig};
    use runar::crypto::{hash160, check_sig};

    struct P2PKH {
        pub_key_hash: Addr,
    }

    public fun unlock(contract: &P2PKH, sig: Sig, pub_key: PubKey) {
        assert!(hash160(pub_key) == contract.pub_key_hash, 0);
        assert!(check_sig(sig, pub_key), 0);
    }
}
```
</td>
</tr>
</table>

**Zig**
```zig
const runar = @import("runar");

pub const P2PKH = struct {
    pub const Contract = runar.SmartContract;

    pubKeyHash: runar.Addr,

    pub fn init(pubKeyHash: runar.Addr) P2PKH {
        return .{ .pubKeyHash = pubKeyHash };
    }

    pub fn unlock(self: *const P2PKH, sig: runar.Sig, pubKey: runar.PubKey) void {
        runar.assert(runar.bytesEq(runar.hash160(pubKey), self.pubKeyHash));
        runar.assert(runar.checkSig(sig, pubKey));
    }
};
```

All nine formats produce the same Bitcoin Script: `OP_DUP OP_HASH160 <pubKeyHash> OP_EQUALVERIFY OP_CHECKSIG`

---

## Why Rúnar?

Bitcoin Script development today forces a choice between hand-writing opcodes (error-prone, unauditable) or adopting a framework with heavy decorator-based DSLs that obscure what happens on-chain. Rúnar takes a different path:

- **No decorators** — uses native language keywords (`readonly`, `public`, `immutable`, `#[readonly]`, `prop`)
- **Write in your language** — TypeScript, Go, Rust, Ruby, Python, Zig, Java, Solidity-like, or Move-style
- **Test natively** — `vitest` for TS, `go test` for Go, `cargo test` for Rust, `rspec` for Ruby, `pytest` for Python, `zig build test` for Zig, JUnit for Java examples
- **Seven compilers** — TypeScript (reference), Go, Rust, Python, Zig, Ruby, Java — byte-identical output, with one stated exception: the EVM/STARK proof-system primitives (BN254/Groth16, BabyBear, KoalaBear, Poseidon2, Merkle, SP1 FRI) are conformance-scoped to the Go tier by project policy (R-130). That policy is about what is conformance-tested, not where code lives: TS, Rust, Python, Zig and Ruby carry ports that `conformance/go-only-parity/` (R-037) holds to "refuse, or match Go byte for byte", and Java refuses them. The 5 conformance fixtures that use them carry an explicit `"compilers": ["go"]` allowlist. The other 101 are byte-identical across all seven. See [CLAUDE.md](CLAUDE.md) for the two invariants stated exactly, and `conformance/README.md` for the per-fixture allowlist.
- **Post-quantum (experimental)** — WOTS+ and SLH-DSA signature verification in Bitcoin Script. FIPS 205 specifies SHA-256 for SLH-DSA-SHA2-128s/128f; the 192/256 sets are a SHA-256-only variant, not FIPS 205, because FIPS 205 needs SHA-512 there and Bitcoin Script has none (#137). The shipped wallet examples are deliberately naive constructions (see `examples/ts/post-quantum-*-naive-INSECURE*`); treat the PQ surface as experimental, not production-ready.
- **Nanopass architecture** — small passes, each auditable in a single sitting
- **Full IDE support** — type checking, autocompletion, go-to-definition in every language

---

## Node Requirement: the Chronicle Opcode Policy

Rúnar emits Bitcoin Script for the **Chronicle** opcode policy (SV Node v1.2.0),
which activated on BSV mainnet at block **943,816** on 7 April 2026. Every
stateful contract carries `OP_2MUL` inside its `checkPreimage` binding blob, and
the EC / NIST P-256 / P-384 / Merkle primitives also emit `OP_2DIV` and
`OP_RSHIFTNUM`. Plain stateless contracts — P2PKH, multisig, escrow, tokens,
the hash and post-quantum helpers — use none of these.

Mainnet is past activation, so this is a tooling concern rather than a
deployment blocker: a library still on the pre-Chronicle policy will not
evaluate these scripts the way a miner does. The Rust `bsv-sdk` is one such
library. See [Chronicle Opcode Policy](docs/chronicle-opcode-policy.md).

---

## Quick Start

### TypeScript

```bash
pnpm add runar-lang runar-compiler runar-cli
runar compile MyContract.runar.ts    # => artifacts/MyContract.runar.json
```

### Go

```bash
# The supported build path is a clone of this repository, using its go.work.
# Standalone `go get` is not supported yet (see packages/runar-go/README.md).
# Contracts are real Go — test with go test, compile with the Rúnar Go compiler
cd examples/go && go test ./...
```

### Rust

```bash
# In Cargo.toml: runar = { package = "runar-lang", version = "1.0.0-rc.1" }
# Contracts are real Rust — test with cargo test, compile with the Rúnar Rust compiler
cargo test
```

### Ruby

```bash
# In Gemfile: gem 'runar-lang'
# Contracts are real Ruby — test with rspec, compile with any Rúnar compiler
bundle exec rspec
```

### Python

```bash
# pip install runar
# Contracts are real Python — test with pytest, compile with any Rúnar compiler
PYTHONPATH=packages/runar-py python3 -m pytest
```

### Zig

```bash
cd examples/zig && zig build test
cd ../..
cd compilers/zig && zig build run -- compile ../../examples/zig/p2pkh/P2PKH.runar.zig
```

---

## SDKs & Deployment

Rúnar ships seven deployment SDKs with equivalent capabilities. Each one wraps a compiled artifact, exposes pluggable `Provider` and `Signer` interfaces, deploys contracts on-chain, and calls public methods. Each SDK README is a complete, self-contained reference: install, quick start, core concepts, deploy, call, multi-signer flows, BRC-100 wallet signing, stateful contracts, UTXO and fee management, codegen, testing, provider configuration, full API reference, error handling.

| Language | Package | Install | Reference |
|----------|---------|---------|-----------|
| TypeScript | [`runar-sdk`](packages/runar-sdk/) | `pnpm add runar-sdk` | [README](packages/runar-sdk/README.md) |
| Go | [`runar-go`](packages/runar-go/) | Build from source (clone; `go.work`) | [README](packages/runar-go/README.md) |
| Rust | [`runar-rs`](packages/runar-rs/) | `cargo add runar-lang --rename runar` | [README](packages/runar-rs/README.md) |
| Python | [`runar-py`](packages/runar-py/) | `pip install runar` | [README](packages/runar-py/README.md) |
| Java | [`runar-java`](packages/runar-java/) | Build from source (`cd packages/runar-java && ./gradlew build`); no Maven publication yet | [README](packages/runar-java/README.md) |
| Ruby | [`runar-rb`](packages/runar-rb/) | `gem install runar-lang` | [README](packages/runar-rb/README.md) |
| Zig | [`runar-zig`](packages/runar-zig/) | Build from source (path dependency on `packages/runar-zig`); there is no Zig registry | [README](packages/runar-zig/README.md) |

Each SDK's Quick Start deploys the same `Counter` contract (stateful, two methods, single `bigint` field) end-to-end, so a developer comparing languages sees identical functionality with idiomatic differences. SDK output is byte-identical across all seven — verified by [`conformance/sdk-output/`](conformance/sdk-output/).

> **On "verified":** the byte-identity above is an *empirical* cross-tier conformance result. Separately, the compiler's back-half pipeline (ANF → Stack IR → Bitcoin Script) carries a *machine-checked Lean proof* of observational correctness **modulo 70 explicitly-enumerated codegen axioms** — not an end-to-end formal guarantee. See [`runar-verification/TRUST_MANIFEST.md`](runar-verification/TRUST_MANIFEST.md) for the precise trust boundary.

For an in-progress comparison of the codegen surface across SDKs, see [`RUNAR-SDK-PARITY.md`](RUNAR-SDK-PARITY.md).

---

## Test Your Contracts

The maintained frontends all have native test workflows. Go, Rust, and Python tests execute contract logic directly in the host language; Zig example tests live next to the contracts and combine compile checks, direct contract execution where the current Zig surface supports it, and Zig-native helper/runtime tests.

**TypeScript** (vitest):
```typescript
import { TestContract } from 'runar-testing';

const counter = TestContract.fromSource(source, { count: 0n });
counter.call('increment');
expect(counter.state.count).toBe(1n);
```

**Go** (go test):
```go
// Gives the operators in this package's contracts Bitcoin Script semantics.
func TestMain(m *testing.M) { runar.TestMain(m) }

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
runar::native_contract! {
    #[path = "Counter.runar.rs"]
    mod contract;
}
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

**Ruby** (rspec):
```ruby
require_relative 'Counter.runar'

RSpec.describe Counter do
  it 'increments' do
    c = Counter.new(0)
    c.increment
    expect(c.count).to eq(1)
  end

  it 'fails to decrement at zero' do
    c = Counter.new(0)
    expect { c.decrement }.to raise_error(RuntimeError)
  end
end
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

**Zig** (`zig build test`):
```bash
cd examples/zig
zig build test
```

Zig example tests live next to the contracts under `examples/zig/` and use `packages/runar-zig` for compile checks, fixtures, direct-execution coverage on simpler contracts, and native helper/runtime coverage.

---

## Supported Formats

All seven compilers parse all nine formats (frontend parity is enforced in CI
by the all-tier parser-only matrix). The **Status** column tracks language-surface
maturity, not parser coverage.

| Format | Extension | Compilers | IDE Support | Status |
|--------|-----------|-----------|-------------|--------|
| TypeScript | `.runar.ts` | All 7 | Full (`tsc`) | **Stable** |
| Zig | `.runar.zig` | All 7 | Full (`zls`) | Experimental |
| Go | `.runar.go` | All 7 | Full (`gopls`) | Experimental |
| Rust DSL | `.runar.rs` | All 7 | Full (`rust-analyzer`) | Experimental |
| Ruby | `.runar.rb` | All 7 | Full (Ruby LSP) | Experimental |
| Python | `.runar.py` | All 7 | Full (`pyright`) | Experimental |
| Java | `.runar.java` | All 7 | Full (IntelliJ, Eclipse) | Experimental |
| Solidity-like | `.runar.sol` | All 7 | Syntax highlighting | Experimental |
| Move-style | `.runar.move` | All 7 | Syntax highlighting | Experimental |

"All 7" = TypeScript (reference), Go, Rust, Python, Zig, Ruby, Java. Only the
TypeScript surface is **Stable**; every other language surface is **Experimental**.

All formats parse into the same `ContractNode` AST. From there, the pipeline is identical:

```
  .runar.ts ──┐
  .runar.zig ──┤
  .runar.sol ──┤
  .runar.move ─┤
  .runar.py ───┤
  .runar.java ─┼──► ContractNode AST ──► Validate ──► TypeCheck ──► ANF ──► Stack ──► Bitcoin Script
  .runar.rb ───┤
  .runar.go ───┤
  .runar.rs ───┘
```

---

## Example Contracts

Selected example contracts demonstrate the major contract patterns implemented across the maintained native-language frontends:

| Contract | Pattern | Stateful | Multi-method |
|----------|---------|----------|-------------|
| [P2PKH](examples/ts/p2pkh/) | Pay-to-Public-Key-Hash | No | No |
| [R1K1Wallet](examples/ts/r1-k1-wallet/) | P-256 hardware key with K1 recovery | No | Yes (2 paths) |
| [Escrow](examples/ts/escrow/) | Multi-party authorization | No | Yes (2 paths) |
| [Counter](examples/ts/stateful-counter/) | Stateful state machine | Yes | Yes |
| [Auction](examples/ts/auction/) | Bids until the auctioneer closes, from a set height on | Yes | Yes |
| [CovenantVault](examples/ts/covenant-vault/) | Spending constraints | No | No |
| [OraclePriceFeed](examples/ts/oracle-price/) | Rabin signature oracle | No | No |
| [FungibleToken](examples/ts/token-ft/) | Token with split/merge | Yes | Yes (3 paths) |
| [SimpleNFT](examples/ts/token-nft/) | NFT with transfer/burn | Yes | Yes |
| [PostQuantumWallet](examples/ts/post-quantum-wallet/) | WOTS+ signature verification | No | No |
| [SPHINCSWallet](examples/ts/sphincs-wallet/) | SLH-DSA (FIPS 205) verification | No | No |
| [SchnorrZKP](examples/ts/schnorr-zkp/) | Schnorr zero-knowledge proof (EC ops) | No | No |
| [FunctionPatterns](examples/ts/function-patterns/) | Public/private methods, built-ins | Yes | Yes |
| [MathDemo](examples/ts/math-demo/) | Math built-in functions | Yes | Yes |
| [ConvergenceProof](examples/ts/convergence-proof/) | Convergence proof with owner signature | No | No |
| [ECDemo](examples/ts/ec-demo/) | EC point operations | No | No |
| [BoundedCounter](examples/ts/property-initializers/) | Property initializers with defaults | Yes | Yes |
| [P2Blake3PKH](examples/ts/p2blake3pkh/) | BLAKE3-based pay-to-hash | No | No |
| [TicTacToe](examples/ts/tic-tac-toe/) | Stateful game logic | Yes | Yes |
| [Blake3Test](examples/ts/blake3/) | BLAKE3 compression/hash built-ins | No | No |
| [Sha256CompressTest](examples/ts/sha256-compress/) | SHA-256 compression builtin | No | No |
| [Sha256FinalizeTest](examples/ts/sha256-finalize/) | SHA-256 finalize builtin | No | No |
| [OrdinalNFT](examples/ts/ordinal-nft/) | 1sat ordinal NFT inscription | No | No |
| [BSV20Token](examples/ts/bsv20-token/) | BSV-20 fungible token inscription | No | No |
| [BSV21Token](examples/ts/bsv21-token/) | BSV-21 fungible token inscription | No | No |

The original 24 cross-format examples are available in `ts/`, `go/`, `rust/`, `python/`, and `zig/`; R1K1Wallet is available in all 9 formats (TypeScript, Go, Rust, Ruby, Python, Zig, Java, Solidity, Move). 72 contracts are available in all 9 formats. FunctionPatterns, PostQuantumWallet, SPHINCSWallet, SchnorrZKP, and ConvergenceProof are available in TypeScript, Go, Rust, Ruby, and Python. The full example set is also mirrored in `sol/` and `move/` (73 contracts each).
```
examples/
  ts/p2pkh/          P2PKH.runar.ts + P2PKH.test.ts
  zig/p2pkh/         P2PKH.runar.zig + P2PKH_test.zig
  go/p2pkh/          P2PKH.runar.go + P2PKH_test.go
  rust/p2pkh/        P2PKH.runar.rs + P2PKH_test.rs
  ruby/p2pkh/        P2PKH.runar.rb + p2pkh_spec.rb
  python/p2pkh/      P2PKH.runar.py + test_p2pkh.py
  sol/p2pkh/         P2PKH.runar.sol + P2PKH.test.ts
  move/p2pkh/        P2PKH.runar.move + P2PKH.test.ts
```

The Zig example tree is backed by `packages/runar-zig` and a shared runner at `examples/zig/examples_test.zig`.

---

## Documentation

| Guide | Description |
|-------|-------------|
| [Getting Started](docs/getting-started.md) | Installation, first contract, compile, test, deploy |
| [Language Reference](docs/language-reference.md) | Types, operators, built-in functions |
| [Chronicle Opcode Policy](docs/chronicle-opcode-policy.md) | Which node policy compiled contracts require, and what stale tooling does with them |
| [Contract Patterns](docs/contract-patterns.md) | P2PKH, escrow, tokens, auctions, covenants |
| [1sat Ordinals & Tokens](docs/ordinals-guide.md) | NFT inscriptions, BSV-20/BSV-21 fungible tokens |
| [Integration Guide](docs/integration-guide.md) | Full lifecycle: local dev, deploy, interact on-chain |
| [Testing Guide](docs/testing-guide.md) | TestContract, VM, fuzzer, cross-compiler testing |
| [SDK READMEs](#sdks--deployment) | Per-language deployment SDK reference (TS, Go, Rust, Python, Java, Ruby, Zig) |

---

## Architecture

### Compilation Pipeline

The compiler is structured as six numbered nanopass transforms plus a fixed-array expansion step (3b). Each pass does one thing, transforms one IR into the next, and is small enough to audit in a single sitting.

| Pass | Name | Input | Output |
|------|------|-------|--------|
| 1 | **Parse** | Source (any format) | Rúnar AST |
| 2 | **Validate** | Rúnar AST | Validated AST |
| 3 | **Type-check** | Validated AST | Typed AST |
| 3b | **Expand fixed arrays** | Typed AST | AST with scalar properties |
| 4 | **ANF Lower** | Typed AST | ANF IR |
| 5 | **Stack Lower** | ANF IR | Stack IR |
| 6 | **Emit** | Stack IR | Bitcoin Script |

The constant folding optimizer (+ dead binding elimination) is available between passes 4 and 5; it is enabled by default at the user-facing TS API and CI enforces cross-tier parity in BOTH fold-on and fold-off modes (`conformance/fold-on-allowlist.json` is the registry for any fixture×format pairs allowlisted under fold-on with a documented reason; it is currently empty — no exemptions). The peephole optimizer runs between passes 5 and 6 (always enabled).

### Multi-Compiler Strategy

Rúnar defines a **canonical IR conformance boundary** at the ANF level. The seven reference compilers (TypeScript, Go, Rust, Python, Zig, Ruby, Java) each accept all nine source formats (`.runar.{ts,sol,move,go,rs,py,zig,rb,java}`) and target two layers of conformance:

- **Frontend parity (mandatory for every tier).** Every fixture must parse cleanly through every compiler in every one of the nine source formats. There are no per-tier carve-outs at the parser layer. Enforced in CI by the `--parser-only` runner mode (`pnpm --filter runar-conformance test:parser-only` locally; CI step "Run all-tier parser-only coverage"): every available compiler runs `--parse-only` against every (fixture, format) pair, ignoring the per-fixture `compilers` allowlist (which only scopes ANF-IR / hex parity).
- **ANF-IR + hex parity (scoped per fixture).** Fixtures without a `compilers` allowlist in `source.json` must produce byte-identical canonical ANF IR (pass 4) + Bitcoin Script hex across all seven tiers. Stack IR itself is neither serialized nor compared (R-096). Fixtures that opt out — the five Go-only fixtures `babybear`, `babybear-ext4`, `bn254-pairing`, `merkle-proof`, and `state-covenant` — carry an explicit `compilers` array + `compilersJustification` rationale string.

The TypeScript compiler is the reference implementation; Go, Rust, Python, Zig, Ruby, and Java are full peers. The conformance suite in `conformance/` contains 106 fixtures spanning P2PKH, stateful counters, escrow, oracle covenants, WOTS+/SLH-DSA, SHA-256, BLAKE3, EC, NIST P-256/P-384, BabyBear / Merkle primitives. The cross-tier audit (`conformance/runner/__tests__/allowlist-audit.test.ts`) gates the allowlist set so opt-outs don't grow silently.

### Contract Model

- `SmartContract` — stateless, all properties `readonly`
- `StatefulSmartContract` — mutable state carried across transactions via OP_PUSH_TX
- `this.addOutput(satoshis, ...values)` — multi-output intrinsic for token splitting/merging
- Only Rúnar built-in functions are allowed — the compiler rejects arbitrary function calls

### Language Subset

Only a strict subset of each language is valid Rúnar. The compiler enforces this at parse, validate, and typecheck time:

**Allowed:** Class/struct declarations, readonly/mutable properties, public/private methods, const/let variables, if/else, bounded for loops, arithmetic/comparison/logical/bitwise operators, ternary expressions, Rúnar built-in function calls.

**Disallowed:** Unbounded loops, recursion, async/await, closures, exceptions, dynamic arrays, arbitrary function calls (`Math.floor`, `console.log`, etc.).

---

## Project Structure

```
packages/
  runar-lang/          # Language types and builtins (developer imports)
  runar-compiler/      # TypeScript compiler (nanopass pipeline)
  runar-ir-schema/     # Shared IR type definitions and JSON schemas
  runar-testing/       # TestContract API, Script VM, interpreter, fuzzer
  runar-sdk/           # Deployment SDK (providers, signers)
  runar-cli/           # CLI tool
  runar-go/            # Go package: types, mock crypto, real hashes, CompileCheck(), deployment SDK
  runar-rb/            # Ruby gem: types, DSL, mock crypto, real hashes, EC operations, deployment SDK
  runar-rs/            # Rust crate: prelude types, mock crypto, real hashes, compile_check(), deployment SDK
  runar-rs-macros/     # Rust proc-macros (#[runar::contract], #[runar::stateful_contract])
  runar-py/            # Python package: types, mock crypto, real hashes, deployment SDK
  runar-zig/           # Zig package: native testing/runtime helpers and compile checks
compilers/
  go/                 # Go compiler (tree-sitter + native Go frontend)
  rust/               # Rust compiler (SWC + native Rust frontend)
  python/             # Python compiler (native Python frontend)
  zig/                # Zig compiler (native Zig + TypeScript frontends)
conformance/          # Cross-compiler conformance test suite
examples/
  ts/                 # TypeScript contracts + tests
  go/                 # Go contracts + tests
  rust/               # Rust contracts + tests
  ruby/               # Ruby contracts + tests
  python/             # Python contracts + tests
  sol/                # Solidity-like contracts + tests
  move/               # Move-style contracts + tests
  zig/                # Zig contracts + adjacent Zig tests
  sdk-usage/          # SDK usage reference docs (not runnable)
  end2end-example/    # End-to-end example (ts, go, rust, sol, move, webapp, webapp-blackjack)
spec/                 # Language specification
docs/                 # Documentation + format guides
```

---

## Development

### Prerequisites

- **Node.js** >= 22.12, **pnpm** 9.15+
- **Go** 1.26+ (for Go compiler and Go contract tests)
- **Rust** 1.75+ (for Rust compiler and Rust contract tests)
- **Ruby** 3.0+ (for the Ruby compiler and Ruby contract tests)
- **Python** 3.10+ (for the Python compiler and Python contract tests)
- **Zig** 0.16 (for the Zig compiler and Zig contract tests)
- **Java** 17+ (for the Java compiler and Java contract tests; the Gradle
  wrapper is pinned at 8.5 and downloads itself on first run)

### Build & Test

```bash
git clone https://github.com/icellan/runar.git && cd runar
pnpm install && pnpm build
cd conformance && npm ci && cd ..   # second npm root — see below
```

#### `pnpm build` may report FULL TURBO and replay another worktree's log

turbo's cache is shared across every checkout and worktree on the machine, so a
build here can be served from a compile that happened somewhere else, and the
replayed log lines cite that other path. It looks like your tree was not built.

It was. The cache key is content-addressed — measured, not assumed (R-227):

```
first run                    0 cached, 1 total
repeat                       1 cached, 1 total   (FULL TURBO)
append one comment line      0 cached, 1 total   <- a MISS
revert that line             1 cached, 1 total   <- a HIT again
```

A hit means the inputs are byte-identical to the inputs that produced those
outputs, whichever worktree ran the compile, so the artifacts are this commit's.

When you need to SEE it compile — a release build, or a review where the build
log is the evidence:

```bash
turbo run build --force        # ignore the cache, compile every package here
```

`conformance/` is **not** a pnpm workspace member. It has its own
`package.json` and `package-lock.json` (`tsx`, `typescript`, `fast-check`), so
`pnpm install` does not install it and every conformance script fails to resolve
`tsx` until you run `npm ci` there. CI does the same thing in three jobs. The
non-TS tiers additionally need their own toolchains built (`cd compilers/go &&
go build -o runar-go .`, `cargo build --release`, `zig build`, `./gradlew build`) before the
cross-tier runner can find them. The Python suites also need the dev extra,
which brings `bsv-sdk`: `pip install -e 'packages/runar-py[dev]'`.

Three layered local-test entry points — pick the one matching your loop:

| Command | Scope | Use when |
|---|---|---|
| `pnpm test` | TS unit suites only (workspace `turbo run test`). ~30 s. | Iterating on a single TS package. |
| `pnpm test:all` | `test` + `test:root` + `conformance:all` + `examples:all` + `e2e:all` + `wallet-client:all`. Needs two local services: the mock wallet (`integration/mock-wallet/mock-wallet.sh start`, then `export RUNAR_WALLET_ENDPOINT=http://127.0.0.1:18480`; the Rust wallet test fails without it) and a regtest node (`pnpm integration:svnode:start`; `wallet-client:ruby` aborts without it). Does not run the integration suites. ~10–20 min. | Pre-PR sanity. Every cross-tier check the project owns short of the integration suites. |
| `pnpm test:ci` | `test:all` + `integration:all` + `test:ci-local` (the 45 `ci-local:*` steps: per-tier compiler/SDK suites, native builds, conformance vitest directories, drift checks). Requires `pnpm integration:svnode:start` first. ~45–60 min for the `test:ci-local` chain alone. | Mirrors CI except the merge-base lint gates, the network-setup step (`bundle install`) and the cross-target Zig build. `tests/n283-test-ci-mirrors-ci-contract.test.ts` pins that remaining gap. Passing here does not guarantee CI passes; that test is where the counted difference lives. |

Per-tier escape hatches (run an individual compiler / SDK / examples suite):

```bash
# TypeScript (packages + all format examples)
npx vitest run

# Go compiler + Go contract tests
cd compilers/go && go test ./...
cd examples/go && go test ./...

# Rust compiler + Rust contract tests
cd compilers/rust && cargo test
cd examples/rust && cargo test

# Ruby contract tests
cd examples/ruby && bundle exec rspec

# Python package + Python contract tests
cd packages/runar-py && python3 -m pytest
cd examples/python && PYTHONPATH=../../packages/runar-py python3 -m pytest
```

> **On test skips.** The full corpus has a small number of legitimate skips
> (slow WOTS+/SLH-DSA/Groth16 scripts gated by `-short`, BRC-100 wallet
> round-trips gated by `RUNAR_WALLET_ENDPOINT`, regtest integration suite
> gated by `-Drunar.integration=true` / `-tags=integration`, cross-compiler
> suites gated on installed toolchains). Every skip is inventoried with its
> rationale in [`docs/test-skips.md`](docs/test-skips.md). The audit deliberately
> contains zero "Stale" or "Gap" skips — any new skip should fall into one
> bucket and join that document.

---

## Academic Foundations

| Technique | Reference | Used In |
|-----------|-----------|---------|
| Nanopass compilation | Sarkar, Waddell & Dybvig (ICFP 2004) | 6-pass pipeline architecture |
| Administrative Normal Form | Flanagan, Sabry, Duba & Felleisen (PLDI 1993) | IR between typed AST and stack machine |
| Affine types | Walker (2005), Move language (2019) | Compile-time resource safety |
| Definitional interpreter | Reynolds (1972), Amin & Rompf (POPL 2017) | Reference interpreter oracle |
| Differential testing | Yang, Chen, Eide & Regehr (PLDI 2011, CSmith) | Cross-compiler fuzzing |
| Stack scheduling | Koopman (1989) | ANF → Bitcoin Script stack mapping |

---

## License

MIT
