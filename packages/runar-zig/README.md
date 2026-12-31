# runar-zig

Native Zig SDK for the Rúnar TypeScript-to-Bitcoin Script compiler. Compile,
deploy, and call Rúnar smart contracts from Zig.

`packages/runar-zig` ships:

- the contract-author runtime (`SmartContract`, `StatefulSmartContract`,
  `assert`, mock crypto, real hashes, EC/secp256k1, Rabin/WOTS/SLH-DSA verifiers,
  Baby Bear field arithmetic);
- a deployment SDK with five Provider implementations (Mock, RPC,
  WhatsOnChain, GorillaPool, Wallet) and four Signer implementations (Local,
  Mock, External, Wallet);
- a `RunarContract` wrapper that handles deploy → call → state-chained call
  with two-pass OP_PUSH_TX preimage convergence;
- an ANF interpreter for off-chain state simulation and auto-state
  computation between calls;
- BRC-100 wallet integration (`WalletProvider`, `WalletSigner`,
  `MockWalletClient`);
- 1sat ordinals envelope construction plus BSV-20 / BSV-21 helpers;
- a typed-binding generator (`generateZig`);
- frontend wrappers (`compileCheckSource`, `compileCheckFile`).

It is the seventh tier of the Rúnar SDK alongside TypeScript, Go, Rust,
Python, Ruby, and Java. All seven SDKs produce byte-identical deployed
locking scripts for the same artifact and constructor arguments — see
Section 13b for the conformance proof.

---

## Table of contents

1. [Title and overview](#runar-zig)
2. [Table of contents](#table-of-contents)
3. [Installation](#3-installation)
4. [Quick start](#4-quick-start)
5. [Core concepts](#5-core-concepts)
6. [Writing a contract](#6-writing-a-contract)
7. [Compiling](#7-compiling)
8. [Deploying contracts](#8-deploying-contracts)
9. [Calling contract methods](#9-calling-contract-methods)
   - [9a. Single-signer call](#9a-single-signer-call)
   - [9b. Multi-signer prepareCall / finalizeCall](#9b-multi-signer-preparecall--finalizecall)
   - [9c. BRC-100 wallet signing](#9c-brc-100-wallet-signing)
10. [Stateful contracts](#10-stateful-contracts)
11. [UTXO and fee management](#11-utxo-and-fee-management)
12. [Typed contract bindings](#12-typed-contract-bindings)
13. [Testing](#13-testing)
    - [13a. Off-chain testing](#13a-off-chain-testing)
    - [13b. Integration testing](#13b-integration-testing)
14. [Provider configuration](#14-provider-configuration)
15. [Full API reference](#15-full-api-reference)
16. [Error handling](#16-error-handling)
17. [Troubleshooting / FAQ](#17-troubleshooting--faq)
18. [Versioning and stability](#18-versioning-and-stability)
19. [Links](#19-links)

---

## 3. Installation

`runar-zig` is used from a checkout of the Rúnar repository: Zig has no central
registry, the repository root is not a Zig package, and the compile check builds
the compiler from `compilers/zig`. Clone it next to your project:

```bash
git clone https://github.com/icellan/runar ../runar
```

Then add a path dependency to your project's `build.zig.zon`:

```zig
.{
    .name = .my_app,
    .version = "0.1.0",
    .fingerprint = 0x1234567890abcdef,
    .dependencies = .{
        .runar_zig = .{ .path = "../runar/packages/runar-zig" },
    },
    .paths = .{
        "build.zig",
        "build.zig.zon",
        "src",
    },
}
```

Wire the module into `build.zig`:

```zig
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const runar_dep = b.dependency("runar_zig", .{
        .target = target,
        .optimize = optimize,
    });
    const runar_module = runar_dep.module("runar");

    const exe = b.addExecutable(.{
        .name = "my-app",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    exe.root_module.addImport("runar", runar_module);
    b.installArtifact(exe);

    const tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main_test.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    tests.root_module.addImport("runar", runar_module);
    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run tests");
    test_step.dependOn(&run_tests.step);
}
```

The package depends on
[bsvz](https://github.com/b-open-io/bsvz) for ECDSA, BIP-143 sighash, address
encoding, and transaction parsing. `bsvz` is declared as a transitive
dependency of `runar-zig` and is fetched automatically.

Zig version: 0.16 or newer is required.

After installation, contract sources import the SDK as:

```zig
const runar = @import("runar");
```

---

## 4. Quick start

The `Counter` contract — stateful, single `bigint` field, two methods
(`increment`, `decrement`) — is the canonical first-flight example.

`src/Counter.runar.zig`:

```zig
const runar = @import("runar");

pub const Counter = struct {
    pub const Contract = runar.StatefulSmartContract;

    count: i64 = 0,

    pub fn init(count: i64) Counter {
        return .{ .count = count };
    }

    pub fn increment(self: *Counter) void {
        self.count += 1;
    }

    pub fn decrement(self: *Counter) void {
        runar.assert(self.count > 0);
        self.count -= 1;
    }
};
```

Deploy it and call `increment` against a mock provider. The compiled
artifact JSON would normally come from your build; for the Quick Start
load it from disk.

```zig
const std = @import("std");
const runar = @import("runar");

pub fn main() !void {
    var gpa: std.heap.GeneralPurposeAllocator(.{}) = .{};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    const artifact_json = try std.fs.cwd().readFileAlloc(
        allocator,
        "build/Counter.runar.json",
        16 * 1024 * 1024,
    );
    defer allocator.free(artifact_json);

    var artifact = try runar.RunarArtifact.fromJson(allocator, artifact_json);
    defer artifact.deinit();

    var contract = try runar.RunarContract.init(
        allocator,
        &artifact,
        &[_]runar.StateValue{.{ .int = 0 }},
    );
    defer contract.deinit();

    var mock_provider = runar.MockProvider.init(allocator, "testnet");
    defer mock_provider.deinit();

    try mock_provider.addUtxo("anyaddress", .{
        .txid = "11" ** 32,
        .output_index = 0,
        .satoshis = 100_000,
        .script = "76a914" ++ "00" ** 20 ++ "88ac",
    });

    var signer = runar.MockSigner.init(null, "anyaddress");

    const deploy_txid = try contract.deploy(
        mock_provider.provider(),
        signer.signer(),
        .{ .satoshis = 5000 },
    );
    defer allocator.free(deploy_txid);
    std.log.info("deployed: {s}", .{deploy_txid});

    const call_txid = try contract.call(
        "increment",
        &.{},
        mock_provider.provider(),
        signer.signer(),
        null,
    );
    defer allocator.free(call_txid);
    std.log.info("incremented: {s} (count={d})", .{ call_txid, contract.state[0].int });
}
```

Replace `MockProvider`/`MockSigner` with `RPCProvider`+`LocalSigner`,
`WhatsOnChainProvider`+`LocalSigner`, or `WhatsOnChainProvider`/`RPCProvider`/
`GorillaPoolProvider`+`WalletSigner` to talk to a real network
(`WalletProvider` cannot broadcast — see Section 9c). The `RunarContract`
API is identical across providers and signers because both are
vtable-based interfaces.

The Counter source lives at
[examples/zig/stateful-counter/Counter.runar.zig](../../examples/zig/stateful-counter/Counter.runar.zig);
the integration test that flows through `Increment`, chained
increment, decrement, wrong-state rejection, and underflow rejection
lives at
[integration/zig/src/counter_test.zig](../../integration/zig/src/counter_test.zig).

---

## 5. Core concepts

The SDK has nine top-level concepts. Every concept is named here once and
referenced by that name throughout the rest of this README.

| Concept | Zig type | Source |
|---------|----------|--------|
| **Artifact** | `RunarArtifact` | [src/sdk_types.zig](src/sdk_types.zig) |
| **Contract** | `RunarContract` | [src/sdk_contract.zig](src/sdk_contract.zig) |
| **Provider** | `Provider` (vtable) | [src/sdk_provider.zig](src/sdk_provider.zig) |
| **Signer** | `Signer` (vtable) | [src/sdk_signer.zig](src/sdk_signer.zig) |
| **WalletClient** | `WalletClient` (vtable) | [src/sdk_wallet.zig](src/sdk_wallet.zig) |
| **HttpTransport** | per-provider struct | [src/sdk_http_client.zig](src/sdk_http_client.zig) |
| **Call / DeployOptions / CallOptions** | structs | [src/sdk_types.zig](src/sdk_types.zig) |
| **State** | `[]StateValue`, encoded after `OP_RETURN` | [src/sdk_state.zig](src/sdk_state.zig) |
| **UTXO** | `UTXO` | [src/sdk_types.zig](src/sdk_types.zig) |

**Artifact.** The compiled output of the Rúnar compiler: a script
template (with `OP_0` placeholders for constructor args), an ABI, a state
schema, constructor / code-separator slot tables, and the ANF IR. Loaded
from JSON via `RunarArtifact.fromJson`. Immutable. Owns its allocations
and is freed via `artifact.deinit()`.

**Contract.** A `RunarContract` wraps an `*RunarArtifact` plus the
constructor arguments and tracks current `state` (for stateful contracts)
and `current_utxo` across deploy → call → call. It knows how to build
its own locking script, sign Sig parameters, run the OP_PUSH_TX two-pass
convergence for stateful continuations, and broadcast.

**Provider.** A `Provider` is the read/write blockchain interface
(vtable struct). Implementations: `MockProvider`, `RPCProvider`,
`WhatsOnChainProvider`, `GorillaPoolProvider`, `WalletProvider`. Custom
providers implement the seven-method `Provider.VTable`.

**Signer.** A `Signer` is the key-management interface (vtable struct).
Implementations: `LocalSigner` (raw key in memory), `MockSigner`
(deterministic placeholder), `ExternalSigner` (callback-driven),
`WalletSigner` (delegates to a BRC-100 wallet). Custom signers implement
the three-method `Signer.VTable`.

**WalletClient.** A BRC-100 wallet client (vtable struct). Backs both
`WalletProvider` (for UTXO lookup — its `broadcast` always refuses; see
Section 9c) and `WalletSigner` (for key derivation and signing).
`MockWalletClient` is shipped for tests.

**HttpTransport.** The HTTP-using providers (`WhatsOnChainProvider`,
`GorillaPoolProvider`, `RPCProvider`) each declare an `HttpTransport`
struct in their own module. `CurlHttpTransport` (curl subprocess) and
`StdHttpTransport` (`std.http.Client`) ship in
[src/sdk_http_client.zig](src/sdk_http_client.zig); both expose
`wocTransport()`, `gorillaTransport()`, and `rpcTransport()` adapters.

**DeployOptions / CallOptions.** Plain structs passed by value. Both
allow optional `change_address`. `CallOptions` additionally allows
`new_state` (override the auto-computed continuation) and `data_outputs`
(override `addDataOutput` resolution).

**State.** The contract's mutable, Bitcoin-Script-encoded payload after
the locking script's last `OP_RETURN` opcode. Encoded as Script number
push-data via `serializeState`; decoded via `deserializeState` /
`extractStateFromScript`. Held on the `RunarContract` as
`state: []StateValue`.

**UTXO.** `{ txid, output_index, satoshis, script }`. The
`current_utxo` field on a `RunarContract` tracks the single output that
holds the contract on-chain.

**Allocator-passing convention.** The SDK is allocator-explicit
throughout. Every function that returns owned memory takes an
`allocator: std.mem.Allocator` parameter. Caller owns returned slices
and is responsible for `allocator.free(...)` (or calling the type's
`deinit(...)` method when one exists). The convention matches `std`:
errors propagate via `try`, cleanup runs via `defer`. `RunarContract`,
`RunarArtifact`, `MockProvider`, and similar long-lived objects each
own their own allocator and expose `deinit(self: *Self)`.

**Vtable polymorphism.** `Provider`, `Signer`, `WalletClient`, and
`HttpTransport` are vtable structs (`{ ptr: *anyopaque, vtable: *const
VTable }`). Each concrete implementation exposes a method like
`provider()` / `signer()` / `walletClient()` that constructs the vtable
struct pointing back at itself. Section 14 shows how to implement a
custom Provider end to end.

---

## 6. Writing a contract

Contracts live in `*.runar.zig` files and import the SDK module as
`runar`. Two base classes:

| Base class | When to use | Compiler behaviour |
|------------|-------------|--------------------|
| `runar.SmartContract` | Stateless, all properties `readonly`. Developer writes full unlock logic. | No automatic preimage check, no continuation. |
| `runar.StatefulSmartContract` | Mutable state, methods produce a continuation UTXO. | Compiler injects `checkPreimage` at method entry and a state-output continuation at exit. |

The base class is selected via `pub const Contract = ...`:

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

A stateful counter:

```zig
const runar = @import("runar");

pub const Counter = struct {
    pub const Contract = runar.StatefulSmartContract;

    count: i64 = 0,

    pub fn init(count: i64) Counter {
        return .{ .count = count };
    }

    pub fn increment(self: *Counter) void {
        self.count += 1;
    }

    pub fn decrement(self: *Counter) void {
        runar.assert(self.count > 0);
        self.count -= 1;
    }
};
```

Rules enforced by the validator:

- One contract struct per `.runar.zig` file.
- `init` is the constructor. Every property must be assigned in `init`
  (either positionally or via a `= default` initializer at declaration).
- `pub` methods are spending entry points. Non-`pub` methods are inlined
  helpers.
- Only Rúnar built-ins, methods on `self`, and operations on Rúnar types
  are allowed inside method bodies. Calls like `std.debug.print` or
  `@import("std")` are rejected by the typecheck pass.
- `runar.assert(expr)` is the failure mechanism — a script is invalid if
  any `assert` is false.

Type aliases provided in `src/base.zig` and re-exported from
`src/root.zig`:

| Zig name | Underlying type | Meaning |
|----------|-----------------|---------|
| `Int`, `Bigint` | `i64` | Script integer |
| `PubKey`, `Sig`, `Addr`, `ByteString` | `[]const u8` | Length-prefix-free byte string |
| `Sha256`, `Sha256Digest`, `Ripemd160` | `[]const u8` | Hash digests |
| `SigHashPreimage` | `[]const u8` | BIP-143 preimage |
| `RabinSig`, `RabinPubKey` | `[]const u8` | Rabin signature material |
| `Point` | `[]const u8` (64 bytes) | secp256k1 point (`x \|\| y`) |
| `Readonly(T)` | `T` (alias) | Marks readonly stateful properties |

Built-ins are documented in Section 15; see the `runar.<fn>` re-exports.

---

## 7. Compiling

The compiler is invoked from the `runar-compiler` package (TypeScript) or
the standalone Zig compiler (`compilers/zig/`). The Zig SDK ships only
the **frontend wrapper** that runs parse → validate → typecheck →
expand fixed arrays → ANF lowering and
returns whether the contract is acceptable Rúnar. It does not produce
hex script — for that, run the Rúnar CLI or one of the language compilers
and load the resulting JSON via `RunarArtifact.fromJson`.

The wrapper needs the compiler frontend in `compilers/zig/`, which is not
part of the fetched package. `compileCheckSource` and `compileCheckFile`
therefore only build inside a checkout of the runar repository; from a
`zig fetch` copy, calling either is a compile error that says so. The rest
of the SDK builds from a fetched copy.

Two helpers are exported:

```zig
pub fn compileCheckSource(
    allocator: std.mem.Allocator,
    source: []const u8,
    file_name: []const u8,
) !CompileCheckResult;

pub fn compileCheckFile(
    allocator: std.mem.Allocator,
    io: std.Io,
    file_path: []const u8,
) !CompileCheckResult;
```

`compileCheckFile` reads the file through the `std.Io` you pass — an
application's `init.io` (from `pub fn main(init: std.process.Init)`), or
`std.testing.io` inside a test. There is no ambient default: `std.testing.io`
does not exist outside a test binary.

`CompileCheckResult` is

```zig
pub const CompileCheckResult = struct {
    stage: ?CompileCheckStage, // null when ok
    messages: []const []const u8,

    pub fn ok(self: CompileCheckResult) bool;
    pub fn deinit(self: CompileCheckResult, allocator: std.mem.Allocator) void;
};

pub const CompileCheckStage = enum { parse, validate, typecheck, lower };
```

Typical use inside a unit test:

```zig
test "Counter compiles" {
    const src = @embedFile("Counter.runar.zig");
    const result = try runar.compileCheckSource(
        std.testing.allocator,
        src,
        "Counter.runar.zig",
    );
    defer result.deinit(std.testing.allocator);
    try std.testing.expect(result.ok());
}
```

To produce a deployable artifact, run the TypeScript compiler against
the same source:

```bash
npx runar compile examples/zig/stateful-counter/Counter.runar.zig --out build/Counter.runar.json
```

Then load it from Zig with `RunarArtifact.fromJson`. The seven-compiler
conformance suite (see Section 13b) guarantees the resulting hex matches
what any of the seven compilers would produce.

---

## 8. Deploying contracts

`RunarContract.deploy` is the one-shot deployment path:

```zig
pub fn deploy(
    self: *RunarContract,
    provider: ?Provider,
    signer: ?Signer,
    options: DeployOptions,
) ![]u8;
```

The error set is inferred: it contains the [`ContractError`](#16-error-handling)
members plus whatever the provider, signer and builders return.

`DeployOptions`:

```zig
pub const DeployOptions = struct {
    satoshis: i64,             // amount locked into the contract output
    change_address: ?[]const u8 = null, // defaults to the signer's address; required with funding_signer
    funding_signer: ?Signer = null,     // another signer whose coins pay for the deploy; needs change_address
    acknowledge_unsound: []const []const u8 = &.{}, // builtins the caller accepts although the compiler does not claim them sound; must name each one when the artifact declares unsound_primitives, ignored otherwise
};
```

The call returns the broadcast txid (caller owns). It also stores
`current_utxo` on the contract so subsequent calls know where the output
lives.

What `deploy` does end to end:

1. Resolves the provider/signer (uses arguments, falls back to values
   stashed by `connect()`).
2. Builds the locking script: substitutes constructor-arg slots and
   code-separator-index slots in the artifact's template; appends
   `OP_RETURN <state-bytes>` for stateful contracts; splices in the
   inscription envelope when one is attached.
3. Fetches the signer's funding UTXOs from the provider.
4. Selects funding UTXOs largest-first via
   [`selectUtxos`](src/sdk_deploy.zig).
5. Builds an unsigned tx via
   [`buildDeployTransaction`](src/sdk_deploy.zig) with one
   contract-bearing output and an optional change output.
6. Signs each P2PKH input (BIP-143 sighash + ECDSA via the signer).
7. Broadcasts via `provider.broadcast`.

```zig
var artifact = try runar.RunarArtifact.fromJson(allocator, artifact_json);
defer artifact.deinit();

var contract = try runar.RunarContract.init(
    allocator,
    &artifact,
    &[_]runar.StateValue{.{ .int = 0 }},
);
defer contract.deinit();

var rpc = runar.RPCProvider.initRegtest(
    allocator,
    "http://localhost:18332",
    "user",
    "pass",
);
defer rpc.deinit();
var transport = try runar.CurlHttpTransport.init(allocator);
defer transport.deinit();
rpc.setTransport(transport.rpcTransport());

var signer = try runar.LocalSigner.fromHex(
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
);

const deploy_txid = try contract.deploy(
    rpc.provider(),
    signer.signer(),
    .{ .satoshis = 5000 },
);
defer allocator.free(deploy_txid);
```

Optional pattern: pre-bind provider/signer with `contract.connect(p, s)`
and pass `null` to `deploy` / `call`.

---

## 9. Calling contract methods

### 9a. Single-signer call

```zig
pub fn call(
    self: *RunarContract,
    method_name: []const u8,
    args: []const StateValue,
    provider: ?Provider,
    signer: ?Signer,
    options: ?CallOptions,
) ![]u8;
```

`CallOptions` (every field is optional; see
[src/sdk_types.zig](src/sdk_types.zig) for the full field comments):

```zig
pub const CallOptions = struct {
    satoshis: i64 = 0,                        // override continuation amount
    change_address: ?[]const u8 = null,
    change_pub_key: ?[]const u8 = null,       // key (hex) whose hash160 is the covenant's _changePKH; defaults to the signer's key
    new_state: ?[]const StateValue = null,    // state of the continuation; see 9b for the interpreter
    outputs: ?[]const OutputSpec = null,      // several continuation outputs { satoshis, state }; wins over new_state
    data_outputs: ?[]const ContractOutput = null, // skip addDataOutput resolution
    terminal_outputs: ?[]const ContractOutput = null, // methods that fully spend the contract UTXO: exactly these outputs, no continuation, no change
    funding_utxos: ?[]const UTXO = null,      // extra P2PKH funding inputs for terminal calls
    fee_utxo: ?UTXO = null,                   // one P2PKH input consumed entirely as fee on a terminal call
    allow_high_fee: bool = false,             // allow a terminal_outputs call to pay a fee far above the estimate
    additional_contract_inputs: ?[]const UTXO = null, // more contract UTXOs spent in the same call (e.g. merge)
    additional_contract_input_args: ?[]const []const StateValue = null, // per-input arg overrides for the above
    locktime: ?u32 = null,                    // nLockTime of the call tx; non-zero also defaults sequence to 0xfffffffe
    sequence: ?u32 = null,                    // nSequence written on every input
    funding_signer: ?Signer = null,           // another signer whose coins pay for the call; needs change_address
    max_funding_inputs: ?usize = null,        // cap on funding inputs added to a non-terminal call
};
```

To pay with another key's coins, set `funding_signer`. The SDK looks up the funding coins at that signer's address and signs those inputs with it. You must then also set `change_address`: the SDK fails without it, because the change would otherwise go to an address nobody named. A stateful method pays its change to the same address, so `change_pub_key` is not needed. A call with `terminal_outputs` has no change output and needs no `change_address`. The error is `error.FundingSignerNeedsChangeAddress`.

A call with `terminal_outputs` has no change output, so all input value above the outputs is miner fee. The SDK fails when that fee is above 50,000 sats and above 10 times the estimate for the transaction's size (at the provider's fee rate, or at 100 sat/KB if that is higher). Add an output for the surplus, use smaller coins, or set `allow_high_fee` to pay the fee on purpose. The error is `error.TerminalFeeTooHigh`; the numbers are in `sdk_errors.last_terminal_fee_error`.

`args` is a slice of `StateValue` — the user-visible parameters in the
order declared on the public method. Auto-injected stateful parameters
(`SigHashPreimage`, `_changePKH`, `_changeAmount`, `_newAmount`) are
filled by the SDK and must NOT be passed by the caller.

`StateValue` is a tagged union:

```zig
pub const StateValue = union(enum) {
    int: i64,
    big_int: []const u8,    // decimal string for values outside i64
    boolean: bool,
    bytes: []const u8,      // hex-encoded
    array_value: []const StateValue,
};
```

Sig and PubKey arguments are auto-resolved when passed as
`.{ .int = 0 }`: Sig becomes a 72-byte zero placeholder during the
preimage convergence and is replaced with a real ECDSA signature in the
final pass; PubKey is filled from `signer.getPublicKey`.

```zig
const txid = try contract.call(
    "increment",
    &.{}, // no user-visible parameters on increment()
    provider,
    signer,
    null,
);
defer allocator.free(txid);
```

For a method that takes a `bigint` argument:

```zig
const txid = try contract.call(
    "deposit",
    &.{ .{ .int = 1500 } },
    provider,
    signer,
    null,
);
```

For a method that takes a `Sig`-typed parameter (one element of the
contract API), pass `.{ .int = 0 }` as the placeholder; the SDK fills the
real signature in pass two of the convergence loop.

What `call` does for a **stateful** contract:

1. Resolves args, computes the new state (via the embedded ANF
   interpreter unless `options.new_state` is supplied), and figures out
   any `addDataOutput` continuations.
2. Builds the new locking script (`getLockingScript`) for the
   continuation output.
3. First pass: builds the call transaction with placeholder unlocking
   script (72 zero bytes for the OP_PUSH_TX sig, 181 zero bytes for the
   preimage) and runs `computeOpPushTx` to get the real BIP-143 preimage
   and OP_PUSH_TX signature.
4. Re-signs the funding inputs.
5. Second pass: re-runs `computeOpPushTx` against the resigned tx
   (preimage size depends on tx size) and rebuilds the unlocking script.
6. Signs the contract's own Sig parameters (if any) against the now-final
   transaction.
7. Splices the final unlocking script in, re-signs the funding inputs
   one last time, broadcasts.
8. Updates `current_utxo` to the new continuation output so the next
   `call` chains naturally.

For a **stateless** contract, the call is simpler: build the unlocking
script, sign Sig params, broadcast. After the call `current_utxo`
becomes `null` because the script was spent without continuation.

### 9b. Multi-signer prepareCall / finalizeCall

`prepareCall` / `finalizeCall` is the two-step flow for hardware wallets and
multi-party signing: `prepareCall` builds the call transaction with 72-byte
zero-filled placeholders at every `Sig` argument, signs the P2PKH funding
inputs with the connected signer, and returns the BIP-143 sighash for each
`Sig` placeholder; the caller gets those signed elsewhere and hands the DER
signatures to `finalizeCall`, which splices them into the unlocking script and
broadcasts. Both live on `RunarContract` in
[src/sdk_contract.zig](src/sdk_contract.zig); `PreparedCall` is exported from
`root.zig`.

```zig
pub fn prepareCall(
    self: *RunarContract,
    method_name: []const u8,
    args: []const StateValue,
    provider: ?Provider,
    signer: ?Signer,
    options: ?CallOptions,
) !PreparedCall;

pub fn finalizeCall(
    self: *RunarContract,
    prepared: *PreparedCall,
    signatures: []const []const u8,
    provider: ?Provider,
) ![]u8;

pub fn finalizeCallWithLateArgs(
    self: *RunarContract,
    prepared: *PreparedCall,
    signatures: []const []const u8,
    late_args: []const LateArg,   // LateArg = struct { index: usize, hex: []const u8 }
    provider: ?Provider,
) ![]u8;
```

The fields a signing UI reads on `PreparedCall`:

| Field | Meaning |
|-------|---------|
| `tx_hex` | the transaction with placeholder signatures, for display or inspection |
| `sighashes` | one 32-byte BIP-143 digest per `Sig` placeholder, hex (64 characters) |
| `sig_indices` | for each entry of `sighashes`, the index of the matching `Sig` among the method's user-visible arguments |

The digest covers the part of the locking script the method checks the `Sig`
against, which the compiler records in the artifact's `scriptCodeParams`, so
digests differ when the `Sig` params cover different parts. A call is refused
before anything is built when every path through the method checks two SDK-signed
`Sig` params against different parts. When the part depends on which branch runs, the
compiler records nothing for the method, and the SDK behaves as it does for an
artifact without the field: a stateless method is signed over the whole script.

The remaining fields are opaque state `finalizeCall` consumes. Call
`prepared.deinit(allocator)` when done.

```zig
// Sig arguments are passed as .{ .int = 0 } placeholders, as in call().
var prepared = try contract.prepareCall(
    "spend",
    &.{ .{ .int = 0 } },
    provider,
    signer,
    null,
);
defer prepared.deinit(allocator);

// Hand prepared.sighashes[i] to the external signer. It returns a hex DER
// signature with the SIGHASH_ALL | FORKID byte (0x41) appended, the same
// format Signer.sign returns.
const sig = try device.signDigest(allocator, prepared.sighashes[0]);
defer allocator.free(sig);

const txid = try contract.finalizeCall(
    &prepared,
    &[_][]const u8{sig},
    provider,
);
defer allocator.free(txid);
```

`signatures` must hold exactly one entry per element of
`prepared.sig_indices`, in the same order; any other count fails with
`error.SignatureCountMismatch`, and an entry that is not hex with
`error.SignatureNotHex`. Each entry is strict DER (BIP66) followed by one
sighash byte, or an empty string for a check that must fail (the other arm of
`checkSig(a, A) || checkSig(b, B)`); anything else fails with
`error.SignatureNotStrictDer`. These errors come before the broadcast, and
`prepared` can be finalized again. `prepareCall` supports stateless contracts and
stateful contracts whose public methods take `Sig` parameters. BIP-143 leaves
the input scripts out of the sighash, so a real DER signature that is a byte or
two shorter than the placeholder does not invalidate the signature; the
transaction pays a marginally higher effective fee.

`options.new_state` sets the state of the continuation, in `call` and in
`prepareCall`. The SDK still runs the method in its interpreter to learn the
outputs and their amounts, so a method whose arithmetic leaves the `i64` range
returns `error.ScriptNumberError`. An artifact without `anf` is not
interpreted.

The prepared transaction carries one state continuation and the change.
`prepareCall` returns `error.PrepareCallExtraOutputsUnsupported` for a method
that emits data outputs, raw outputs or a second continuation, and for
`options.outputs` or `options.data_outputs`; use `call()` for those.
As in `call()`, `.{ .int = 0 }` for a `ByteString` argument named `allPrevouts`
is replaced by the outpoints of every input. On a stateless method it returns
`error.InvalidMethodArg`.

`finalizeCallWithLateArgs` additionally fills byte-string arguments whose value
is only known after signing (a WOTS+ signature over the sha256 of the ECDSA
signature, for example). Each was passed to `prepareCall` as a hex placeholder
of the same byte length, so the transaction size and fee do not change. A bad
late argument returns a `LateArg*` error and leaves `prepared` usable for a
corrected retry.

If the signing step can block inside `call()` instead, a custom `Signer`
(for example an `ExternalSigner` whose `sign_fn` prompts a device) is the
simpler route; it needs no second SDK call.

### 9c. BRC-100 wallet signing

When the SDK can't hold raw private keys (browser extensions, OS
keychains, hardware wallets exposing a BRC-100 surface), use
`WalletSigner` to delegate signing to the wallet. `WalletProvider` is
also backed by the same `WalletClient` and can look up the wallet's
tracked UTXOs, but — see the note after the example below — it cannot
broadcast, so an actual deploy/call pairs `WalletSigner` with a
broadcast-capable `Provider` instead.

```zig
pub const WalletClient = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        getPublicKey: *const fn (
            ctx: *anyopaque,
            allocator: std.mem.Allocator,
            protocol_id: ProtocolID,
            key_id: []const u8,
        ) WalletError![]u8,

        createSignature: *const fn (
            ctx: *anyopaque,
            allocator: std.mem.Allocator,
            hash: []const u8,
            protocol_id: ProtocolID,
            key_id: []const u8,
        ) WalletError![]u8,

        createAction: *const fn (
            ctx: *anyopaque,
            allocator: std.mem.Allocator,
            description: []const u8,
            outputs: []const WalletActionOutput,
        ) WalletError!WalletActionResult,

        listOutputs: *const fn (
            ctx: *anyopaque,
            allocator: std.mem.Allocator,
            basket: []const u8,
            tags: []const []const u8,
            limit: usize,
        ) WalletError![]WalletOutput,
    };
    // ... convenience methods (getPublicKey, createSignature, ...) that
    // forward through the vtable.
};
```

`MockWalletClient` is the reference implementation; production callers
implement the four-method vtable wrapping their wallet's transport.

```zig
var mock = runar.MockWalletClient.init(allocator);
defer mock.deinit();
try mock.addOutput(.{
    .outpoint = "aabb" ++ "00" ** 30 ++ ".0",
    .satoshis = 50_000,
    .locking_script = "76a914" ++ "00" ** 20 ++ "88ac",
    .spendable = true,
});

const wallet = mock.walletClient();

const protocol = runar.ProtocolID{ .level = 2, .name = "runar-counter" };
const key_id = "1";

var wallet_signer = runar.WalletSigner.init(allocator, wallet, protocol, key_id);
defer wallet_signer.deinit();

// WalletProvider's broadcast always refuses (see note below), so the
// provider half of the pair is a broadcast-capable one — here,
// WhatsOnChainProvider — while WalletSigner still does the signing.
var woc = runar.WhatsOnChainProvider.init(allocator, .testnet);
defer woc.deinit();
var http = try runar.CurlHttpTransport.init(allocator);
defer http.deinit();
woc.setTransport(http.wocTransport());
const prov = woc.provider();

const deploy_txid = try contract.deploy(prov, wallet_signer.signer(), .{
    .satoshis = 5000,
});
defer allocator.free(deploy_txid);

// Subsequent calls go through the same vtables — call() doesn't care
// where the keys live.
const inc_txid = try contract.call(
    "increment",
    &.{},
    prov,
    wallet_signer.signer(),
    null,
);
defer allocator.free(inc_txid);
```

**`WalletProvider` cannot broadcast.** It still implements `getUtxos`
against the wallet's tracked basket, and `setExpectedScript` still
scopes that lookup to a specific P2PKH template — but its `broadcast`
always refuses. BRC-100's `createAction` builds and submits a *new*
wallet-composed action from outputs the wallet itself picks; it has no
"relay this exact, already-signed transaction" primitive, so
`WalletProvider` cannot safely forward the bytes `contract.deploy()` /
`contract.call()` built. It fails closed (R100): it records

> raw broadcast unsupported by BRC-100; use an ARC/WhatsOnChain provider

and returns `error.BroadcastFailed`, which surfaces as
`error.DeployFailed` / `error.CallFailed` from `contract.deploy()` /
`contract.call()`. `deployWithWallet` is a thin convenience wrapper
around `WalletProvider` + `WalletSigner` + `contract.deploy()`, so it
inherits the same refusal: it clears the funding and R-062 gates and
then fails at the broadcast step every time. Use the pairing above
(`WalletSigner` with `WhatsOnChainProvider`, `RPCProvider`, or
`GorillaPoolProvider`) for an actual on-chain deploy/call.

A custom `WalletClient` implementation is wired exactly the same way as
a custom `Provider` (Section 14): write a struct, declare a `vtable`
constant pointing at impl functions, return a `WalletClient` from a
`walletClient()` method.

---

## 10. Stateful contracts

`StatefulSmartContract` is the base class that produces a continuation
UTXO. Two compiler-injected primitives drive the on-chain semantics:

- **`checkPreimage(preimage)`** at method entry — proves the spending
  transaction matches the BIP-143 preimage the contract was given.
- **OP_PUSH_TX** (private key k=1, public key = secp256k1 generator G)
  is the on-chain signature scheme used for `checkPreimage`. The SDK
  computes both halves: see
  [`opPushTxPubKeyHex`](src/sdk_oppushtx.zig) and
  [`computeOpPushTx`](src/sdk_oppushtx.zig).

The SDK `call` flow runs **two-pass OP_PUSH_TX convergence** for
stateful contracts. The size of the transaction influences the BIP-143
preimage; the preimage is part of the unlocking script; the unlocking
script's size influences the transaction size. Two passes are enough in
practice because the per-pass deltas are bounded by the small DER
signature width (70–72 bytes):

```
pass 1: build tx with placeholder sig + placeholder preimage
        → sign funding inputs
        → compute real preimage and OP_PUSH_TX sig
        → rebuild tx with real unlock (size may differ)
        → re-sign funding inputs
pass 2: recompute OP_PUSH_TX against the rebuilt tx
        → sign Sig parameters
        → splice final unlock in
        → re-sign funding inputs
        → broadcast
```

State serialization layout for the continuation output:

```
<code-template-with-substituted-args>
  [<inscription-envelope-if-any>]
6a                                            ; OP_RETURN
<encoded-state-field-0> <encoded-state-field-1> ...
```

Each state field is encoded as a Bitcoin Script number push (small
opcodes for `-1..16`, push-data for larger ints) or a hex-prefixed
push-data for byte fields. Encoding is implemented by
[`serializeState`](src/sdk_state.zig). Decoding is symmetric via
[`deserializeState`](src/sdk_state.zig) and
[`extractStateFromScript`](src/sdk_state.zig).

**ANF interpreter for auto-state.** The artifact carries the contract's
A-Normal Form IR (the `anf_json` field). On each `call()` the SDK runs
[`computeNewStateAndDataOutputs`](src/sdk_anf_interpreter.zig) over the
current state plus the user args to predict what the on-chain method
would assign. This is what makes `contract.call("increment", &.{}, ...)`
work without you having to pass the new value of `count` — the
interpreter figures out `count + 1` and writes it back into
`contract.state` after broadcast.

Override the interpreter when you need to test rejection paths:

```zig
const txid = try contract.call(
    "increment",
    &.{},
    provider,
    signer,
    &runar.CallOptions{
        .new_state = &.{ .{ .int = 99 } }, // wrong! script will reject
    },
);
```

The wrong-state and underflow rejection cases in
[integration/zig/src/counter_test.zig](../../integration/zig/src/counter_test.zig)
use exactly this pattern.

**Reconnecting to a deployed contract.**
[`RunarContract.fromUtxo`](src/sdk_contract.zig) reconstructs a contract
from an on-chain UTXO. It parses the locking script, separates the code
portion from the state portion at the last `OP_RETURN`, deserializes
state, and detects an attached inscription envelope.

```zig
var contract = try runar.RunarContract.fromUtxo(allocator, &artifact, utxo);
defer contract.deinit();
contract.connect(provider, signer);
const txid = try contract.call("increment", &.{}, null, null, null);
```

`RunarContract` itself has only `fromUtxo`. The wrapper that
[`generateZig`](#12-typed-contract-bindings) emits also has a
`fromTxId(allocator, artifact, txid, output_index, provider)`, which
fetches the transaction with `provider.getTransaction`, builds the UTXO from
the requested output, and calls its own `fromUtxo`. Without a generated
wrapper, fetch the transaction via the provider and construct the UTXO
yourself before calling `RunarContract.fromUtxo`.

---

## 11. UTXO and fee management

`UTXO`:

```zig
pub const UTXO = struct {
    txid: []const u8,        // 64-char hex
    output_index: i32,
    satoshis: i64,
    script: []const u8,      // hex-encoded locking script

    pub fn clone(self: UTXO, allocator: std.mem.Allocator) !UTXO;
    pub fn deinit(self: *UTXO, allocator: std.mem.Allocator) void;
};
```

The fee model uses real script sizes throughout (it does not assume P2PKH
shapes for non-P2PKH outputs):

- **`estimateDeployFee(num_inputs, locking_script_byte_len, fee_rate)`**
  ([src/sdk_deploy.zig](src/sdk_deploy.zig)) — used by deploy for fee
  estimation. P2PKH input is sized at 148 bytes; the contract output
  uses the real locking script length plus its varint header.
- **`estimateCallFee`** ([src/sdk_call.zig](src/sdk_call.zig)) — same
  shape for the call path: real unlocking-script length for input 0,
  real continuation-script length for output 0.
- **`selectUtxos(allocator, utxos, target_satoshis,
  locking_script_byte_len, fee_rate)`** ([src/sdk_deploy.zig](src/sdk_deploy.zig))
  — largest-first selection that re-estimates fees as it iterates so it
  stops as soon as `total >= target + fee`.

Fee rate is satoshis per KB (the SDK divides by 1000 internally). `0`
is a valid rate: the transaction pays no fee. The builders return
`error.InvalidFeeRate` for a negative rate.

`MockProvider.fee_rate` defaults to `100` and is exposed as a public
field for tests that want to model rate spikes.

---

## 12. Typed contract bindings

`generateZig(allocator, &artifact)` produces the source of a typed Zig
wrapper around a compiled artifact. The wrapper holds a `*RunarContract`
and forwards to it, so it deploys, calls and reconnects like the SDK itself.

```zig
const wrapper_src = try runar.generateZig(allocator, &artifact);
defer allocator.free(wrapper_src);
try std.fs.cwd().writeFile(.{
    .sub_path = "src/CounterWrapper.zig",
    .data = wrapper_src,
});
```

For an artifact named `Counter` the generated file contains (see the header
comment of [src/sdk_codegen.zig](src/sdk_codegen.zig) for the full list):

- `CounterConstructorArgs`, a struct with one typed field per constructor
  parameter (omitted when the constructor takes none);
- for stateful contracts, `CounterStatefulCallOptions` and `OutputSpec`; for
  contracts with terminal methods, `TerminalOutput`;
- `CounterContract`, a struct wrapping a `*sdk.RunarContract`, with
  `init`, `fromUtxo`, `fromTxId(allocator, artifact, txid, output_index,
  provider)`, `deinit`, `connect`, `attachInscription`, `getLockingScript`
  and `deploy`;
- one method per public ABI entry point that builds the argument list and
  calls `RunarContract.call` (or `prepareCall`); `Sig` and `SigHashPreimage`
  parameters and the compiler-injected stateful parameters are not part of
  the wrapper signature;
- `prepare<Method>` / `finalize<Method>` for every method with a `Sig`
  parameter, forwarding to `prepareCall` / `finalizeCall` ([section 9b](#9b-multi-signer-preparecall--finalizecall)).
  They take the same options struct, but a non-empty `outputs` returns
  `error.PrepareCallExtraOutputsUnsupported`;
- for stateful contracts, one accessor per state field that decodes it from
  the contract's current state.

ABI types map to Zig as follows:

| ABI type | Zig type |
|----------|----------|
| `bigint` | `i64` |
| `boolean` | `bool` |
| `Sig`, `PubKey`, `Addr`, `ByteString`, `Ripemd160`, `Sha256`, `Point`, `SigHashPreimage` | `[]const u8` (hex) |
| `RabinSig`, `RabinPubKey` | `[]const u8` (decimal string, passed as `.big_int`) |
| anything else | `[]const u8` (hex) |

---

## 13. Testing

### 13a. Off-chain testing

Native Zig unit tests use `zig build test`. The SDK ships a custom test
runner at [src/test_runner.zig](src/test_runner.zig) that initializes
`std.testing.environ` (so tests can read env vars without linking libc)
and prints a compact summary. The build wires it in automatically.

Mock crypto fixtures (matching the cross-SDK conventions in the concept
inventory):

| Fixture | Origin | Purpose |
|---------|--------|---------|
| `runar.ALICE`, `runar.BOB`, `runar.CHARLIE` | [src/test_keys.zig](src/test_keys.zig) | Deterministic 32-byte private keys with their compressed pubkeys and hash160 addresses precomputed. |
| `runar.signTestMessage(pair)` | [src/builtins.zig](src/builtins.zig) | Real ECDSA signature of `"runar-test-message-v1"` under the test key — `checkSig` returns true against the matching pubkey. |
| `runar.mockPreimage(parts)` | [src/builtins.zig](src/builtins.zig) | Deterministic 181-byte SigHashPreimage; `checkPreimage` always returns true off-chain. |
| `runar.MockSigner` | [src/sdk_signer.zig](src/sdk_signer.zig) | 72-byte zero-DER signature; deterministic 33-byte placeholder pubkey. |
| `runar.MockProvider` | [src/sdk_provider.zig](src/sdk_provider.zig) | In-memory UTXO store + fake-txid broadcaster. |
| `runar.MockWalletClient` | [src/sdk_wallet.zig](src/sdk_wallet.zig) | Deterministic BRC-100 wallet for `WalletProvider`/`WalletSigner` tests. |

The native stateful runtime (`runar.StatefulSmartContract`) writes its state in
the on-chain encoding, the one `RunarContract` uses. Tell it the types of the
mutable properties first, in declaration order: natively `PubKey` and
`ByteString` are the same Zig type, but only a `ByteString` has a length in front
on chain.

```zig
var runtime = runar.StatefulSmartContract.init(allocator);
defer runtime.deinit();
runtime.setStateTypes(&.{ "PubKey", "bigint" });
try runtime.setContinuationEnvelope(code_part_and_op_return, "");
```

Then `getStateScript`, the continuation scripts of `addOutput` and `hashOutputs`
have the bytes of a deployed contract, if the envelope holds its code part and
the `0x6a` separator. Without `setStateTypes`, a state of only `bigint` and
`boolean` values works too; for a byte value `addOutput` records the values but
leaves the scripts empty, and `hashOutputs` returns `error.StateTypesNotSet`.
Two things are not modelled: a `FixedArray` property, and the hidden
`_spentOutpointHash` that the compiler adds to some contracts.

Real hashes (`sha256`, `hash160`, `hash256`, `ripemd160`, `blake3Hash`)
and post-quantum verifiers (`verifyRabinSig`, `verifyWOTS`,
`verifySLHDSA_SHA2_*`) always run real math, even in mocked tests.

A typical contract unit test:

```zig
const std = @import("std");
const runar = @import("runar");
const Counter = @import("Counter.runar.zig").Counter;

test "increment moves count up" {
    var c = Counter.init(0);
    c.increment();
    try std.testing.expectEqual(@as(i64, 1), c.count);
}

test "decrement at zero traps the assertion" {
    // The compile-check route runs the source through the Rúnar frontend
    // so failed asserts surface here as well.
    const result = try runar.compileCheckSource(
        std.testing.allocator,
        @embedFile("Counter.runar.zig"),
        "Counter.runar.zig",
    );
    defer result.deinit(std.testing.allocator);
    try std.testing.expect(result.ok());
}
```

To run only the SDK tests:

```bash
cd packages/runar-zig
zig build test
```

Zig's integer operators are not Script's: `5 & 256` is 0 in Zig and aborts on chain. So a test that runs a contract must
be built from the copy of its directory that `scriptOperators()` writes, in which `<< >> & | ^ ~`, arithmetic and
comparisons follow the compiled script:

```zig
const src = @import("runar_zig").scriptOperators(
    b,
    runar_dep.path("src/script_operators_rewrite.zig"),
    b.path("src"),
);
// then, in the test module: .root_source_file = src.path(b, "Counter_test.zig")
```

The test keeps its `@import("Counter.runar.zig")`; the copy points it at the rewritten contract. A contract with a
`runar.assert` that is built without this does not compile. A method without an assertion does compile, and then runs on
Zig's operators. See [Native operators are not Script operators](../../docs/testing-guide.md#native-operators-are-not-script-operators).

### 13b. Integration testing

This package does not execute compiled scripts in-process: the Zig tier
ships no Script VM (the bsvz script engine does not build under the
repo's Zig 0.16 toolchain, and no hand-written VM is allowed). An earlier
`src/script_integration_test.zig` was compiled only when a sibling
`../bsvz` checkout supplied a harness file; no build ever had it, so the
file was never compiled or run, and it was removed (F-0109). Off-chain
checks here go through the ANF interpreter; script execution is covered
by the on-chain suite below.

The on-chain integration suite that exercises real BSV regtest lives
outside this package at [integration/zig/](../../integration/zig/) and
has its own `build.zig`. It hits a Bitcoin regtest RPC over curl and
runs deploy → call → call flows through the real script interpreter:

```bash
cd integration/zig
zig build test
```

The Counter integration test there mirrors the Go reference at
[integration/go/counter_test.go](../../integration/go/counter_test.go).

**Cross-SDK byte-identity proof.** All seven SDKs are required to emit
byte-identical deployed locking scripts for the same artifact and
constructor arguments. The conformance fixture set lives at
[conformance/sdk-output/tests/](../../conformance/sdk-output/tests/) and
includes a dedicated `stateful-counter/` case
([input.json](../../conformance/sdk-output/tests/stateful-counter/input.json),
[expected-locking.hex](../../conformance/sdk-output/tests/stateful-counter/expected-locking.hex))
that the Zig SDK's deployed output is checked against in CI.

---

## 14. Provider configuration

Five concrete providers ship in this package. All five implement
`Provider` via `provider()` and can be passed interchangeably to
`RunarContract.deploy` / `.call`.

### MockProvider

```zig
var mock = runar.MockProvider.init(allocator, "testnet");
defer mock.deinit();
try mock.addUtxo("addr", .{
    .txid = "11" ** 32, .output_index = 0,
    .satoshis = 10_000, .script = "76a914...88ac",
});
mock.fee_rate = 50;             // optional override
const prov = mock.provider();
```

In-memory. `broadcast` returns a deterministic fake txid generated from
a content-addressed hash and stores the raw hex (`getRawTransaction`
returns it back). `getTransaction` always returns
`ProviderError.NotFound` because the mock doesn't parse tx bytes.
`getContractUtxo` returns `null`.

### RPCProvider

```zig
var rpc = runar.RPCProvider.initRegtest(
    allocator, "http://localhost:18332", "user", "pass",
);
defer rpc.deinit();
var http = try runar.CurlHttpTransport.init(allocator);
defer http.deinit();
rpc.setTransport(http.rpcTransport());
const prov = rpc.provider();
```

`initRegtest` enables `auto_mine`: every accepted broadcast is followed by
one mined block (`generate`, falling back to `getnewaddress` +
`generatetoaddress`, as the Go RPCProvider does). A failed mine after an
accepted broadcast is `error.MineFailed`, not a silent success; the tx is in
the mempool and `rpc.lastError()` names its txid and the mine failure. Use
`RPCProvider.init` for testnet/mainnet nodes that already have a
confirmation path.

The user and password go over plain `http://` only to a loopback host: `localhost`, `127.0.0.0/8` or `[::1]`. For any
other host use an `https://` URL, or tunnel the node's RPC port to localhost; the call is refused before a connection opens. A
URL with `user:pass@` in it is refused, and redirects are not followed. The refusal is
`error.TransportError` with the reason in `rpc.lastError()`.

`getUtxos` reads `listunspent` (amount in BTC, rounded to satoshis; each
script held to the MAX_SCRIPT_BYTES bound) and `getRawTransaction` /
`getTransaction` read `getrawtransaction`. The node's JSON-RPC `error` reply
is `error.RPCError` with its code and message in `rpc.last_error_code` /
`rpc.lastError()`; through the `Provider` interface a `-5` (no such
transaction) is `NotFound` and anything else `NetworkError` /
`BroadcastFailed`. A transport must hand back the body of an HTTP 500 reply,
since that is how a node sends a JSON-RPC error; both bundled transports do.

`HttpTransport` is a small struct with one `post` callback:

```zig
pub const HttpTransport = struct {
    ctx: *anyopaque,
    post: *const fn (
        ctx: *anyopaque,
        allocator: std.mem.Allocator,
        url: []const u8,
        user: []const u8,
        pass: []const u8,
        body: []const u8,
    ) RPCError![]u8,
};
```

A custom transport is just a struct with a `post` impl plus an adapter
constructor.

### WhatsOnChainProvider

```zig
var woc = runar.WhatsOnChainProvider.init(allocator, .testnet);
defer woc.deinit();
var http = try runar.CurlHttpTransport.init(allocator);
defer http.deinit();
woc.setTransport(http.wocTransport());
const prov = woc.provider();
```

Talks to <https://api.whatsonchain.com>. Network options: `.mainnet` /
`.testnet`. The HTTP transport callback shape is:

```zig
pub const HttpTransport = struct {
    ctx: *anyopaque,
    get: *const fn (
        ctx: *anyopaque,
        allocator: std.mem.Allocator,
        url: []const u8,
    ) ProviderError![]u8,
    post: *const fn (
        ctx: *anyopaque,
        allocator: std.mem.Allocator,
        url: []const u8,
        content_type: []const u8,
        body: []const u8,
    ) ProviderError![]u8,
};
```

### GorillaPoolProvider

```zig
var gp = runar.GorillaPoolProvider.init(allocator, .mainnet);
defer gp.deinit();
var http = try runar.StdHttpTransport.init(allocator);
defer http.deinit();
gp.setTransport(http.gorillaTransport());
const prov = gp.provider();
```

1sat-ordinals-aware. Talks to <https://ordinals.gorillapool.io/api> /
<https://testnet.ordinals.gorillapool.io/api>. Same `HttpTransport`
shape as WoC.

### WalletProvider

See Section 9c for the full BRC-100 walkthrough.

### Implementing a custom Provider

Vtable polymorphism: write a struct, declare a `vtable` constant
pointing at impl functions, return a `Provider` from a `provider()`
method. Skeleton:

```zig
const std = @import("std");
const runar = @import("runar");

pub const MyCachedProvider = struct {
    allocator: std.mem.Allocator,
    inner: runar.Provider,
    cache: std.StringHashMap([]u8),

    pub fn init(allocator: std.mem.Allocator, inner: runar.Provider) MyCachedProvider {
        return .{
            .allocator = allocator,
            .inner = inner,
            .cache = std.StringHashMap([]u8).init(allocator),
        };
    }

    pub fn deinit(self: *MyCachedProvider) void {
        var it = self.cache.iterator();
        while (it.next()) |e| {
            self.allocator.free(e.key_ptr.*);
            self.allocator.free(e.value_ptr.*);
        }
        self.cache.deinit();
    }

    pub fn provider(self: *MyCachedProvider) runar.Provider {
        return .{ .ptr = @ptrCast(self), .vtable = &vtable };
    }

    const vtable = runar.sdk_provider.Provider.VTable{
        .getTransaction = getTransactionImpl,
        .broadcast = broadcastImpl,
        .getUtxos = getUtxosImpl,
        .getContractUtxo = getContractUtxoImpl,
        .getNetwork = getNetworkImpl,
        .getFeeRate = getFeeRateImpl,
        .getRawTransaction = getRawTransactionImpl,
    };

    fn getRawTransactionImpl(
        ctx: *anyopaque,
        allocator: std.mem.Allocator,
        txid: []const u8,
    ) runar.sdk_provider.ProviderError![]u8 {
        const self: *MyCachedProvider = @ptrCast(@alignCast(ctx));
        if (self.cache.get(txid)) |cached| {
            return allocator.dupe(u8, cached) catch return error.OutOfMemory;
        }
        const fresh = try self.inner.getRawTransaction(allocator, txid);
        // Cache and return
        const key = self.allocator.dupe(u8, txid) catch return error.OutOfMemory;
        const val = self.allocator.dupe(u8, fresh) catch {
            self.allocator.free(key);
            return error.OutOfMemory;
        };
        self.cache.put(key, val) catch {};
        return fresh;
    }

    // ... impl the other six vtable methods, forwarding to self.inner
};
```

The same pattern works for custom `Signer` and `WalletClient`
implementations — implement the vtable, return the interface struct
from a constructor method.

---

## 15. Full API reference

Every public symbol exported from
[src/root.zig](src/root.zig). Grouped by subsystem; alphabetical within
each group.

### 15.1 Compilation

```zig
pub const CompileCheckStage = enum { parse, validate, typecheck, lower };

pub const CompileCheckResult = struct {
    stage: ?CompileCheckStage,         // null when ok()
    messages: []const []const u8,

    pub fn ok(self: CompileCheckResult) bool;
    pub fn deinit(self: CompileCheckResult, allocator: std.mem.Allocator) void;
};

pub fn compileCheckSource(
    allocator: std.mem.Allocator,
    source: []const u8,
    file_name: []const u8,
) !CompileCheckResult;

pub fn compileCheckFile(
    allocator: std.mem.Allocator,
    io: std.Io,
    file_path: []const u8,
) !CompileCheckResult;
```

[src/compile_check.zig](src/compile_check.zig).

### 15.2 Artifact types

```zig
pub const RunarArtifact = struct {
    allocator: std.mem.Allocator,
    version: []const u8,
    compiler_version: []const u8,
    contract_name: []const u8,
    abi: ABI,
    script: []const u8,                // template hex
    asm_text: []const u8,
    state_fields: []StateField,
    constructor_slots: []ConstructorSlot,
    code_sep_index_slots: []CodeSepIndexSlot,
    build_timestamp: []const u8,
    code_separator_index: ?i32,
    code_separator_indices: []i32,
    anf_json: ?[]const u8,             // raw ANF IR JSON

    pub fn isStateful(self: *const RunarArtifact) bool;
    pub fn deinit(self: *RunarArtifact) void;
    pub fn fromJson(allocator: std.mem.Allocator, json_text: []const u8) !RunarArtifact;
};

pub const ABI = struct {
    constructor: ABIConstructor,
    methods: []ABIMethod,

    pub fn deinit(self: *ABI, allocator: std.mem.Allocator) void;
    pub fn fromJsonValue(allocator: std.mem.Allocator, obj: std.json.ObjectMap) !ABI;
};

pub const ABIMethod = struct {
    name: []const u8,
    params: []ABIParam,
    is_public: bool,
    is_terminal: ?bool,

    pub fn deinit(self: *ABIMethod, allocator: std.mem.Allocator) void;
};

pub const ABIParam = struct {
    name: []const u8,
    type_name: []const u8,
};

pub const StateField = struct {
    name: []const u8,
    type_name: []const u8,
    index: i32,
    initial_value: ?[]const u8,
    fixed_array: ?FixedArrayInfo,
};

pub const ConstructorSlot = struct {
    param_index: i32,
    byte_offset: i32,
};
```

[src/sdk_types.zig](src/sdk_types.zig).

### 15.3 RunarContract

```zig
pub const ContractError = error{
    NotDeployed,
    UnseedableStateField,
    MethodNotFound,
    ArgCountMismatch,
    InvalidConstructorArg,
    InvalidMethodArg,
    NoProviderOrSigner,
    DeployFailed,
    CallFailed,
    OutOfMemory,
    InsufficientFunds,
    SignatureCountMismatch,
    SignatureNotHex,
    SignatureNotStrictDer,
    RawOutputLayoutUnsupported,
    TerminalAdditionalContractInputsUnsupported,
    AdditionalContractInputsUnsupported,
    // a preimage-checking method of a contract without mutable state takes a
    // `_changePKH` or `_changeAmount` param; no SDK builds a valid spend of it
    StatelessChangeParamsUnsupported,
    SingleContinuationMergeUnsupported,
    NoSingleScriptCode, // no single digest covers the params the SDK signs; text in lastScriptCodeMessage()
    ScriptCodeNotRecorded, // the artifact does not say which part of the script a preimage param is checked against
    CodeSeparatorNotFound, // scriptCodeParams names a separator the script does not have; same text
    ChangeAddressMismatch,
    FundingSignerNeedsChangeAddress, // funding_signer without change_address
    TerminalFeeTooHigh, // a terminal_outputs call would pay far more fee than the estimate; numbers in last_terminal_fee_error
    LateArgIndexOutOfRange,
    LateArgSigSlot,
    LateArgNotByteString,
    LateArgNotHex,
    LateArgNoPlaceholder,
    LateArgLengthMismatch,
    LateArgDuplicateIndex,
    PrepareCallExtraOutputsUnsupported,
    // `outputs`, `new_state` or `satoshis` passed to a terminal stateful method,
    // which has no continuation output
    TerminalContinuationOptionsUnsupported,
};

pub const RunarContract = struct {
    allocator: std.mem.Allocator,
    artifact: *RunarArtifact,
    constructor_args: []StateValue,
    state: []StateValue,
    code_script: ?[]u8,
    inscription: ?Inscription,
    current_utxo: ?UTXO,
    provider: ?Provider,
    signer: ?Signer,

    pub fn init(
        allocator: std.mem.Allocator,
        artifact: *RunarArtifact,
        constructor_args: []const StateValue,
    ) !RunarContract;
    pub fn deinit(self: *RunarContract) void;

    pub fn connect(self: *RunarContract, provider: Provider, signer: Signer) void;

    pub fn deploy(
        self: *RunarContract,
        provider: ?Provider,
        signer: ?Signer,
        options: DeployOptions,
    ) ![]u8;

    pub fn call(
        self: *RunarContract,
        method_name: []const u8,
        args: []const StateValue,
        provider: ?Provider,
        signer: ?Signer,
        options: ?CallOptions,
    ) ![]u8;

    pub fn prepareCall(
        self: *RunarContract,
        method_name: []const u8,
        args: []const StateValue,
        provider: ?Provider,
        signer: ?Signer,
        options: ?CallOptions,
    ) !PreparedCall;
    pub fn finalizeCall(
        self: *RunarContract,
        prepared: *PreparedCall,
        signatures: []const []const u8,
        provider: ?Provider,
    ) ![]u8;
    pub fn finalizeCallWithLateArgs(
        self: *RunarContract,
        prepared: *PreparedCall,
        signatures: []const []const u8,
        late_args: []const LateArg,
        provider: ?Provider,
    ) ![]u8;

    pub fn fromUtxo(
        allocator: std.mem.Allocator,
        artifact: *RunarArtifact,
        utxo: UTXO,
    ) !RunarContract;

    pub fn withInscription(self: *RunarContract, insc: Inscription) !void;
    pub fn getInscription(self: *const RunarContract) ?Inscription;

    pub fn getLockingScript(self: *const RunarContract) ![]u8;
    pub fn getCodePartHex(self: *const RunarContract) ![]u8;
    pub fn getCodeSepIndex(self: *const RunarContract, method_index: usize) !?i32;
    pub fn adjustCodeSepOffset(self: *const RunarContract, base_offset: i32) !i32;
    pub fn buildUnlockingScript(
        self: *const RunarContract,
        method_name: []const u8,
        args: []const StateValue,
    ) ![]u8;

    pub fn getState(self: *const RunarContract) ![]StateValue;
    pub fn setState(self: *RunarContract, new_state: []const StateValue) !void;
    pub fn getCurrentUtxo(self: *const RunarContract) ?UTXO;
    pub fn setCurrentUtxo(self: *RunarContract, utxo: ?UTXO) !void;
};

pub fn insertUnlockingScript(
    allocator: std.mem.Allocator,
    tx_hex: []const u8,
    input_index: usize,
    unlock_script_hex: []const u8,
) ![]u8;
```

[src/sdk_contract.zig](src/sdk_contract.zig).

### 15.4 Provider

```zig
pub const ProviderError = error{
    NotFound,
    BroadcastFailed,
    NetworkError,
    OutOfMemory,
};

pub const Provider = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        getTransaction: *const fn (
            ctx: *anyopaque,
            allocator: std.mem.Allocator,
            txid: []const u8,
        ) ProviderError!TransactionData,
        broadcast: *const fn (
            ctx: *anyopaque,
            allocator: std.mem.Allocator,
            tx_hex: []const u8,
        ) ProviderError![]u8,
        getUtxos: *const fn (
            ctx: *anyopaque,
            allocator: std.mem.Allocator,
            address: []const u8,
        ) ProviderError![]UTXO,
        getContractUtxo: *const fn (
            ctx: *anyopaque,
            allocator: std.mem.Allocator,
            script_hash: []const u8,
        ) ProviderError!?UTXO,
        getNetwork: *const fn (ctx: *anyopaque) []const u8,
        getFeeRate: *const fn (ctx: *anyopaque) ProviderError!i64,
        getRawTransaction: *const fn (
            ctx: *anyopaque,
            allocator: std.mem.Allocator,
            txid: []const u8,
        ) ProviderError![]u8,
    };

    // Convenience methods that forward through the vtable:
    pub fn getTransaction(self: Provider, allocator: std.mem.Allocator, txid: []const u8) ProviderError!TransactionData;
    pub fn broadcast(self: Provider, allocator: std.mem.Allocator, tx_hex: []const u8) ProviderError![]u8;
    pub fn getUtxos(self: Provider, allocator: std.mem.Allocator, address: []const u8) ProviderError![]UTXO;
    pub fn getContractUtxo(self: Provider, allocator: std.mem.Allocator, script_hash: []const u8) ProviderError!?UTXO;
    pub fn getNetwork(self: Provider) []const u8;
    pub fn getFeeRate(self: Provider) ProviderError!i64;
    pub fn getRawTransaction(self: Provider, allocator: std.mem.Allocator, txid: []const u8) ProviderError![]u8;
};

pub const MockProvider = struct {
    allocator: std.mem.Allocator,
    network: []const u8,
    fee_rate: i64,
    broadcast_count: u32,

    pub fn init(allocator: std.mem.Allocator, network: []const u8) MockProvider;
    pub fn deinit(self: *MockProvider) void;
    pub fn addUtxo(self: *MockProvider, address: []const u8, utxo: UTXO) !void;
    pub fn addRawTransaction(self: *MockProvider, txid: []const u8, raw_hex: []const u8) !void;
    pub fn getBroadcastedTxs(self: *const MockProvider) []const []const u8;
    pub fn provider(self: *MockProvider) Provider;
};

pub const RPCProvider = struct {
    pub fn init(allocator: std.mem.Allocator, url: []const u8, user: []const u8, pass: []const u8) RPCProvider;
    pub fn initRegtest(allocator: std.mem.Allocator, url: []const u8, user: []const u8, pass: []const u8) RPCProvider;
    pub fn setTransport(self: *RPCProvider, transport: RPCHttpTransport) void;
    pub fn buildRequestBody(self: *RPCProvider, allocator: std.mem.Allocator, method: []const u8, params_json: []const u8) RPCError![]u8;
    pub fn rpcCall(self: *RPCProvider, allocator: std.mem.Allocator, method: []const u8, params_json: []const u8) RPCError![]u8;
    pub fn broadcast(self: *RPCProvider, allocator: std.mem.Allocator, tx_hex: []const u8) RPCError![]u8;
    pub fn mine(self: *RPCProvider, allocator: std.mem.Allocator, n: u32) RPCError!void;
    pub fn getUtxos(self: *RPCProvider, allocator: std.mem.Allocator, address: []const u8) RPCError![]UTXO;
    pub fn getRawTransaction(self: *RPCProvider, allocator: std.mem.Allocator, txid: []const u8) RPCError![]u8;
    pub fn lastError(self: *const RPCProvider) []const u8;
    pub fn provider(self: *RPCProvider) Provider;
    pub fn deinit(_: *RPCProvider) void;
};

pub const RPCError = error{ TransportError, ProtocolError, RPCError, OutOfMemory, InvalidResponse, MineFailed, ScriptSizeExceeded };

pub const WhatsOnChainProvider = struct {
    pub const Network = enum { mainnet, testnet };
    pub fn init(allocator: std.mem.Allocator, network: Network) WhatsOnChainProvider;
    pub fn deinit(self: *WhatsOnChainProvider) void;
    pub fn setTransport(self: *WhatsOnChainProvider, transport: WhatsOnChainHttpTransport) void;
    pub fn provider(self: *WhatsOnChainProvider) Provider;
};

pub const GorillaPoolProvider = struct {
    pub const Network = enum { mainnet, testnet };
    pub fn init(allocator: std.mem.Allocator, network: Network) GorillaPoolProvider;
    pub fn deinit(self: *GorillaPoolProvider) void;
    pub fn setTransport(self: *GorillaPoolProvider, transport: GorillaPoolHttpTransport) void;
    pub fn provider(self: *GorillaPoolProvider) Provider;
};
```

Per-provider HTTP transport structs are exposed from `root.zig` as
`WhatsOnChainHttpTransport`, `GorillaPoolHttpTransport`, and
`RPCHttpTransport`.

### 15.5 Signer

```zig
pub const SignerError = error{
    InvalidKey,
    SigningFailed,
    OutOfMemory,
    InvalidEncoding,
    InvalidLength,
    InvalidTransaction,
};

pub const Signer = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        getPublicKey: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator) SignerError![]u8,
        getAddress: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator) SignerError![]u8,
        sign: *const fn (
            ctx: *anyopaque,
            allocator: std.mem.Allocator,
            tx_hex: []const u8,
            input_index: usize,
            subscript_hex: []const u8,
            satoshis: i64,
            sighash_type: ?u32,
        ) SignerError![]u8,
    };

    pub fn getPublicKey(self: Signer, allocator: std.mem.Allocator) SignerError![]u8;
    pub fn getAddress(self: Signer, allocator: std.mem.Allocator) SignerError![]u8;
    pub fn sign(self: Signer, allocator: std.mem.Allocator, tx_hex: []const u8, input_index: usize, subscript_hex: []const u8, satoshis: i64, sighash_type: ?u32) SignerError![]u8;
};

pub const LocalSigner = struct {
    private_key: bsvz.crypto.PrivateKey,
    network: bsvz.primitives.network.Network,

    pub fn fromBytes(key_bytes: [32]u8) !LocalSigner;
    pub fn fromHex(hex_key: []const u8) !LocalSigner;
    pub fn signer(self: *LocalSigner) Signer;
};

pub const MockSigner = struct {
    pub_key: []const u8,
    address: []const u8,

    pub fn init(pub_key_hex: ?[]const u8, address: ?[]const u8) MockSigner;
    pub fn signer(self: *MockSigner) Signer;
};

pub const ExternalSigner = struct {
    pub_key: []const u8,
    address: []const u8,
    sign_fn: *const fn (
        allocator: std.mem.Allocator,
        tx_hex: []const u8,
        input_index: usize,
        subscript: []const u8,
        satoshis: i64,
        sighash_type: ?u32,
    ) SignerError![]u8,

    pub fn signer(self: *ExternalSigner) Signer;
};
```

[src/sdk_signer.zig](src/sdk_signer.zig).

### 15.6 BRC-100 wallet

```zig
pub const WalletError = error{
    WalletUnavailable,
    ActionFailed,
    SigningFailed,
    KeyDerivationFailed,
    InsufficientFunds,
    OutOfMemory,
    InvalidOutpoint,
};

pub const ProtocolID = struct {
    level: u8,
    name: []const u8,
};

pub const WalletActionOutput = struct {
    locking_script: []const u8,
    satoshis: i64,
    description: []const u8,
    basket: []const u8,
    tags: []const []const u8,
};

pub const WalletActionResult = struct {
    txid: []const u8,
    tx_hex: []const u8,
    pub fn deinit(self: *WalletActionResult, allocator: std.mem.Allocator) void;
};

pub const WalletOutput = struct {
    outpoint: []const u8,        // "txid.vout"
    satoshis: i64,
    locking_script: []const u8,
    spendable: bool,

    pub fn clone(self: WalletOutput, allocator: std.mem.Allocator) !WalletOutput;
    pub fn deinit(self: *WalletOutput, allocator: std.mem.Allocator) void;
};

pub const WalletClient = struct {
    ptr: *anyopaque,
    vtable: *const VTable,
    pub const VTable = struct {
        getPublicKey: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, protocol_id: ProtocolID, key_id: []const u8) WalletError![]u8,
        createSignature: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, hash: []const u8, protocol_id: ProtocolID, key_id: []const u8) WalletError![]u8,
        createAction: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, description: []const u8, outputs: []const WalletActionOutput) WalletError!WalletActionResult,
        listOutputs: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, basket: []const u8, tags: []const []const u8, limit: usize) WalletError![]WalletOutput,
    };
    // forwarding methods elided
};

pub const MockWalletClient = struct {
    pub fn init(allocator: std.mem.Allocator) MockWalletClient;
    pub fn deinit(self: *MockWalletClient) void;
    pub fn addOutput(self: *MockWalletClient, output: WalletOutput) !void;
    pub fn walletClient(self: *MockWalletClient) WalletClient;
};

pub const WalletProvider = struct {
    pub fn init(
        allocator: std.mem.Allocator,
        wallet: WalletClient,
        basket: []const u8,
        options: struct {
            funding_tag: ?[]const u8 = null,
            network: ?[]const u8 = null,
            fee_rate: ?i64 = null,
        },
    ) WalletProvider;
    pub fn deinit(self: *WalletProvider) void;
    pub fn setExpectedScript(self: *WalletProvider, script_hex: []const u8) !void;
    pub fn provider(self: *WalletProvider) Provider;
};

pub const WalletSigner = struct {
    pub fn init(
        allocator: std.mem.Allocator,
        wallet: WalletClient,
        protocol_id: ProtocolID,
        key_id: []const u8,
    ) WalletSigner;
    pub fn deinit(self: *WalletSigner) void;
    pub fn signer(self: *WalletSigner) Signer;
};

pub fn deployWithWallet(
    contract: *RunarContract,
    wallet: WalletClient,
    options: struct {
        satoshis: i64,
        basket: []const u8,
        protocol_id: ProtocolID,
        key_id: []const u8,
        funding_tag: ?[]const u8 = null,
        network: ?[]const u8 = null,
        fee_rate: ?i64 = null,
        acknowledge_unsound: []const []const u8 = &.{},
    },
) ![]u8;
```

[src/sdk_wallet.zig](src/sdk_wallet.zig).

R-062: this tier never had the wallet-path bypass the other SDKs did — it
delegates to `contract.deploy`, which runs the gate — but it had no way to
SUPPLY an acknowledgement, so a legitimate acknowledged deploy was refused.
`acknowledge_unsound` is forwarded to `DeployOptions.acknowledge_unsound`.

### 15.7 HTTP transports

```zig
pub const CurlHttpTransport = struct {
    pub fn init(allocator: std.mem.Allocator) !*CurlHttpTransport;
    pub fn deinit(self: *CurlHttpTransport) void;
    pub fn wocTransport(self: *CurlHttpTransport) WhatsOnChainHttpTransport;
    pub fn gorillaTransport(self: *CurlHttpTransport) GorillaPoolHttpTransport;
    pub fn rpcTransport(self: *CurlHttpTransport) RPCHttpTransport;
};

pub const StdHttpTransport = struct {
    pub fn init(allocator: std.mem.Allocator) !*StdHttpTransport;
    pub fn deinit(self: *StdHttpTransport) void;
    pub fn wocTransport(self: *StdHttpTransport) WhatsOnChainHttpTransport;
    pub fn gorillaTransport(self: *StdHttpTransport) GorillaPoolHttpTransport;
    pub fn rpcTransport(self: *StdHttpTransport) RPCHttpTransport;
};
```

`CurlHttpTransport` shells out to the system `curl` binary (most robust
TLS path on macOS today). `StdHttpTransport` uses
`std.http.Client` (pure Zig, requires a working
`std.crypto.Certificate.Bundle`).

[src/sdk_http_client.zig](src/sdk_http_client.zig).

### 15.8 OP_PUSH_TX

```zig
pub const OpPushTxError = error{
    InvalidKey,
    InvalidTransaction,
    SigningFailed,
    InvalidEncoding,
    OutOfMemory,
};

pub const OpPushTxResult = struct {
    sig_hex: []u8,        // DER + sighash byte
    preimage_hex: []u8,
    pub fn deinit(self: *OpPushTxResult, allocator: std.mem.Allocator) void;
};

pub fn computeOpPushTx(
    allocator: std.mem.Allocator,
    tx_hex: []const u8,
    input_index: usize,
    subscript_hex: []const u8,
    satoshis: i64,
    code_separator_index: i32,
) OpPushTxError!OpPushTxResult;

pub fn opPushTxPubKeyHex(allocator: std.mem.Allocator) ![]u8;
```

[src/sdk_oppushtx.zig](src/sdk_oppushtx.zig).

### 15.9 Deploy / call helpers

```zig
pub const DeployError = error{
    InsufficientFunds, NoUtxos, InvalidScript, OutOfMemory, BuildFailed,
    InvalidFeeRate,
};

pub const DeployResult = struct { tx_hex: []u8, input_count: usize, pub fn deinit(self: *DeployResult, allocator: std.mem.Allocator) void; };

pub fn buildDeployTransaction(
    allocator: std.mem.Allocator,
    locking_script_hex: []const u8,
    utxos: []const UTXO,
    satoshis: i64,
    change_address: ?[]const u8,
    fee_rate: i64,
) !DeployResult;

pub fn selectUtxos(
    allocator: std.mem.Allocator,
    utxos: []const UTXO,
    target_satoshis: i64,
    locking_script_byte_len: usize,
    fee_rate: i64,
) ![]UTXO;

pub fn buildP2PKHScript(allocator: std.mem.Allocator, address: []const u8) ![]u8;
pub fn estimateDeployFee(num_inputs: usize, locking_script_byte_len: usize, fee_rate: i64) i64;

pub fn buildCallTransaction(
    allocator: std.mem.Allocator,
    current_utxo: UTXO,
    unlocking_script_hex: []const u8,
    new_locking_script_hex: []const u8,
    new_satoshis: i64,
    change_address: ?[]const u8,
    additional_utxos: []const UTXO,
    fee_rate_in: i64,
    opts: ?*const CallBuildOptions,
) !CallResult;

pub fn estimateCallFee(...) i64;   // see src/sdk_call.zig
```

[src/sdk_deploy.zig](src/sdk_deploy.zig),
[src/sdk_call.zig](src/sdk_call.zig).

### 15.10 State serialization

```zig
pub fn serializeState(allocator: std.mem.Allocator, fields: []const StateField, values: []const StateValue) ![]u8;
pub fn deserializeState(allocator: std.mem.Allocator, fields: []const StateField, script_hex: []const u8) ![]StateValue;
pub fn extractStateFromScript(allocator: std.mem.Allocator, artifact: *const RunarArtifact, script_hex: []const u8) !?[]StateValue;
pub fn findLastOpReturn(script_hex: []const u8) ?usize;

pub fn encodePushData(allocator: std.mem.Allocator, data_hex: []const u8) ![]u8;
pub fn encodeScriptNumber(allocator: std.mem.Allocator, n: i64) ![]u8;
pub fn encodeBigScriptNumber(allocator: std.mem.Allocator, decimal_str: []const u8) ![]u8;
pub fn encodeScriptInt(allocator: std.mem.Allocator, n: i64) ![]u8;
pub fn encodeArg(allocator: std.mem.Allocator, value: StateValue) ![]u8;

pub fn decodePushData(hex: []const u8, offset: usize) PushDataResult;
pub fn decodeNum2Bin(hex: []const u8) i64;

pub fn encodeNum2Bin(allocator: std.mem.Allocator, n: i64, width: usize) ![]u8;
pub fn encodeBigNum2Bin(allocator: std.mem.Allocator, decimal_str: []const u8, width: usize) ![]u8;

pub fn flattenStateValue(allocator: std.mem.Allocator, out: *std.ArrayListUnmanaged(StateValue), value: StateValue) !void;
pub fn regroupStateValues(allocator: std.mem.Allocator, flat: []const StateValue, shape: []const u32) !StateValue;

pub fn bytesToHex(allocator: std.mem.Allocator, bytes: []const u8) ![]u8;
pub fn hexToBytes(allocator: std.mem.Allocator, hex: []const u8) ![]u8;
```

[src/sdk_state.zig](src/sdk_state.zig).

### 15.11 ANF interpreter

```zig
pub const InterpreterError = error{ MethodNotFound, OutOfMemory };
pub const StrictError = error{ MethodNotFound, OutOfMemory, AssertionFailure, MissingWitness, ScriptNumberError, NotModelled };

pub const ANFProgram = struct { /* ... */ };
pub const ANFProperty = struct { /* ... */ };
pub const ANFMethod = struct { /* ... */ };
pub const ANFParam = struct { /* ... */ };
pub const ANFBinding = struct { /* ... */ };
pub const ANFValue = union(enum) { int: i64, boolean: bool, bytes: []const u8, none: void };
pub const ANFNode = union(enum) { /* see src/sdk_anf_interpreter.zig */ };

pub const DataOutputEntry = struct { satoshis: i64, script: []u8 };
pub const NewStateResult = struct {
    state: std.StringHashMap(ANFValue),
    data_outputs: []DataOutputEntry,
};

pub fn parseANFFromJson(allocator: std.mem.Allocator, json_text: []const u8) !ANFProgram;
pub fn computeNewState(allocator: std.mem.Allocator, anf: *const ANFProgram, method_name: []const u8, current_state: std.StringHashMap(ANFValue), args: std.StringHashMap(ANFValue), constructor_args: []const ANFValue) !std.StringHashMap(ANFValue);
pub fn computeNewStateAndDataOutputs(allocator: std.mem.Allocator, anf: *const ANFProgram, method_name: []const u8, current_state: std.StringHashMap(ANFValue), args: std.StringHashMap(ANFValue), constructor_args: []const ANFValue) !NewStateResult;
```

These are exposed under `runar.sdk_anf_interpreter` (re-exported as
`sdk_anf_interpreter` from `root.zig`). Most users do not call them
directly — `RunarContract.call` runs the interpreter automatically when
the artifact ships ANF JSON.

[src/sdk_anf_interpreter.zig](src/sdk_anf_interpreter.zig).

### 15.12 Inscriptions + ordinals

```zig
pub const Inscription = struct {
    content_type: []const u8,
    data: []const u8,             // hex-encoded
    pub fn clone(self: Inscription, allocator: std.mem.Allocator) !Inscription;
    pub fn deinit(self: *Inscription, allocator: std.mem.Allocator) void;
};

pub const EnvelopeBounds = struct { start_hex: usize, end_hex: usize };

pub fn buildInscriptionEnvelope(allocator: std.mem.Allocator, content_type: []const u8, data: []const u8) ![]u8;
pub fn parseInscriptionEnvelope(allocator: std.mem.Allocator, script_hex: []const u8) !?Inscription;
pub fn findInscriptionEnvelope(script_hex: []const u8) ?EnvelopeBounds;
pub fn stripInscriptionEnvelope(allocator: std.mem.Allocator, script_hex: []const u8) ![]u8;

pub fn bsv20Deploy(allocator: std.mem.Allocator, tick: []const u8, max: []const u8, lim: ?[]const u8, dec: ?[]const u8) !Inscription;
pub fn bsv20Mint(allocator: std.mem.Allocator, tick: []const u8, amt: []const u8) !Inscription;
pub fn bsv20Transfer(allocator: std.mem.Allocator, tick: []const u8, amt: []const u8) !Inscription;
pub fn bsv21DeployMint(allocator: std.mem.Allocator, amt: []const u8, dec: ?[]const u8, sym: ?[]const u8, icon: ?[]const u8) !Inscription;
pub fn bsv21Transfer(allocator: std.mem.Allocator, id: []const u8, amt: []const u8) !Inscription;
```

[src/sdk_ordinals.zig](src/sdk_ordinals.zig).

### 15.13 TokenWallet

```zig
pub const TokenWalletError = error{
    NoUtxos, ProviderError, SignerError, OutOfMemory, InsufficientBalance,
};

pub const TokenWallet = struct {
    pub fn init(
        allocator: std.mem.Allocator,
        artifact: *const RunarArtifact,
        provider: Provider,
        signer: Signer,
    ) TokenWallet;
    pub fn getUtxos(self: *TokenWallet, allocator: std.mem.Allocator) TokenWalletError![]UTXO;
    pub fn pickCandidate(candidates: []const UTXO) TokenWalletError!UTXO;
};
```

[src/sdk_token_wallet.zig](src/sdk_token_wallet.zig).

### 15.14 Codegen

```zig
pub fn generateZig(allocator: std.mem.Allocator, artifact: *const RunarArtifact) ![]u8;
```

[src/sdk_codegen.zig](src/sdk_codegen.zig).

### 15.15 Contract author runtime

```zig
// Type aliases
pub const Int = i64;
pub const Bigint = i64;
pub const PubKey = []const u8;
pub const Sig = []const u8;
pub const Addr = []const u8;
pub const ByteString = []const u8;
pub const Sha256 = []const u8;
pub const Sha256Digest = Sha256;
pub const Ripemd160 = []const u8;
pub const SigHashPreimage = []const u8;
pub const RabinSig = []const u8;
pub const RabinPubKey = []const u8;
pub const Point = []const u8;

pub fn Readonly(comptime T: type) type;

// Base classes
pub const SmartContract = struct {};
pub const StatefulSmartContract = struct { /* ... */ };
pub const StatefulContext = struct { /* ... */ };
pub const StatefulSmartContractError = error{ UnsupportedOutputValue };

// Test fixtures
pub const TestKeyPair = struct { name, privKey, pubKey, pubKeyHash };
pub const ALICE: TestKeyPair;
pub const BOB: TestKeyPair;
pub const CHARLIE: TestKeyPair;

// Helpers
pub const SignedBigint = builtins.SignedBigint;
pub fn bigint(value: anytype) SignedBigint;       // alias for SignedBigint.from
pub fn assert(condition: bool) void;
pub const assertFailureMessage: []const u8;
```

### 15.16 Built-in crypto and math

The `runar` module re-exports about 70 contract built-ins. These are
the **ONLY** functions that may be called inside a contract method —
the typecheck pass rejects calls to anything else. Listed by category;
detailed signatures live in [src/builtins.zig](src/builtins.zig).

**Hashing.** `sha256`, `ripemd160`, `hash160`, `hash256`,
`sha256Compress`, `sha256Finalize`, `blake3Compress`, `blake3Hash`.

**Bytes.** `bytesEq`, `bytesConcat`, `cat`, `substr`, `num2bin`,
`bin2num`, `pack`, `unpack`, `hexToBytes`.

**Math.** `clamp`, `safediv`, `safemod`, `sign`, `pow`, `mulDiv`,
`percentOf`, `sqrt`, `gcd`, `log2`.

**Signature verification.** `checkSig`, `checkMultiSig`,
`checkPreimage`, `verifyRabinSig`, `verifyWOTS`,
`verifySLHDSA_SHA2_128s`, `verifySLHDSA_SHA2_128f`,
`verifySLHDSA_SHA2_192s`, `verifySLHDSA_SHA2_192f`,
`verifySLHDSA_SHA2_256s`, `verifySLHDSA_SHA2_256f`.

**EC (secp256k1).** `ecAdd`, `ecMul`, `ecMulGen`, `ecNegate`,
`ecOnCurve`, `ecModReduce`, `ecEncodeCompressed`, `ecMakePoint`,
`ecPointX`, `ecPointY`.

**Baby Bear field arithmetic.** `bbFieldAdd`, `bbFieldSub`, `bbFieldMul`,
`bbFieldInv`, `bbExt4Mul0..3`, `bbExt4Inv0..3`.

**Merkle.** `merkleRootSha256`, `merkleRootHash256`.

**Preimage helpers.** `mockPreimage`, `mockPreimageChecked`,
`extractHashPrevouts`, `extractOutpoint`, `extractOutputHash`,
`extractLocktime`, `buildChangeOutput`, `buildChangeOutputChecked`.

**Test helpers.** `signTestMessage`, `signTestMessageChecked` (real
ECDSA against the project test message digest, used by
`checkSig` in unit tests against `ALICE`/`BOB`/`CHARLIE`).

### 15.17 Common types

```zig
pub const UTXO = struct { txid, output_index, satoshis, script;  clone, deinit };
pub const TransactionData = struct { txid, version, inputs, outputs, locktime, raw;  deinit };
pub const TxInput = struct { txid, output_index, script, sequence };
pub const TxOutput = struct { satoshis, script };
pub const DeployOptions = struct { satoshis, change_address };
pub const CallOptions = struct { satoshis, change_address, new_state, data_outputs };
pub const ContractOutput = struct { script, satoshis };
pub const StateValue = union(enum) { int, big_int, boolean, bytes, array_value;  clone, deinit };
```

[src/sdk_types.zig](src/sdk_types.zig).

---

## 16. Error handling

The Zig SDK uses **typed error sets per subsystem**. Each error set is
narrow enough that `try` propagation forces callers to handle real
failure modes without a catch-all.

| Error set | Source | Variants |
|-----------|--------|----------|
| `ProviderError` | [src/sdk_provider.zig](src/sdk_provider.zig) | `NotFound`, `BroadcastFailed`, `NetworkError`, `OutOfMemory` |
| `SignerError` | [src/sdk_signer.zig](src/sdk_signer.zig) | `InvalidKey`, `SigningFailed`, `OutOfMemory`, `InvalidEncoding`, `InvalidLength`, `InvalidTransaction` |
| `ContractError` | [src/sdk_contract.zig](src/sdk_contract.zig) | `NotDeployed`, `UnseedableStateField`, `MethodNotFound`, `ArgCountMismatch`, `InvalidConstructorArg`, `InvalidMethodArg`, `NoProviderOrSigner`, `DeployFailed`, `CallFailed`, `OutOfMemory`, `InsufficientFunds`, `SignatureCountMismatch`, `SignatureNotHex`, `SignatureNotStrictDer`, `RawOutputLayoutUnsupported`, `TerminalAdditionalContractInputsUnsupported`, `AdditionalContractInputsUnsupported`, `StatelessChangeParamsUnsupported`, `SingleContinuationMergeUnsupported`, `NoSingleScriptCode`, `ScriptCodeNotRecorded`, `CodeSeparatorNotFound`, `ChangeAddressMismatch`, `FundingSignerNeedsChangeAddress`, `TerminalFeeTooHigh`, `LateArgIndexOutOfRange`, `LateArgSigSlot`, `LateArgNotByteString`, `LateArgNotHex`, `LateArgNoPlaceholder`, `LateArgLengthMismatch`, `LateArgDuplicateIndex`, `PrepareCallExtraOutputsUnsupported`, `TerminalContinuationOptionsUnsupported` |
| `OpPushTxError` | [src/sdk_oppushtx.zig](src/sdk_oppushtx.zig) | `InvalidKey`, `InvalidTransaction`, `SigningFailed`, `InvalidEncoding`, `OutOfMemory` |
| `WalletError` | [src/sdk_wallet.zig](src/sdk_wallet.zig) | `WalletUnavailable`, `ActionFailed`, `SigningFailed`, `KeyDerivationFailed`, `InsufficientFunds`, `OutOfMemory`, `InvalidOutpoint` |
| `DeployError` | [src/sdk_deploy.zig](src/sdk_deploy.zig) | `InsufficientFunds`, `NoUtxos`, `InvalidScript`, `OutOfMemory`, `BuildFailed`, `InvalidFeeRate` |
| `RPCError` | [src/sdk_rpc_provider.zig](src/sdk_rpc_provider.zig) | `TransportError`, `ProtocolError`, `RPCError`, `OutOfMemory`, `InvalidResponse` |
| `InterpreterError` | [src/sdk_anf_interpreter.zig](src/sdk_anf_interpreter.zig) | `MethodNotFound`, `OutOfMemory`; the strict entry points return `StrictError`: `MethodNotFound`, `OutOfMemory`, `AssertionFailure`, `MissingWitness`, `ScriptNumberError`, `NotModelled` |
| `TokenWalletError` | [src/sdk_token_wallet.zig](src/sdk_token_wallet.zig) | `NoUtxos`, `ProviderError`, `SignerError`, `OutOfMemory`, `InsufficientBalance` |

`RunarContract.call` and `.deploy` collapse provider/signer/build
failures into the broader `ContractError` variants (`DeployFailed`,
`CallFailed`, `InsufficientFunds`, ...) so callers can switch on a small
shape:

```zig
const txid = contract.call("increment", &.{}, prov, signer, null) catch |err| switch (err) {
    error.NotDeployed => return runFirstDeploy(),
    error.InsufficientFunds => return promptForFunding(),
    error.CallFailed => return logAndExit(err),
    else => return err,
};
```

When you need finer detail (which provider call failed, what RPC
error was returned), build the call manually with
`buildCallTransaction` + `computeOpPushTx` + `provider.broadcast` and
pattern-match on the underlying error set.

---

## 17. Troubleshooting / FAQ

**`error.ContractError.NoProviderOrSigner`.** A `deploy` / `call` was
made without a provider or signer in either the function arguments or
on the contract via `connect()`. Either pass them explicitly or call
`contract.connect(provider, signer)` once after `init`.

**`error.ContractError.NotDeployed`.** `call` was invoked before `deploy`
or after a stateless call consumed the UTXO. For a fresh deploy, call
`.deploy` first; for a contract that's already on-chain, reconstruct it
with `RunarContract.fromUtxo(allocator, &artifact, utxo)`.

**`error.ContractError.ArgCountMismatch`.** The user-arg count didn't
match the public method's signature minus the auto-injected stateful
parameters (`SigHashPreimage`, `_changePKH`, `_changeAmount`,
`_newAmount`). Inspect `artifact.abi.methods[i].params` — the SDK
expects you to pass values for every param whose `name` is not one of
the four reserved names and whose `type_name` is not `SigHashPreimage`.

**`error.ContractError.InsufficientFunds`.** The signer's address has
no funding UTXOs or not enough satoshis to cover `options.satoshis`
plus the estimated fee. Add UTXOs via `MockProvider.addUtxo`, fund the
real address on regtest, or lower `options.satoshis`.

**`error.ProviderError.NetworkError` from `WhatsOnChainProvider` /
`GorillaPoolProvider` / `RPCProvider`.** No `HttpTransport` was
injected, or the underlying request failed. Initialise a transport
(`CurlHttpTransport` for curl, `StdHttpTransport` for `std.http.Client`)
and call `provider.setTransport(transport.wocTransport())` before any
network-touching method.

**`error.SignerError.InvalidTransaction` from `LocalSigner.sign`.** The
`tx_hex` failed to parse. Confirm the bytes round-trip through `bsvz`'s
`Transaction.parse` — typically the cause is a mismatch between the
varint input/output count headers and the actual element counts.

**Stateful call broadcasts but on-chain validation fails.** Almost
always one of: (1) the artifact's `state_fields` order doesn't match the
runtime contract — re-run the compiler; (2) you supplied
`options.new_state` whose hash doesn't match what the contract method
would compute; (3) the contract uses `addDataOutput` and the SDK's
auto-resolution didn't fire because the artifact was built without ANF
JSON. The wrong-state and underflow tests in
[integration/zig/src/counter_test.zig](../../integration/zig/src/counter_test.zig)
exercise the rejection path explicitly.

**`compileCheckSource` reports `validate` errors.** Common causes: a
property is not assigned in `init`; a non-Rúnar function (e.g.
`std.debug.print`) was called inside a method body; a public method
parameter type isn't a Rúnar primitive. The `messages` slice on the
result names the precise failing property or call.

**`std.testing.environ` undefined when importing the SDK.** The Zig SDK
test runner ([src/test_runner.zig](src/test_runner.zig)) initializes
`std.testing.environ` for you. If you're hosting tests in your own
build, copy that test runner into your project — without it,
`liveHttpEnabled()`-style env-var checks will trap at runtime under Zig
0.16.

**`HttpTransport` fails on macOS with `error.NetworkError`.**
`CurlHttpTransport` shells out to the system `curl` binary, which is
present on all macOS installs. `StdHttpTransport` requires a working
`std.crypto.Certificate.Bundle` — on some macOS versions the system
cert store is harder to enumerate from Zig 0.16. When in doubt, use
`CurlHttpTransport`.

---

## 18. Versioning and stability

This SDK is at **v1.0.0-rc.1** (see [build.zig.zon](build.zig.zon)). Status
of the surface area:

| Surface | Status |
|---------|--------|
| `RunarContract.init` / `.deploy` / `.call` / `.fromUtxo` / `.connect` | **stable** — the on-chain semantics are pinned by the cross-SDK conformance suite |
| `Provider` / `Signer` / `WalletClient` vtables | **stable** — adding methods is a breaking change |
| `MockProvider`, `MockSigner`, `MockWalletClient` | **stable** for tests |
| `WhatsOnChainProvider`, `GorillaPoolProvider`, `RPCProvider`, `WalletProvider` | **stable** API; HTTP transport plumbing may evolve as `std.http.Client` matures |
| `RunarArtifact.fromJson` | **stable** — the JSON schema is shared across all seven SDKs |
| Built-in math / EC / Baby Bear / SLH-DSA / WOTS / Rabin / Blake3 | **stable** for the subset compiled today; new built-ins land additively |
| `prepareCall` / `finalizeCall` / `finalizeCallWithLateArgs` (multi-signer) | available on `RunarContract`; `PreparedCall` and `LateArg` are exported from `root.zig` — see Section 9b |
| `fromTxId` | on the wrapper `generateZig` emits, not on `RunarContract`; `RunarContract.fromUtxo` is the SDK-level entry point |
| `generateZig` typed bindings | available — the wrapper forwards deploy, call, prepare/finalize and reconnect to `RunarContract` and adds typed state accessors (Section 12) |
| `sdk_anf_interpreter.*` low-level API | **public but not pinned** — schema may evolve with the IR |
| `ContractSimulator` (Java SDK feature) | not applicable to Zig — use the off-chain unit-test path in Section 13 instead |

Cross-SDK byte-identity is verified by
[conformance/sdk-output/](../../conformance/sdk-output/) for every
release. Any change that breaks byte-identity is an SDK bug, not an
intentional update.

Zig itself is pre-1.0 and `std` rearranges across releases. This SDK
targets Zig 0.16 and is updated promptly when the language ships
breaking changes; track the project for the supported version when
upgrading.

---

## 19. Links

- Rúnar repository — <https://github.com/icellan/runar>
- Cross-SDK parity matrix — [`RUNAR-SDK-PARITY.md`](../../RUNAR-SDK-PARITY.md)
- Cross-SDK conformance fixtures —
  [conformance/sdk-output/](../../conformance/sdk-output/)
- Sibling SDKs: `packages/runar-sdk` (TypeScript),
  `packages/runar-go`, `packages/runar-rs`, `packages/runar-py`,
  `packages/runar-rb`, `packages/runar-java`
- Zig compiler: `compilers/zig/`
- Zig contract examples: `examples/zig/`
- Zig integration tests: `integration/zig/`
- Counter contract (this README's running example):
  [examples/zig/stateful-counter/Counter.runar.zig](../../examples/zig/stateful-counter/Counter.runar.zig)
- `bsvz` (Bitcoin SV crypto and transaction primitives):
  <https://github.com/b-open-io/bsvz>
- BRC-100 wallet specification:
  <https://brc.dev/100>
- Issues and roadmap: <https://github.com/icellan/runar/issues>

---

## How fund-path tests fail closed in the Zig tier

**This tier has no Bitcoin Script VM, and this section does not pretend
otherwise.** The `bsvz` library's `script/engine.zig` does not compile under the
repo's pinned Zig 0.16 toolchain (`unreachable else prong` at
`engine.zig:1172`), `zig-pkg/` is a gitignored fetch cache rather than an
in-repo source tree, and project policy forbids hand-rolling an interpreter
(root `CLAUDE.md`, "Off-chain Script VM"). So `MockProvider.broadcast` makes
**no claim whatsoever about signature or covenant validity**.

What it *does* do, as of testing-gap remediation Phase A5, is stop being a
record-and-mint sink. It is now fail-closed on every check that is genuinely
available from the serialized bytes — the same checks a real node applies before
it ever reaches script evaluation.

### What runs on every `broadcast`

1. **Structural** — the payload must parse as a Bitcoin transaction. A
   `deadbeef`-style byte string is refused with
   `RejectionReason.not_a_transaction`.
2. **Non-vacuity** — at least one spent outpoint must be known to the provider,
   so the gate can never pass by checking nothing
   (`RejectionReason.nothing_checked`). The TypeScript reference
   (`packages/runar-sdk/src/providers/mock.ts`) accepts a transaction none of
   whose inputs it knows; this tier does not.
3. **Value conservation** — when every input's outpoint is known, outputs may
   not exceed inputs (`RejectionReason.underfunded`). No satoshis from nowhere.
4. **Script-size bound** — every output script stays under
   `MAX_SCRIPT_BYTES`.

`lastValidationReport()` returns a `ValidationReport` whose **`scripts_executed`
field is always 0**. That field exists precisely so the absence of script
execution stays visible in the data, not just in prose. If a Zig ScriptVM ever
lands, extend the struct — do not quietly leave a 0 that readers assume means
"nothing to check".

`lastValidatedInputCount()` reports how many spent outpoints were actually
recognised, so a test can assert its gate is not vacuous. Outputs of an accepted
broadcast are registered as known outpoints, so a chained call spending the
continuation the previous broadcast created is checkable too.

### Where script-level correctness actually comes from in this tier

Since the provider cannot execute Script, the fund-safety burden is carried
**vertically**, not by the mock:

- **Absolute hex pins.** The Zig compiler's output is byte-compared against the
  checked-in `conformance/tests/*/expected-script.hex` goldens, which the other
  six tiers must match byte-for-byte. A Zig-only codegen divergence cannot hide.
- **On-chain integration spends** in `integration/zig`, which broadcast to a
  real node and assert acceptance (and, for negatives, assert the node
  *rejects*).
- **The ANF interpreter** (`src/sdk_anf_interpreter.zig`) for off-chain
  business-logic behaviour.

### The opt-out, and how it is governed

`MockProvider.initAlwaysAck(allocator, network)`,
`disableBroadcastValidation()` and `enableBroadcastValidation(false)` restore
the old behaviour. Every `src/**.zig` that uses one must have an entry in
**`always_ack_allowlist.json`** with a file, a reason and a category;
`src/sdk_always_ack_allowlist_test.zig` fails on unlisted usage **and** on stale
entries, so the list can only shrink. Today exactly one file is listed: the test
that exercises the opt-out surface itself.

### What this caught

`sdk_contract.zig`'s prepare/finalize and terminal-call round-trip tests
injected the contract UTXO straight into the `RunarContract` and never told the
provider about it, so the broadcast gate had nothing to check — the very
vacuity this phase closes. Their comments explicitly leaned on the old
behaviour ("MockProvider does not validate scripts on broadcast") while
broadcasting a fabricated DER signature over constant `0x11…`/`0x22…` bytes.
They now register the spent outpoint, so the structural, non-vacuity and
value-conservation layers really run. The fabricated signature itself remains
unjudgeable in this tier — which is exactly why the claim above is limited to
what it is.

## Wire-protocol primitives

Two things in this SDK are not ergonomics: their **bytes cross a tier boundary**,
so all seven SDKs must produce the same ones. A signature produced here is
verified by a process running another tier's SDK, and a one-byte difference makes
every such signature fail — at runtime, in someone else's process.

**Canonical JSON** is an RFC 8785 (JCS) serializer. Payloads are hashed through
it before signing. Reaching for the language's own JSON encoder instead is the
mistake this section exists to prevent: object key order, number formatting and
string escaping all differ between stdlib encoders, and any of them changes the
hash.

An integer outside `-(2^53-1)..2^53-1` is refused in all seven SDKs, because
TypeScript cannot hold it exactly. `canonicalJson` and `signEnvelope` return `error.UnsafeInteger`
for one, and `verifyEnvelope` refuses a payload that holds one, in any field, with
`envelope-mismatch`. Pass a larger value as a string. The rule is on the text
that is written, so a float such as `1e20` (`100000000000000000000`) is refused
too.

**The signed envelope** is the wire shape used by overlay apps (the
`runar-overlay-express` server, the `runar-react` hooks, and any non-TS overlay
backend). Every SDK must accept the same envelope, produce signatures every other
tier verifies, and return the SAME rejection reason for the same bad envelope —
the reason code is part of the protocol, not a local diagnostic.

Cross-tier interop is pinned by `conformance/sdk-envelope/`: one TS-signed
envelope replayed against every tier's verifier, plus a known-bad envelope per
rejection reason. Any change to envelope code has to round-trip through it.

This tier's API (`src/sdk_envelope.zig`):

| primitive | symbol |
| --- | --- |
| canonical JSON | `canonicalJson(allocator, value) ![]u8` |
| envelope shape | `pub const SignedEnvelope` |
| sign | `signEnvelope(allocator, opts)` / `signEnvelopeWithKey(allocator, opts)` |
| verify | `verifyEnvelope(allocator, opts)` |
