# runar-go

Deploy, call, and interact with compiled Rúnar smart contracts on Bitcoin SV from Go.

The Rúnar Go SDK is the runtime layer that sits between a compiled contract artifact (the JSON output of the Go compiler in `compilers/go`) and the Bitcoin SV blockchain. It owns transaction construction, BIP-143 signing, broadcast, OP_PUSH_TX assembly, contract-state serialization, UTXO selection, and fee estimation. It also exposes the type universe (`runar.Bigint`, `runar.PubKey`, `runar.Sig`, `runar.SmartContract`, `runar.StatefulSmartContract`, etc.) that `.runar.go` source files import so they double as runnable Go code under `go test`.

## Table of Contents

1. [Installation](#1-installation)
2. [Quick start](#2-quick-start)
3. [Core concepts](#3-core-concepts)
4. [Writing a contract](#4-writing-a-contract)
5. [Compiling](#5-compiling)
6. [Deploying contracts](#6-deploying-contracts)
7. [Calling contract methods](#7-calling-contract-methods)
   1. [Single-signer (`Call`)](#71-single-signer-call)
   2. [Multi-signer (`PrepareCall` / `FinalizeCall`)](#72-multi-signer-preparecall--finalizecall)
   3. [BRC-100 wallet signing (`WalletProvider` + `WalletSigner`)](#73-brc-100-wallet-signing-walletprovider--walletsigner)
8. [Stateful contracts](#8-stateful-contracts)
9. [UTXO and fee management](#9-utxo-and-fee-management)
10. [Typed contract bindings (`GenerateGo`)](#10-typed-contract-bindings-generatego)
11. [Testing](#11-testing)
    1. [Off-chain testing](#111-off-chain-testing)
    2. [Integration testing against a regtest node](#112-integration-testing-against-a-regtest-node)
12. [Provider configuration](#12-provider-configuration)
13. [Full API reference](#13-full-api-reference)
14. [Error handling](#14-error-handling)
15. [Troubleshooting / FAQ](#15-troubleshooting--faq)
16. [Versioning and stability](#16-versioning-and-stability)
17. [Links](#17-links)

---

## 1. Installation

```bash
go get github.com/icellan/runar/packages/runar-go
```

The package name on disk is `runar`; the canonical import alias is also `runar`:

```go
import runar "github.com/icellan/runar/packages/runar-go"
```

Requires Go 1.26+. The SDK depends on `github.com/bsv-blockchain/go-sdk` for ECDSA, BIP-143 sighash, and transaction primitives, on `golang.org/x/crypto/ripemd160` for hash160, and on `github.com/icellan/runar/compilers/go` for the frontend wrapper used by `CompileCheck`. The exact dependency list is in [go.mod](go.mod).

> **Supported build path: `go.work`, not standalone `go get`.** `go.mod`'s `require` on `github.com/icellan/runar/compilers/go` and that module's own imports back into this package form a cross-module cycle that, today, is resolved only inside this monorepo's checkout, by the root `go.work` file's `use` directives for both modules. The `go get` command above — and any standalone (`GOWORK=off`) build — is **not** currently supported: the pinned `compilers/go` version is not a published tag, and this module's latest published tag predates `bn254witness` (imported by `compilers/go`'s non-test source, `compiler/groth16_wa.go`) and `sp1fri` (imported only by `compilers/go`'s own test files). If you're working inside this repo, build and test via `go.work` (the default when you `cd` into any workspace member); publishing tags that close the cycle for out-of-tree consumers is tracked separately as N-204.

> Note on terminology used throughout this README: the canonical concepts (Artifact, Contract, Provider, Signer, Wallet, Call, PreparedCall, State, UTXO, Inscription) are defined once in [Section 3](#3-core-concepts) and referred to thereafter.

---

## 2. Quick start

The minimal contract used here is `Counter` — a stateful contract with one `Bigint` field and two methods (`Increment`, `Decrement`). The full contract source is in [`examples/go/stateful-counter/Counter.runar.go`](../../examples/go/stateful-counter/Counter.runar.go); the conformance fixture proving every SDK in the project produces a byte-identical locking script for it lives at [`conformance/sdk-output/tests/stateful-counter/`](../../conformance/sdk-output/tests/stateful-counter).

```go
package main

import (
	"encoding/json"
	"fmt"
	"os"

	runar "github.com/icellan/runar/packages/runar-go"
)

func main() {
	// 1. Load the compiled artifact (JSON produced by the Rúnar Go compiler).
	raw, err := os.ReadFile("Counter.artifact.json")
	if err != nil {
		panic(err)
	}
	var artifact runar.RunarArtifact
	if err := json.Unmarshal(raw, &artifact); err != nil {
		panic(err)
	}

	// 2. Bind constructor args. Counter has one bigint field: count.
	contract := runar.NewRunarContract(&artifact, []interface{}{int64(0)})

	// 3. Provider + signer (mock for local exploration).
	provider := runar.NewMockProvider("regtest")
	provider.AddUtxo("mock-address", runar.UTXO{
		Txid:        "ab" + "00000000000000000000000000000000000000000000000000000000000000",
		OutputIndex: 0,
		Satoshis:    1_000_000,
		Script:      "76a914" + "0000000000000000000000000000000000000000" + "88ac",
	})
	signer := runar.NewMockSigner("", "mock-address")
	contract.Connect(provider, signer)

	// 4. Deploy.
	deployTxid, _, err := contract.Deploy(nil, nil, runar.DeployOptions{Satoshis: 5000})
	if err != nil {
		panic(err)
	}
	fmt.Println("deployed:", deployTxid)

	// 5. Call the increment method (no user args; SDK injects the preimage).
	callTxid, _, err := contract.Call("increment", []interface{}{}, nil, nil, nil)
	if err != nil {
		panic(err)
	}
	fmt.Println("incremented:", callTxid)

	// 6. Read state after the call. (count is the auto-computed new value.)
	fmt.Println("count after call:", contract.GetState()["count"])
}
```

Replace `MockProvider` + `MockSigner` with `RPCProvider` + `LocalSigner` to talk to a real BSV node and a real key. The end-to-end regtest version of this exact flow is in [`integration/go/counter_test.go`](../../integration/go/counter_test.go) and ships with five test cases (increment, chain, decrement, wrong-state rejection, underflow rejection).

---

## 3. Core concepts

These names are used consistently across all seven Rúnar SDKs (TypeScript, Go, Rust, Python, Zig, Ruby, Java).

| Concept | Definition | Go type |
|---|---|---|
| **Artifact** | The compiled contract: locking-script template, ABI, state schema, constructor and code-separator slots, ANF IR. Loaded once from JSON, immutable. | [`RunarArtifact`](sdk_types.go) |
| **Contract** | The runtime object that wraps an artifact + constructor args + state + current UTXO. Knows how to deploy, call, prepare/finalize, and serialize state. | [`RunarContract`](sdk_contract.go) |
| **Provider** | Read/write blockchain interface. Fetches transactions / UTXOs and broadcasts new ones. Pluggable. | [`Provider`](sdk_provider.go) (interface) |
| **Signer** | Key-management interface. Produces compressed pubkey, P2PKH address, and BIP-143 ECDSA signatures over given subscripts. Pluggable. | [`Signer`](sdk_signer.go) (interface) |
| **Wallet** | BRC-100 wallet client (browser/extension wallet) backing a `WalletProvider` + `WalletSigner` pair when the SDK can't hold raw keys. | [`WalletClient`](sdk_wallet.go) (interface) |
| **Call** | A method invocation on a deployed contract: spend the contract UTXO, optionally produce a continuation UTXO, optionally produce data outputs, broadcast. | `RunarContract.Call(...)` |
| **PreparedCall** | The output of the two-pass calling flow: a built-but-unsigned tx hex + per-Sig sighashes that an external signer (hardware wallet, multi-party) can sign offline. | [`PreparedCall`](sdk_types.go) |
| **State** | The mutable Bitcoin-Script-encoded payload after the contract's last `OP_RETURN`. Stateful-contract-only. Encoded with `SerializeState`, decoded with `DeserializeState`. | `map[string]interface{}` |
| **UTXO** | The contract's current on-chain output (txid, vout, satoshis, script). Tracked across deploy → call → call. | [`UTXO`](sdk_types.go) |
| **Inscription** | A 1sat ordinals envelope spliced between the code part and the state section in the locking script. Immutable across state transitions. | [`Inscription`](sdk_ordinals.go) |

A few Go-specific notes that matter for the rest of this README:

- The SDK is **synchronous**. Provider methods make blocking HTTP / RPC calls; signer methods are CPU-bound. Compose them with goroutines + channels if you need concurrency.
- Errors are **Go errors**, never panics — except for a set of programmer-error panics (for example in `NewRunarContract`, `BuildUnlockingScript`, `InsertUnlockingScript`, `BuildP2PKHScript`, `NewGroth16WAContract` and `SerializeState`) and in the mock contract-surface and crypto helpers. [Section 14](#14-error-handling) lists them.
- State values are typed as `map[string]interface{}` because Go has no sum type. The conventional Go runtime encoding is `int64` for `bigint`, `bool` for `bool`, and a hex string for byte types (`PubKey`, `Addr`, `Sha256`, `Ripemd160`, `Point`, `ByteString`).

---

## 4. Writing a contract

A Rúnar contract is a Go struct that embeds either `runar.SmartContract` (stateless) or `runar.StatefulSmartContract` (stateful) and exposes one or more public methods (capitalized Go method names). Public methods are spending entry points; private methods are inlined helpers. The Go compiler (in `compilers/go`) parses the `.runar.go` source, validates the Rúnar subset, type-checks, lowers to ANF and Stack IR, and emits a `RunarArtifact`. Each compiler in the project (TypeScript, Go, Rust, Python, Zig, Ruby, Java) accepts every `.runar.{ts,sol,move,go,rs,py,zig,rb,java}` extension at the parser layer — enforced in CI by the conformance runner's `--parser-only` mode (every tier's `--parse-only` entry runs against every fixture × every declared format, ignoring the `compilers` allowlist which scopes ANF-IR / hex parity ONLY). For fixtures without an opt-out, the compilers also produce byte-identical canonical ANF IR + Bitcoin Script hex (Stack IR is not compared — R-096); a small set of fixtures carry an explicit `compilers` allowlist in `conformance/tests/<name>/source.json` (Go-only crypto codegen — BabyBear / KoalaBear / Poseidon2 / BN254 / Merkle / FRI / SP1 FRI verifier — and a few Java-deferred Stack-IR cases) plus a `compilersJustification` string explaining the scope.

The full Quick Start contract is just 12 effective lines:

```go
package contract

import runar "github.com/icellan/runar/packages/runar-go"

type Counter struct {
	runar.StatefulSmartContract
	Count runar.Bigint
}

func (c *Counter) Increment() {
	c.Count++
}

func (c *Counter) Decrement() {
	runar.Assert(c.Count > 0)
	c.Count--
}
```

`runar.Assert(cond)` is the primary control mechanism — Bitcoin Script `OP_VERIFY` semantics. The compiler auto-injects `checkPreimage` at each public method entry on stateful contracts, and a state-continuation output at exit, so the contract author never writes either by hand. The full language specification is in [`spec/`](../../spec/) and the playground at <https://runar.build> — a hosted site, not in this git tree — compiles snippets to Bitcoin Script in the browser.

---

## 5. Compiling

The Go compiler lives in `compilers/go`. The Go SDK exposes a thin **frontend wrapper** that runs `parse → validate → typecheck → expand fixed arrays → ANF lowering` against a `.runar.go` source file — useful in unit tests to catch contract-level errors before deployment:

```go
import runar "github.com/icellan/runar/packages/runar-go"

func TestCounter_Compile(t *testing.T) {
	if err := runar.CompileCheck("Counter.runar.go"); err != nil {
		t.Fatalf("Rúnar compile check failed: %v", err)
	}
}
```

The test package also needs `func TestMain(m *testing.M) { runar.TestMain(m) }`; `CompileCheck` returns an error without it. See [Off-chain testing](#111-off-chain-testing).

`CompileCheck` only verifies the contract is **valid Rúnar**: it stops after ANF lowering, so the few refusals of stack lowering (a stack deeper than the limit, for example) only show in a full compile. To produce a `RunarArtifact` for deployment, call `compiler.CompileFromSource(path)` from [`compilers/go/compiler`](../../compilers/go/compiler), which runs the whole pipeline (parse, validate, typecheck, fixed-array expansion, ANF lowering, constant folding, stack lowering, emit). It returns the compiler's own `*compiler.Artifact`; serialize it with `compiler.ArtifactToJSON` and unmarshal into `runar.RunarArtifact` to hand it to the SDK, as [`integration/go/helpers/compiler.go`](../../integration/go/helpers/compiler.go) does. The conformance suite in [`conformance/sdk-output/`](../../conformance/sdk-output) verifies that all seven SDK implementations agree byte-for-byte on the deployed locking script for the same artifact + constructor args.

---

## 6. Deploying contracts

Deployment creates a UTXO whose locking script is the contract's full code (with constructor args spliced in at byte offsets specified by `artifact.ConstructorSlots`) followed by `OP_RETURN <serialized state>` for stateful contracts.

```go
contract := runar.NewRunarContract(artifact, []interface{}{int64(0)})

// Connect once; subsequent Deploy/Call calls can pass nil for provider/signer.
contract.Connect(provider, signer)

txid, txData, err := contract.Deploy(nil, nil, runar.DeployOptions{
	Satoshis:      5000,             // value locked in the contract output
	ChangeAddress: "",               // empty = signer.GetAddress()
})
if err != nil {
	return err
}
fmt.Println("contract UTXO at", txid+":0")
```

`Deploy` performs the full sequence: fetch fee rate, fetch funding UTXOs for the signer's address, run the largest-first UTXO selector, build the unsigned deploy transaction, sign every P2PKH input, broadcast, and track the resulting contract UTXO so subsequent `Call`s find it via `c.GetCurrentUtxo()`. If you only want the unsigned tx — for example to stage a hardware-wallet flow — call [`BuildDeployTransaction`](#13-full-api-reference) directly.

The constructor args slice must contain one entry per **grouped** ABI parameter (see `artifact.ABI.Constructor.Params`). Grouped `FixedArray<...>` parameters accept a nested Go slice; the SDK flattens them into the underlying scalar slots before splicing.

---

## 7. Calling contract methods

### 7.1. Single-signer (`Call`)

`Call` is the all-in-one helper for the common case where one signer holds all the keys:

```go
txid, _, err := contract.Call(
	"increment",         // method name (case-sensitive, matches ABI)
	[]interface{}{},     // user-visible args (the SDK injects checkPreimage etc.)
	nil, nil,            // provider/signer; nil falls back to Connect()
	&runar.CallOptions{  // optional per-call overrides
		Satoshis: 4500,
	},
)
```

For each `Sig` user-visible parameter the caller may pass `nil` — the SDK will compute it for the connected signer. The same convention works for `PubKey` (resolves from the signer), `SigHashPreimage` (computed from the BIP-143 preimage), and `ByteString` parameters that look like an `allPrevouts` placeholder.

For stateful contracts the SDK also auto-injects three internal parameters (`_changePKH`, `_changeAmount`, `_newAmount`) and the `SigHashPreimage`. None of these appear in the user-visible args slice — `args` only contains what the original method declared after stripping those four slots.

The set of overrides you can drop into `CallOptions` is in [Section 8](#8-stateful-contracts) and in the API reference; the most common are `Satoshis` (continuation-output value), `ChangeAddress` (override for non-signer change), `NewState` (override the auto-computed new state map for testing), `Outputs` (multi-output continuation), `AdditionalContractInputs` (merge-style multi-input spends), `TerminalOutputs` (final spend with no continuation), and `FundingUtxos` (extra P2PKH inputs for terminal calls).

### 7.2. Multi-signer (`PrepareCall` / `FinalizeCall`)

When the signing key lives outside the SDK process (hardware wallet, M-of-N quorum, browser extension), `Call` is split into two halves:

```go
prepared, err := contract.PrepareCall(
	"transfer",
	[]interface{}{nil /* sig */, recipientAddr},
	provider, signer, // signer is still needed for funding-input P2PKH signs and for the pubkey
	nil,
)
if err != nil {
	return err
}

// prepared.Sighash is the 32-byte BIP-143 hash the external signer must sign.
// prepared.Preimage is the full preimage if the caller wants to recompute.
// prepared.SigIndices lists the args positions that need an external Sig.
sigHex := externalSign(prepared.Sighash) // your hardware wallet etc.

txid, _, err := contract.FinalizeCall(prepared, map[int]string{
	0: sigHex, // arg index 0 was the Sig param
}, provider)
```

Important details:

- `PrepareCall` already signs the **funding** P2PKH inputs and the **additional contract inputs** (when present) using the provided signer. Only the primary contract input's `Sig` parameters are left as 72-byte placeholders — those are the slots in `prepared.SigIndices`.
- `Sighash` is the input-0 BIP-143 SIGHASH_ALL|FORKID digest — `sha256(sha256(BIP-143 preimage))` — that `OP_CHECKSIG` verifies the method's `Sig` argument(s) against; every `Sig` of the method signs this one value. It equals `hash256(Preimage)` only when the method's covenant preimage is itself ALL|FORKID and the method checks the `Sig` against the same part of the locking script as the preimage. A stateless method that calls `checkSig` before `checkPreimage` checks it against the whole script. The compiler records the part for each param in the artifact's `scriptCodeParams`, and the SDK signs that part; a call is refused before anything is built when every path through the method checks two SDK-signed `Sig` params against different parts. When only some paths do (signatures in different branches, some of them passed by the caller), `Call` signs each `Sig` over its own part, and `Sighash` covers the part that the remaining paths need. When those need different parts, it is the digest over the part after the `OP_CODESEPARATOR`, because one value cannot serve both and the SDK does not know the branch. When the part depends on which branch runs, the compiler records nothing for the method, and the SDK behaves as it does for an artifact without the field. An artifact without the field (compiled before it existed) behaves as it did before, so recompile it if a spend is rejected. A stateless `Sig` method without `checkPreimage` has an empty `Preimage` but still gets a `Sighash` (over the full locking script). `Sighash` is empty when there is no covenant preimage and the method has no `Sig`, or when it executes an `OP_CODESEPARATOR` with no covenant preimage and the artifact has no `scriptCodeParams`: the SDK cannot determine the post-separator subscript there, so it hands out no digest rather than a wrong one. External signers ECDSA-sign `Sighash` **directly**, with no further hashing.
- `PreparedCall` has no `OpPushTxSig` field: post-BUG-100 the OP_PUSH_TX signature over the preimage is derived ON-CHAIN (against the well-known `k=1` generator-point key), so there is no spender-supplied signature to inspect.
- Each value of the `signatures` map is hex: strict DER (BIP66) followed by one sighash byte, or an empty string for a check that must fail (the other arm of `checkSig(a, A) || checkSig(b, B)`). `FinalizeCall` refuses any other value before the broadcast, and `prepared` can be finalized again.
- `FinalizeCall` re-injects the real signatures, broadcasts, and returns the same `(txid, *TransactionData, error)` tuple as `Call`.

### 7.3. BRC-100 wallet signing (`WalletProvider` + `WalletSigner`)

For browser-extension wallets that implement BRC-100, the SDK ships a paired `WalletProvider` + `WalletSigner`. The user's wallet holds the private key; the SDK never sees it.

```go
type myBRC100Wallet struct{ /* implements runar.WalletClient */ }

wallet := &myBRC100Wallet{}

signer := runar.NewWalletSigner(runar.WalletSignerOptions{
	ProtocolID: [2]interface{}{2, "my-app"},
	KeyID:      "1",
	Wallet:     wallet,
})

provider := runar.NewWalletProvider(runar.WalletProviderOptions{
	Wallet:     wallet,
	Signer:     signer,
	Basket:     "my-app-utxos",
	FundingTag: "funding",        // defaults to "funding"
	ArcUrl:     "https://arc.gorillapool.io", // optional; default is BSV Broadcaster for Network
	Network:    "mainnet",
})

contract := runar.NewRunarContract(artifact, []interface{}{...})
contract.Connect(provider, signer)

// Standard Deploy / Call flow now uses the wallet for signing:
contract.Deploy(nil, nil, runar.DeployOptions{Satoshis: 5000})
```

The `WalletClient` interface that wallets implement is small (`GetPublicKey`, `CreateSignature`, `CreateAction`, `ListOutputs`); see the full signature in the [API reference](#13-full-api-reference). For wallet-driven deployments where the wallet builds the funding transaction itself, use `RunarContract.DeployWithWallet`:

```go
result, err := contract.DeployWithWallet(&runar.DeployWithWalletOptions{
	Satoshis:    5000,
	Description: "deploy Counter v1",
	Basket:      "my-app",
	Tags:        []string{"contract", "counter"},
})
```

The provider must be a `*WalletProvider` for `DeployWithWallet` to work; otherwise it returns an error.

---

## 8. Stateful contracts

Stateful contracts maintain mutable fields across spends using the OP_PUSH_TX pattern. The SDK manages the chain end-to-end:

1. **Deploy.** The initial state (built from the constructor args plus any `InitialValue` annotations on `StateField` entries) is serialized and appended after `OP_RETURN` in the locking script.
2. **Call.** The SDK computes the new state by running the artifact's ANF IR interpreter on the method body (`anf_interpreter.go`), serializes it, builds a continuation output with the same code part + new state, appends an OP_PUSH_TX preimage push to the unlocking script, and signs.
3. **Read.** `contract.GetState()` returns a copy of the current state map; `ExtractStateFromScript(artifact, scriptHex)` parses state from any locking script directly.

### State auto-computation

For stateful contracts whose method bodies the ANF interpreter can resolve (the vast majority of real-world contracts), the SDK runs the body during `PrepareCall` to derive both the new state and any `this.addDataOutput(...)` outputs. You don't need to pass `NewState` — it's there only as an escape hatch for tests that want to fail-on-purpose by claiming a wrong state, as in [`integration/go/counter_test.go::TestCounter_WrongStateHash_Rejected`](../../integration/go/counter_test.go).

```go
// Auto path: state computed from method body.
contract.Call("increment", []interface{}{}, provider, signer, nil)

// Override path: pin a deliberate state value (will be rejected by the chain
// if it doesn't match what checkPreimage expects).
contract.Call("increment", []interface{}{}, provider, signer, &runar.CallOptions{
	NewState: map[string]interface{}{"count": int64(99)},
})
```

### Multi-output state continuations

Methods that emit multiple state outputs (e.g. `transfer` on a token contract that splits a UTXO) use `CallOptions.Outputs`:

```go
contract.Call("transfer", []interface{}{recipient, amount, sig}, provider, signer, &runar.CallOptions{
	Outputs: []runar.OutputSpec{
		{Satoshis: 1, State: map[string]interface{}{"holder": recipient, "supply": amount}},
		{Satoshis: 1, State: map[string]interface{}{"holder": sender, "supply": remaining}},
	},
})
```

Each `OutputSpec` becomes one continuation output with the contract's code part followed by `OP_RETURN <serialized state>`.

### Additional contract inputs (merge / swap)

For multi-contract-input spends like merge/swap patterns, drop the extra UTXOs into `CallOptions.AdditionalContractInputs`. Each extra input is unlocked with the same method name and (by default) the same arg vector as the primary input, with `OP_PUSH_TX` and `Sig` parameters auto-computed per input. To pass per-input arg overrides, fill `AdditionalContractInputArgs` parallel to `AdditionalContractInputs`.

### Terminal methods

When a contract method burns its UTXO instead of producing a continuation (e.g. an auction settlement that sends value to the winner and seller), use `CallOptions.TerminalOutputs`. With `TerminalOutputs` set, the SDK builds a transaction with **only** the contract UTXO as input (no funding inputs, no change output) — fees come from the contract balance. Pass `FundingUtxos` to add P2PKH funding when the contract balance can't cover the outputs + fee. Without `TerminalOutputs`, a terminal stateful method still spends the contract fully and returns its value, less the fee, to the change address; `Outputs`, `NewState` and `Satoshis` are refused.

A call with `TerminalOutputs` has no change output, so all input value above the outputs is miner fee. The SDK returns an error when that fee is above 50,000 sats and above 10 times the estimate for the transaction's size (at the provider's fee rate, or at 100 sat/KB if that is higher). Add an output for the surplus, use smaller coins, or set `AllowHighFee` to pay the fee on purpose.

### OP_CODESEPARATOR

Stateful contracts have OP_CODESEPARATOR auto-inserted by the compiler. The SDK reads `artifact.CodeSeparatorIndex` (single index, post-constructor-arg-substitution) and `artifact.CodeSeparatorIndices` (the full list, used by some advanced patterns) and computes the BIP-143 sub-script accordingly. `ComputeOpPushTxWithCodeSep` exposes the underlying primitive if you need to drive sighash computation outside the contract path.

---

## 9. UTXO and fee management

The SDK uses a **largest-first** UTXO selector and an **actual-byte-size** fee estimator. Fee rates are in satoshis per KB; the BSV standard relay fee is 100 sat/KB (0.1 sat/byte).

```go
// Pick UTXOs to fund a target output value, accounting for the contract output's size.
selected := runar.SelectUtxos(allUtxos, /*target*/ 5000, /*lockingScriptByteLen*/ 800, /*feeRate*/ 100)

// Estimate deploy fee (P2PKH inputs + contract output + P2PKH change).
fee := runar.EstimateDeployFee(/*numInputs*/ 1, /*lockingScriptByteLen*/ 800, /*feeRate*/ 100)

// Estimate call fee (1 contract input + N P2PKH funding inputs + contract output + change).
fee = runar.EstimateCallFee(/*lockingScriptByteLen*/ 800, /*unlockingScriptByteLen*/ 250, /*numFundingInputs*/ 1, /*feeRate*/ 100)
```

`feeRate` is variadic on all three helpers — omit it to use the default 100 sat/KB. An explicit `0` is a valid rate and gives a fee of 0. The transaction builders return an error for a negative rate; the estimators and `SelectUtxos` cannot, and count it as 100.

To pay with another key's coins, set `FundingSigner`. The SDK looks up the funding coins at that signer's address and signs those inputs with it. You must then also set `ChangeAddress`: the SDK returns an error without it, because the change would otherwise go to an address nobody named. A stateful method pays its change to the same address, so `ChangePubKey` is not needed. A call with `TerminalOutputs` has no change output and needs no `ChangeAddress`.

The provider determines the live fee rate. `MockProvider.SetFeeRate` overrides it for tests; `WhatsOnChainProvider` and `GorillaPoolProvider` both return a hardcoded 100. `WalletProvider.GetFeeRate` returns the value passed to `WalletProviderOptions.FeeRate`, rounded up to a whole sat/KB; `0` there means not set and gives 100, and a negative or non-finite value is an error.

For a step-by-step look at how `Call` builds a transaction, see [`BuildCallTransaction` in sdk_calling.go](sdk_calling.go) — it is the single function that lays out inputs, contract outputs, data outputs, and the change output, and it returns the parsed `*transaction.Transaction` from `go-sdk` so you can inspect or modify before signing.

---

## 10. Typed contract bindings (`GenerateGo`)

`GenerateGo` emits a typed Go wrapper around `RunarContract` for a compiled artifact. The wrapper exposes one Go method per public contract method with concrete Go types in place of `[]interface{}`, hides every compiler-injected parameter (`Sig`, `SigHashPreimage`, `_changePKH`, `_changeAmount`, `_newAmount`), and ships paired `Prepare…` / `Finalize…` methods for any method that takes a `Sig`. You write `counter.Increment(nil, nil, nil)`; the wrapper writes the `c.inner.Call("increment", []interface{}{}, ...)` plumbing for you.

### Generating a wrapper

Programmatic:

```go
import (
    "encoding/json"
    "os"

    runar "github.com/icellan/runar/packages/runar-go"
)

raw, _ := os.ReadFile("artifacts/Counter.json")
var artifact runar.RunarArtifact
_ = json.Unmarshal(raw, &artifact)

src := runar.GenerateGo(&artifact)
_ = os.WriteFile("generated/counter_contract.go", []byte(src), 0o644)
```

Via the CLI (the `runar codegen` command in `runar-cli` lowers TS / Go / Rust / Python / Zig wrappers from a single artifact):

```bash
pnpm exec runar codegen artifacts/Counter.json -o generated/ --lang go
```

The exact template is `goWrapperTemplate` in [`sdk_codegen.go`](sdk_codegen.go).

### Generated wrapper for `Counter` (abridged)

Captured by running `runar.GenerateGo` against the [`stateful-counter` conformance fixture](../../conformance/sdk-output/tests/stateful-counter/input.json) (one `bigint count` field; non-terminal `increment` and `decrement` methods, each with the four compiler-injected params elided):

```go
// Generated by: runar codegen
// Source: Counter
// Do not edit manually.

package main

import (
    "math/big"

    runar "github.com/icellan/runar/packages/runar-go"
)

// CounterStatefulCallOptions configures a state-mutating method call.
type CounterStatefulCallOptions struct {
    Satoshis      int64
    ChangeAddress string
    ChangePubKey  string
    NewState      map[string]interface{}
    Outputs       []runar.OutputSpec
}

func (o *CounterStatefulCallOptions) toCallOptions() *runar.CallOptions { /* ... */ }

// CounterContract is a typed wrapper for the Counter contract.
type CounterContract struct {
    inner *runar.RunarContract
}

// NewCounterContract creates a new CounterContract instance.
func NewCounterContract(artifact *runar.RunarArtifact, Count *big.Int) *CounterContract {
    return &CounterContract{
        inner: runar.NewRunarContract(artifact, []interface{}{Count}),
    }
}

// CounterContractFromTxId reconnects to an existing contract UTXO.
func CounterContractFromTxId(artifact *runar.RunarArtifact, txid string, outputIndex int, provider runar.Provider) (*CounterContract, error) { /* ... */ }

func (c *CounterContract) Connect(provider runar.Provider, signer runar.Signer) { c.inner.Connect(provider, signer) }
func (c *CounterContract) Deploy(provider runar.Provider, signer runar.Signer, options runar.DeployOptions) (string, *runar.TransactionData, error) {
    return c.inner.Deploy(provider, signer, options)
}
func (c *CounterContract) GetLockingScript() string                  { return c.inner.GetLockingScript() }
func (c *CounterContract) Contract() *runar.RunarContract            { return c.inner }

// Increment calls the increment method on the contract.
func (c *CounterContract) Increment(provider runar.Provider, signer runar.Signer, options *CounterStatefulCallOptions) (string, *runar.TransactionData, error) {
    return c.inner.Call("increment", []interface{}{}, provider, signer, options.toCallOptions())
}

// Decrement calls the decrement method on the contract.
func (c *CounterContract) Decrement(provider runar.Provider, signer runar.Signer, options *CounterStatefulCallOptions) (string, *runar.TransactionData, error) {
    return c.inner.Call("decrement", []interface{}{}, provider, signer, options.toCallOptions())
}
```

`Count` is the only constructor argument that survives into the public surface. The four injected params on each method (`_changePKH`, `_changeAmount`, `_newAmount`, `txPreimage`) are dropped from the user-facing signature and substituted internally by `RunarContract.Call`. Counter has no `Sig` params on any public method, so the generator emits no `PrepareIncrement` / `FinalizeIncrement` pair — those only appear for methods with at least one `Sig` parameter (e.g. P2PKH's `Unlock(sig Sig, pubKey PubKey)`).

The wrapper does not emit per-field state accessors today (TS has `counter.contract.state.count`, Java has `counter.count()` — Go does not). Read state through the underlying `RunarContract`:

```go
count := counter.Contract().GetState()["count"]   // interface{}, holds an int64 / *big.Int / string
```

### Direct SDK vs. typed wrapper

The wrapper's payoff is small for a 2-method contract and large for a 20-method one. Side-by-side for `Counter`:

```go
// Direct SDK
contract := runar.NewRunarContract(&artifact, []interface{}{int64(0)})
contract.Connect(provider, signer)
_, _, _ = contract.Deploy(nil, nil, runar.DeployOptions{Satoshis: 5000})
_, _, _ = contract.Call("increment", []interface{}{}, nil, nil, nil)
_, _, _ = contract.Call("increment", []interface{}{}, nil, nil, nil)
fmt.Println(contract.GetState()["count"]) // 2

// Typed wrapper
counter := NewCounterContract(&artifact, big.NewInt(0))
counter.Connect(provider, signer)
_, _, _ = counter.Deploy(nil, nil, runar.DeployOptions{Satoshis: 5000})
_, _, _ = counter.Increment(nil, nil, nil)
_, _, _ = counter.Increment(nil, nil, nil)
fmt.Println(counter.Contract().GetState()["count"]) // 2
```

Two things move at compile time once you have the wrapper: misspelled method names (`contract.Call("incremnet", …)` becomes `counter.Incremnet(…)` — undefined identifier), and wrong arg arity / arg type on a real method (you can no longer pass two args to a one-arg method, and you can no longer pass an `int` where the artifact expects a `*big.Int`).

### Type mapping

| Rúnar type | Generated Go type |
|---|---|
| `bigint` | `*big.Int` |
| `boolean` | `bool` |
| `Sig`, `PubKey`, `ByteString`, `Addr`, `Ripemd160`, `Sha256`, `Point`, `SigHashPreimage` | `string` (hex) |
| anything else | `interface{}` |

Method names are converted to Go PascalCase (`releaseBySeller` → `ReleaseBySeller`); collisions with reserved names (`Connect`, `Deploy`, `Contract`, `GetLockingScript`) are escaped by prefixing `Call` (so a contract method literally named `connect` becomes `CallConnect` on the wrapper).

---

## 11. Testing

### 11.1. Off-chain testing

A `.runar.go` source file is **also a runnable Go file** because the `runar` package provides Go runtime types (`Int`, `Bigint`, `Bool`, `ByteString`, `PubKey`, ...), the base structs (`SmartContract`, `StatefulSmartContract`), and a set of mock + real crypto helpers that match the on-chain semantics. This means you can unit-test contract business logic with `go test`:

```go
// Gives the operators in this package's contracts Bitcoin Script semantics.
func TestMain(m *testing.M) { runar.TestMain(m) }

func TestCounter_Increment(t *testing.T) {
	c := &Counter{Count: 0}
	c.Increment()
	if c.Count != 1 {
		t.Errorf("expected Count=1, got %d", c.Count)
	}
}

func TestCounter_DecrementAtZero_Fails(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected assertion failure")
		}
	}()
	c := &Counter{Count: 0}
	c.Decrement()
}

func TestCounter_Compile(t *testing.T) {
	if err := runar.CompileCheck("Counter.runar.go"); err != nil {
		t.Fatalf("Rúnar compile check failed: %v", err)
	}
}
```

What the package does for crypto in test mode (be honest about this):

- `runar.Hash160`, `runar.Hash256`, `runar.Sha256`, `runar.Ripemd160Func` compute **real** hashes.
- `runar.CheckSig` performs **real ECDSA verification** against `runar.TestMessageDigest` (the SHA-256 of `runar-test-message-v1`). Pair it with `runar.SignTestMessage(privKeyHex)` to produce a sig that verifies under the corresponding pubkey.
- `runar.CheckMultiSig` performs real ordered multi-sig verification using the same `TestMessageDigest`.
- `runar.CheckPreimage` always returns `true`. Real preimage verification needs a full transaction context that the unit-test harness does not have.
- `runar.VerifyRabinSig`, `runar.VerifyWOTS`, `runar.VerifySLHDSA_SHA2_*` perform **real** Rabin / WOTS+ / SLH-DSA verification. The 128s/128f SLH-DSA sets are FIPS 205; the 192/256 sets are SHA-256-only, not FIPS 205 (FIPS 205 needs SHA-512 there and Bitcoin Script has none, #137), so a standard 192/256 signature will not verify.
- `runar.VerifySP1FRI` is the Go-only intrinsic name for SP1 v6.0.2 STARK / FRI proof verification. It is **refused at compile time in v1** (F-007): the Go compiler rejects every contract that calls `verifySP1FRI`, with no override, because the verifier body is not implemented. In Go test mode the native function is a mock that returns `true` and verifies nothing. See the doc comment on `VerifySP1FRI` in [`runar.go`](runar.go) for the signature and `docs/sp1-fri-verifier.md` (§8.0) for what is missing.
- The `Extract*` family of preimage helpers (`ExtractAmount`, `ExtractLocktime`, `ExtractOutputHash`, `ExtractVersion`, `ExtractSequence`, `ExtractHashPrevouts`, `ExtractOutpoint`) return deterministic test-mode values so business-logic assertions can be exercised without a real preimage.
- Three deterministic test key pairs are exported as package-level vars: `runar.Alice`, `runar.Bob`, `runar.Charlie`. Use them when writing contracts that involve signatures.

The off-chain interpreter that the SDK uses to derive new state for stateful contracts (`ComputeNewState`, `ComputeNewStateAndDataOutputs`) lives in [`anf_interpreter.go`](anf_interpreter.go). It evaluates the artifact's ANF IR with mocked crypto and is used by `PrepareCall` to compute the continuation state without round-tripping through the chain.

Go's integer operators are not Script's: `5 & 256` is 0 in Go and aborts on chain. `runar.TestMain` rebuilds the test
binary from a copy of the package's `.runar.go` files in which `<< >> & | ^`, arithmetic and comparisons follow the
compiled script. Without it `runar.Assert` panics and `runar.CompileCheck` returns an error. It refuses `go test -cover`,
because Go's coverage tool ignores the rewritten files, and it refuses a `go test -c` binary that runs outside its package
directory. See [Native operators are not Script operators](../../docs/testing-guide.md#native-operators-are-not-script-operators).

### 11.2. Integration testing against a regtest node

The reference end-to-end test for `Counter` is [`integration/go/counter_test.go`](../../integration/go/counter_test.go). It exercises five paths against a real BSV regtest node:

1. Deploy + increment.
2. Deploy + increment + increment (state chain).
3. Deploy + increment + decrement.
4. Deploy + increment with deliberate wrong state — expects rejection.
5. Deploy + decrement from zero — expects rejection (the contract's `assert(count > 0)`).

The integration suite uses `RPCProvider` (or `NewRegtestRPCProvider` for auto-mining) and the helpers in [`integration/go/helpers/`](../../integration/go/helpers) to fund wallets and sign with the test SDK. The same harness ships in [`integration/`](../../integration) for all seven SDKs.

The cross-SDK conformance suite at [`conformance/sdk-output/`](../../conformance/sdk-output) verifies that all 7 SDKs produce **byte-identical deployed locking scripts** for the same artifact + constructor args. The `stateful-counter` test case is one of 94 fixtures.

---

## 12. Provider configuration

### `MockProvider`

In-memory provider for unit tests. No network, no broadcast. Records every broadcast for assertions.

```go
provider := runar.NewMockProvider("regtest") // network: "mainnet", "testnet", "regtest"

provider.AddUtxo("address-string", runar.UTXO{
	Txid: "...", OutputIndex: 0, Satoshis: 100_000, Script: "76a914...88ac",
})
provider.AddTransaction(&runar.TransactionData{Txid: "...", Outputs: []runar.TxOutput{...}, Raw: "..."})
provider.AddContractUtxo("scripthash-hex", &runar.UTXO{...})

provider.SetFeeRate(50)               // override default 100 sat/KB
broadcasts := provider.GetBroadcastedTxs() // raw hex of every Broadcast() call
```

`MockProvider.Broadcast` returns a deterministic fake txid derived from the raw tx hex.

### `RPCProvider`

Talks to a Bitcoin node over JSON-RPC.

```go
provider := runar.NewRPCProvider("http://127.0.0.1:18332", "rpcuser", "rpcpass")

// Or, for regtest with auto-mine after every broadcast:
provider := runar.NewRegtestRPCProvider("http://127.0.0.1:18332", "rpcuser", "rpcpass")
```

The user and password go over plain `http://` only to a loopback host: `localhost`, `127.0.0.0/8` or `[::1]`. For any
other host use an `https://` URL, or tunnel the node's RPC port to localhost; the call is refused before a connection opens. A
URL with `user:pass@` in it is refused, and redirects are not followed.

The RPC provider implements all `Provider` methods over `getrawtransaction`, `sendrawtransaction`, `listunspent`, `gettxout`, etc.

### `WhatsOnChainProvider`

```go
provider, err := runar.NewWhatsOnChainProvider("mainnet") // or "testnet"
```

The network must be exactly `"mainnet"` or `"testnet"`. Any other value — including the empty string — returns an error rather than defaulting, so a typo can never silently point the SDK at live mainnet.

Wraps the public WhatsOnChain API at `https://api.whatsonchain.com/v1/bsv/{main,test}`. WoC's UTXO list response has no locking scripts, so `GetUtxos` fetches each UTXO's transaction from `/tx/{txid}/hex`, checks that it hashes to the txid and that the listed output and value exist, and returns the real `Script`. It returns an error rather than an empty script (F-040).

### `GorillaPoolProvider`

```go
provider, err := runar.NewGorillaPoolProvider("mainnet") // or "testnet"
```

The network must be exactly `"mainnet"` or `"testnet"`; any other value returns an error rather than defaulting.

Wraps the GorillaPool 1sat Ordinals API. In addition to the `Provider` interface this provider exposes ordinal-specific methods: `GetInscriptionsByAddress`, `GetInscription`, `GetBSV20Balance`, `GetBSV20Utxos`, `GetBSV21Balance`, `GetBSV21Utxos`.

### `WalletProvider`

BRC-100 wallet-backed provider — see [Section 7.3](#73-brc-100-wallet-signing-walletprovider--walletsigner).

---

## 13. Full API reference

Every exported symbol in package `runar`. Sorted alphabetically. Source links point to the file the symbol lives in.

#### `Addr`

```go
type Addr = ByteString
```

20-byte address (typically `Hash160` of a public key). [runar.go](runar.go).

#### `AssertGroth16WitnessAssisted`

```go
func AssertGroth16WitnessAssisted()
```

**Refused by the compiler** (GK-BUG-006): this raw witness-assisted Groth16 verifier never sees the public inputs, so it accepts an honest proof of any statement the spender picks. Use `AssertGroth16WitnessAssistedWithMSM`. Has no Go runtime effect. [bn254.go](bn254.go).

#### `AssertGroth16WitnessAssistedWithMSM`

```go
func AssertGroth16WitnessAssistedWithMSM()
```

Marker intrinsic recognised by the compiler to start a Mode-3 witness-assisted Groth16 verifier preamble that recomputes the public-input multi-scalar multiplication on-chain, binding the proof to the five witness scalars. The method must still fix public inputs 0 (program verifying-key hash), 2 (exit code) and 3 (vk root), each with `pinnedPublicInputs` in the vk.json or a `Groth16PublicInput(i)` assertion in its body; leaving one open is a compile error. See "Pinning public inputs" in [compilers/go/README.md](../../compilers/go/README.md). Has no Go runtime effect. [bn254.go](bn254.go).

#### `Assert`

```go
func Assert(cond bool)
```

Panics if `cond` is false. Compiles to `OP_VERIFY` in Bitcoin Script. The primary control mechanism in Rúnar contracts. [runar.go](runar.go).

#### `BSV20Deploy` / `BSV20Mint` / `BSV20Transfer`

```go
func BSV20Deploy(tick, max string, lim, dec *string) *Inscription
func BSV20Mint(tick, amt string) *Inscription
func BSV20Transfer(tick, amt string) *Inscription
```

Build BSV-20 (v1, tick-based) ordinals inscriptions. `lim`/`dec` are optional — pass `nil` to omit. Returns a ready-to-attach `*Inscription`. [sdk_ordinals.go](sdk_ordinals.go).

#### `BSV21DeployMint` / `BSV21Transfer`

```go
func BSV21DeployMint(amt string, dec, sym, icon *string) *Inscription
func BSV21Transfer(id, amt string) *Inscription
```

Build BSV-21 (v2, ID-based) ordinals inscriptions. [sdk_ordinals.go](sdk_ordinals.go).

#### `Bigint`

```go
type Bigint = int64
```

The Rúnar runtime integer type. Backed by `int64` because Go has no operator overloading: a `*big.Int` alias would take `+` and `<` away from contract source, and would silently turn `==` into pointer identity. Rúnar's `bigint` itself is arbitrary precision, as is the emitted Script — so for values that can exceed 2^63, in contract source as well as in Go-mock tests, use [`BigintBig`](#bigintbig) and the [operator helpers](#bigintbigadd--sub--mul--mod--div--less--lesseq--greater--greatereq--equal--notequal). Both type names lower to the same `bigint` primitive and emit the same Script. Nothing in this package narrows into `Bigint` silently: `Pow`, `MulDiv`, `PercentOf`, `Sqrt`, `Bin2Num`, `Num2Bin` and `Bn254FieldNegP` panic rather than truncate. [runar.go](runar.go).

#### `BigintBig`

```go
type BigintBig = *big.Int
```

Arbitrary-precision integer. Use it for any value that can exceed `int64` — 256-bit secp256k1 coordinates (`EcPointX`, `EcPointY`, `EcMakePoint`), NIST P-256/P-384 scalars, BN254 field elements, gnark-generated Groth16 fixtures. It is a contract-source type, not only a test type: the `.runar.go` parsers map `runar.BigintBig` to the same `bigint` primitive as `runar.Bigint`, so the emitted Script is unchanged. Pair with the operator helpers below and with the `*Big`-suffixed BN254 helpers. [runar.go](runar.go).

#### `BigintBigAdd` / `Sub` / `Mul` / `Mod` / `Div` / `Less` / `LessEq` / `Greater` / `GreaterEq` / `Equal` / `NotEqual`

```go
func BigintBigAdd(a, b *big.Int) *big.Int
// ... (eleven helpers)
```

Operator helpers for `BigintBig`-typed contract fields. The Go-contract DSL rewrites calls like `runar.BigintBigLess(a, b)` into the equivalent Script comparison node. nil operands are treated as zero. [runar.go](runar.go).

#### `Bin2Num` / `Bin2NumBig`

```go
func Bin2Num(data ByteString) int64
func Bin2NumBig(data ByteString) *big.Int
```

Decode a Bitcoin Script little-endian sign-magnitude byte string into an integer. Inverse of `Num2Bin`. The non-`Big` variant **panics** on a value outside `int64` rather than returning its low 64 bits; the boundary is the decoded VALUE, not the push width, so a 16-byte push of `1000` decodes fine. [runar.go](runar.go).

#### `Pack` / `Unpack`

```go
func Pack(n int64) ByteString
func Unpack(data ByteString) int64
```

`Pack` returns the minimal script-number encoding of `n` (`0` is the empty string); `Unpack` is `Bin2Num`. [runar.go](runar.go).

#### `Blake3Compress` / `Blake3Hash`

```go
func Blake3Compress(chainingValue, block ByteString) ByteString
func Blake3Hash(message ByteString) ByteString
```

Real BLAKE3 helpers. `Blake3Compress` runs the BLAKE3 single-block compression with `blockLen=64`, `counter=0`, `flags=11` over a 32-byte chaining value and 64-byte block. `Blake3Hash` zero-pads a message of up to 64 bytes and uses the real message length as `blockLen` (with the BLAKE3 IV, `counter=0`, `flags=11`), so it matches standard BLAKE3 for those lengths and equals `Blake3Compress(IV, message)` only for a 64-byte message. Both produce a 32-byte little-endian digest that matches the on-chain codegen byte-for-byte. The compiled Script emits the equivalent ~10,000-opcode BLAKE3 verifier. [runar.go](runar.go).

#### `Bn254FieldAdd` / `Sub` / `Mul` / `Inv` / `Neg` / `NegP` (and `*P` byte-array variants)

Real BN254 field arithmetic over the prime `21888242871839275222246405745257275088696311157297823662689037894645226208583`. [bn254.go](bn254.go).

#### `Bn254G1Add` / `ScalarMul` / `Negate` / `OnCurve` (and `*P` `Point`-typed variants)

Real BN254 G1 group operations. The all-zero 64-byte point is the point at infinity: adding it returns the other operand. `Bn254G1ScalarMul` panics, as the compiled script aborts, unless its point is on the curve or is the point at infinity. The `*P` variants take and return `Point` (`ByteString` of `x[32]||y[32]`); the non-`P` variants take raw `[]byte`. [bn254.go](bn254.go).

#### `Bn254G2FromGnark` / `Bn254Fp12FromGnark`

Convert gnark-crypto's BN254 G2 / Fp12 element layouts into the Rúnar Go-mock's flat `*big.Int` representation. [bn254.go](bn254.go).

#### `Bn254MultiPairing4` / `Bn254MultiPairing3`

Real BN254 multi-pairing helpers used by Groth16 verifier mocks. [bn254.go](bn254.go).

#### `Bool`

```go
type Bool = bool
```

[runar.go](runar.go).

#### `BuildCallOptions`

```go
type BuildCallOptions struct {
	ContractOutputs          []ContractOutput
	AdditionalContractInputs []AdditionalContractInput
	DataOutputs              []ContractOutput
}
```

Optional knobs for `BuildCallTransaction`. [sdk_calling.go](sdk_calling.go).

#### `BuildCallTransaction`

```go
func BuildCallTransaction(
	currentUtxo UTXO,
	unlockingScript string,
	newLockingScript string,
	newSatoshis int64,
	changeAddress string,
	changeScript string,
	additionalUtxos []UTXO,
	feeRate int64,
	opts ...*BuildCallOptions,
) (tx *transaction.Transaction, inputCount int, changeAmount int64)
```

Build a method-call transaction. Returns the parsed `go-sdk` transaction (with the primary unlocking script already placed), the total input count, and the change amount. Does not sign, does not broadcast. [sdk_calling.go](sdk_calling.go).

#### `BuildDeployTransaction`

```go
func BuildDeployTransaction(
	lockingScript string,
	utxos []UTXO,
	satoshis int64,
	changeAddress string,
	changeScript string,
	feeRate ...int64,
) (tx *transaction.Transaction, inputCount int, err error)
```

Build an unsigned deploy transaction. Returns `error` if the funding inputs don't cover `satoshis + fee`. Variadic `feeRate` defaults to 100 sat/KB. [sdk_deployment.go](sdk_deployment.go).

#### `BuildInscriptionEnvelope`

```go
func BuildInscriptionEnvelope(contentType, data string) string
```

Build a 1sat ordinals envelope as hex (no-op `OP_FALSE OP_IF ... OP_ENDIF` block). `contentType` is the MIME type, `data` is hex-encoded content. [sdk_ordinals.go](sdk_ordinals.go).

#### `BuildP2PKHScript`

```go
func BuildP2PKHScript(address string) string
```

Build a P2PKH locking script from an address, raw 20-byte pubkey hash hex, or a 33/65-byte compressed/uncompressed public key hex. **Panics** on an invalid input. [sdk_deployment.go](sdk_deployment.go).

#### `ByteString`

```go
type ByteString string
```

The base byte-sequence type. Backed by `string` so `==` works for equality (matching Rúnar's `===` semantics). All other byte types are aliases or wrappers around `ByteString`. [runar.go](runar.go).

#### `Cat`

```go
func Cat(a, b ByteString) ByteString
```

Byte concatenation; compiles to `OP_CAT`. [runar.go](runar.go).

#### `CheckMultiSig`

```go
func CheckMultiSig(sigs []Sig, pks []PubKey) bool
```

Real ordered multi-sig verification matching `OP_CHECKMULTISIG` semantics (1:1 ordered pairing). [runar.go](runar.go).

#### `CheckPreimage`

```go
func CheckPreimage(preimage SigHashPreimage) bool
```

Always returns `true` in Go test mode. The compiled Script does the real check. [runar.go](runar.go).

#### `CheckSig`

```go
func CheckSig(sig Sig, pk PubKey) bool
```

Real ECDSA verification against `TestMessageDigest`. Pair with `SignTestMessage` to produce sigs that verify. [runar.go](runar.go).

#### `Clamp`

```go
func Clamp(value, lo, hi int64) int64
```

Returns `value` clamped to `[lo, hi]`. [runar.go](runar.go).

#### `CompileCheck`

```go
func CompileCheck(contractFile string) error
```

Run the Rúnar compiler up to ANF lowering (parse → validate → typecheck → expand fixed arrays → ANF lowering) on a contract source file. Auto-dispatches on extension across all nine `.runar.{ts,sol,move,go,rs,py,zig,rb,java}` formats. Returns `error` on any frontend failure with a colon-joined list of issues. [compile_check.go](compile_check.go).

`CompileCheck` has no vk.json. A method that calls `AssertGroth16WitnessAssistedWithMSM` and needs `pinnedPublicInputs` in the vk.json to bind its statement is therefore refused here ("does not bind the proved statement"), even though the compiler accepts it with `--groth16-wa-vk` / `CompileOptions.Groth16WAVKey`. Check such a contract with `CompileCheckWithGroth16VK`.

#### `CompileCheckWithGroth16VK`

```go
func CompileCheckWithGroth16VK(contractFile, vkPath string) error
```

`CompileCheck` with the SP1-format Groth16 vk.json the contract will be compiled with. The vk.json is loaded and validated the same way `--groth16-wa-vk` loads it (an unreadable or malformed file is an error), and each `pinnedPublicInputs` entry counts as fixing that slot for every `AssertGroth16WitnessAssistedWithMSM` method. Slots 0, 2 and 3 must each be fixed, by a pin or in the method body; a method that leaves one open is refused. [compile_check.go](compile_check.go).

#### `ComputeNewState` / `ComputeNewStateAndDataOutputs`

```go
func ComputeNewState(
	anf *ANFProgram,
	methodName string,
	currentState map[string]interface{},
	args map[string]interface{},
	constructorArgs []interface{},
) (map[string]interface{}, error)

func ComputeNewStateAndDataOutputs(
	anf *ANFProgram,
	methodName string,
	currentState map[string]interface{},
	args map[string]interface{},
	constructorArgs []interface{},
) (map[string]interface{}, []ContractOutput, []ContractOutput, []OrderedOutput, error)
```

Run the artifact's ANF IR interpreter to derive the post-call state without round-tripping through the chain. `ComputeNewStateAndDataOutputs` returns, in order: the new state, the `addDataOutput` entries, the `addRawOutput` entries, the ordered list of state-continuation and raw outputs in source order (`[]OrderedOutput`, which keeps how the two kinds interleave), and an error. Used internally by `PrepareCall`; useful for off-chain dry-runs. Returns `error` if the method name is not found in the ANF. [anf_interpreter.go](anf_interpreter.go).

#### `ComputeOpPushTx` / `ComputeOpPushTxWithCodeSep`

```go
func ComputeOpPushTx(txHex string, inputIndex int, subscript string, satoshis int64) ([]byte, []byte, error)
func ComputeOpPushTxWithCodeSep(txHex string, inputIndex int, subscript string, satoshis int64, codeSeparatorIndex int) ([]byte, []byte, error)
```

Compute the OP_PUSH_TX DER signature (signed with the well-known `k=1` private key, low-S enforced) and the BIP-143 preimage for a contract input. The `*WithCodeSep` variant honours an OP_CODESEPARATOR at the given byte offset; pass `-1` for "no code separator". Returns `error` on parse failure or out-of-range input index. [sdk_oppushtx.go](sdk_oppushtx.go).

#### `ConstructorSlot` / `CodeSepIndexSlot`

```go
type ConstructorSlot struct {
	ParamIndex int `json:"paramIndex"`
	ByteOffset int `json:"byteOffset"`
}
type CodeSepIndexSlot struct {
	ByteOffset   int `json:"byteOffset"`
	CodeSepIndex int `json:"codeSepIndex"`
}
```

Slot metadata embedded in `RunarArtifact` so the SDK knows where to splice constructor args and code-separator index placeholders. [sdk_types.go](sdk_types.go).

#### `ContractOutput`

```go
type ContractOutput struct {
	Script   string
	Satoshis int64
}
```

Output spec for `BuildCallOptions`. [sdk_calling.go](sdk_calling.go).

#### `DataOutputs` (on `StatefulSmartContract`)

```go
func (s *StatefulSmartContract) DataOutputs() []OutputSnapshot
```

Returns data outputs recorded by `AddDataOutput` during the last test invocation. [runar.go](runar.go).

#### `DecodePushData`

```go
func DecodePushData(hex string, offset int) (string, int, error)
```

Decode the push-data element at the given hex offset. Returns the pushed bytes (hex) and the total hex chars consumed. Fails closed (C2): a truncated payload, a truncated `OP_PUSHDATA{1,2,4}` length prefix, or a byte that is not a push opcode returns an error rather than a short/empty value. [sdk_state.go](sdk_state.go).

#### `DecodeScriptInt`

```go
func DecodeScriptInt(hex string) int64
```

Decode a minimally-encoded Bitcoin Script integer from hex. [sdk_state.go](sdk_state.go).

#### `DeployOptions`

```go
type DeployOptions struct {
	Satoshis      int64
	ChangeAddress string
}
```

[sdk_types.go](sdk_types.go).

#### `DeployWithWalletOptions` / `DeployWithWalletResult`

```go
type DeployWithWalletOptions struct { Satoshis int64; Description, Basket string; Tags []string; AcknowledgeUnsound []string }
type DeployWithWalletResult struct { Txid, RawTx string }
```

[sdk_wallet.go](sdk_wallet.go).

#### `DeserializeState`

```go
func DeserializeState(fields []StateField, scriptHex string) (map[string]interface{}, error)
```

Decode state values from a hex-encoded data section (the bytes after `OP_RETURN`). Fails closed (C2): the blob must describe EXACTLY the artifact's `StateFields` — a field running past the end, or any byte left over after the last field, is an error, never a default value. [sdk_state.go](sdk_state.go).

#### `Divmod` / `Gcd` / `GcdBig` / `Log2` / `Log2Big`

Builtin math helpers; map to compiler intrinsics. `GcdBig` panics when the operands need more than 256 Euclid rounds, where the compiled script aborts. [runar.go](runar.go).

#### `EcAdd` / `EcMul` / `EcMulGen` / `EcNegate` / `EcOnCurve` / `EcModReduce` / `EcEncodeCompressed` / `EcMakePoint` / `EcPointX` / `EcPointY`

Real secp256k1 arithmetic for off-chain testing. In compiled Script these map to EC codegen opcodes. EC constants (`EC_P`, `EC_N`, `EC_G`) live in the language layer (`runar-lang/src/ec.ts`). [ec.go](ec.go).

#### `EncodePushData`

```go
func EncodePushData(dataHex string) string
```

Wrap a hex-encoded byte string in the minimal Bitcoin Script push-data opcode (direct push, OP_PUSHDATA1/2/4). [sdk_state.go](sdk_state.go).

#### `EncodeScriptInt`

```go
func EncodeScriptInt(n int64) string
```

Encode an integer in push-data format for state serialization. [sdk_state.go](sdk_state.go).

#### `EnvelopeBounds`

```go
type EnvelopeBounds struct { StartHex, EndHex int }
```

Hex-char offsets bounding a 1sat ordinals envelope inside a script. [sdk_ordinals.go](sdk_ordinals.go).

#### `EstimateCallFee` / `EstimateDeployFee`

```go
func EstimateCallFee(lockingScriptByteLen, unlockingScriptByteLen, numFundingInputs int, feeRate ...int64) int64
func EstimateDeployFee(numInputs int, lockingScriptByteLen int, feeRate ...int64) int64
```

Fee estimators. Variadic `feeRate` defaults to 100 sat/KB. [sdk_deployment.go](sdk_deployment.go).

#### `ExternalSigner`

```go
type ExternalSigner struct { /* unexported */ }
func NewExternalSigner(pubKeyHex, address string, signFn SignFunc) *ExternalSigner
```

`Signer` implementation that delegates `Sign` to a caller-provided callback. Useful when keys live in a custom HSM / wallet daemon you do not want to ship as a `WalletClient`. [sdk_signer.go](sdk_signer.go).

#### `Extract*` (preimage helpers)

```go
func ExtractAmount(p SigHashPreimage) int64
func ExtractHashPrevouts(p SigHashPreimage) Sha256Digest
func ExtractHashSequence(p SigHashPreimage) Sha256Digest
func ExtractLocktime(p SigHashPreimage) int64
func ExtractOutpoint(p SigHashPreimage) ByteString
func ExtractOutputHash(p SigHashPreimage) Sha256Digest
func ExtractPrevOutputScript(inputIndex int64, expectedScriptHash ByteString, prefixLen ...int64) ByteString
func ExtractScriptCode(p SigHashPreimage) ByteString
func ExtractSequence(p SigHashPreimage) int64
func ExtractVersion(p SigHashPreimage) int64
```

Test-mode preimage accessors. They ignore the preimage and return placeholder values, not those of a real transaction (`ExtractAmount` 10000, `ExtractVersion` 1, `ExtractLocktime` 0 or what `SetMockLocktime` set, `ExtractSequence` 0xfffffffe or what `SetMockSequence` set, `ExtractOutpoint` 36 zero bytes, `ExtractScriptCode` empty, and fixed hashes for `ExtractHashPrevouts` / `ExtractHashSequence`), with one exception: `ExtractOutputHash` reads the 32-byte hashOutputs field from the end of the preimage you pass, and returns 32 zero bytes when the preimage is shorter than 40 bytes. `ExtractPrevOutputScript` returns the script set with `SetMockPrevOutputScript` and panics when it does not hash to the expected value. The compiled Script implements the real BIP-143 substring extractions. [runar.go](runar.go).

#### `ExtractConstructorArgs`

```go
func ExtractConstructorArgs(artifact *RunarArtifact, scriptHex string) map[string]interface{}
```

Walk an on-chain locking script using `artifact.ConstructorSlots` and decode each constructor arg. [sdk_script_utils.go](sdk_script_utils.go).

#### `ExtractStateFromScript`

```go
func ExtractStateFromScript(artifact *RunarArtifact, scriptHex string) (map[string]interface{}, error)
```

Read state from a full locking script hex. Returns `nil` if the artifact has no state fields or no recognizable state section. [sdk_state.go](sdk_state.go).

#### `FindInscriptionEnvelope` / `ParseInscriptionEnvelope` / `StripInscriptionEnvelope`

Locate, parse, and strip 1sat inscription envelopes from a script hex. [sdk_ordinals.go](sdk_ordinals.go).

#### `FindLastOpReturn`

```go
func FindLastOpReturn(scriptHex string) int
```

Walk the script as Bitcoin Script opcodes (skipping push data) to find the last `OP_RETURN` byte boundary. Returns the hex-char offset, or `-1` if none. [sdk_state.go](sdk_state.go).

#### `FromTxId`

```go
func FromTxId(artifact *RunarArtifact, txid string, outputIndex int, provider Provider) (*RunarContract, error)
```

Reconnect to an existing deployed contract by fetching its deployment transaction through `provider`. Returns `error` if the provider lookup fails or the output index is out of range. [sdk_contract.go](sdk_contract.go).

#### `FromUtxo`

```go
func FromUtxo(artifact *RunarArtifact, utxo UTXO) *RunarContract
```

Returns `nil` when the artifact declares state fields and the UTXO script's state section does not decode exactly as those fields describe (C2) — check for it.

Synchronous equivalent of `FromTxId` when the UTXO data is already in hand (e.g. from an overlay service). Does not call the provider. [sdk_contract.go](sdk_contract.go).

#### `GenerateGo`

```go
func GenerateGo(artifact *RunarArtifact) string
```

Produce a typed Go wrapper source file for the given artifact. See [Section 10](#10-typed-contract-bindings-generatego). [sdk_codegen.go](sdk_codegen.go).

#### `GorillaPoolProvider`

```go
type GorillaPoolProvider struct { Network string; /* unexported */ }
func NewGorillaPoolProvider(network string) (*GorillaPoolProvider, error)

func (p *GorillaPoolProvider) GetInscriptionsByAddress(address string) ([]InscriptionInfo, error)
func (p *GorillaPoolProvider) GetInscription(inscriptionId string) (*InscriptionDetail, error)
func (p *GorillaPoolProvider) GetBSV20Balance(address, tick string) (string, error)
func (p *GorillaPoolProvider) GetBSV20Utxos(address, tick string) ([]UTXO, error)
func (p *GorillaPoolProvider) GetBSV21Balance(address, id string) (string, error)
func (p *GorillaPoolProvider) GetBSV21Utxos(address, id string) ([]UTXO, error)
```

Plus the standard `Provider` interface methods. [sdk_gorillapool.go](sdk_gorillapool.go).

#### `Groth16PublicInput`

```go
func Groth16PublicInput(i int64) Bigint
```

Compiler intrinsic that resolves to the i-th public input of a Mode-3 witness-assisted Groth16 verifier inside a stateful method body. Returns 0 in Go test mode. [bn254.go](bn254.go).

#### `Groth16Verify`

```go
func Groth16Verify(proofBlob, publicValues, vkHash ByteString) bool
```

Generic Groth16 verifier intrinsic. Returns `true` in Go test mode; the compiled Script does the real work. [runar.go](runar.go).

#### `Groth16WAContract`

```go
type Groth16WAContract struct { /* unexported */ }
func NewGroth16WAContract(artifact *RunarArtifact) *Groth16WAContract

func (g *Groth16WAContract) Artifact() *RunarArtifact
func (g *Groth16WAContract) NumPubInputs() int
func (g *Groth16WAContract) VKDigest() string
func (g *Groth16WAContract) CurrentUTXO() *UTXO
func (g *Groth16WAContract) SetCurrentUTXO(u *UTXO)
func (g *Groth16WAContract) LockingScript() string
func (g *Groth16WAContract) Connect(provider Provider, signer Signer)
func (g *Groth16WAContract) Deploy(provider Provider, signer Signer, ownerPubKeyHex string, opts DeployOptions) (string, *TransactionData, error)
func (g *Groth16WAContract) CallWithWitness(
	provider Provider, signer Signer,
	w *bn254witness.Witness,
	changeAddress string, outputScriptHex string,
) (string, *TransactionData, error)
```

Wrapper for artifacts produced by the `runarc groth16-wa` compiler backend. The verifying key is baked into the locking script at compile time; the owner public key is spliced in at `Deploy` (required — an empty or invalid key, or an artifact compiled without the owner slot, is an error). Spend takes a raw witness bundle (`*bn254witness.Witness`) instead of an ABI-encoded arg list, and `CallWithWitness` appends the signer's signature over the spend: the script opens with `<ownerPubKey> OP_CHECKSIGVERIFY`, so the signer must hold the owner key, and an observed witness cannot be replayed into another transaction. **Panics** if constructed with a nil artifact or one that lacks `Groth16WA` metadata. [sdk_groth16.go](sdk_groth16.go).

#### `Groth16WAMeta`

```go
type Groth16WAMeta struct {
	NumPubInputs int    `json:"numPubInputs"`
	VKDigest     string `json:"vkDigest"`
}
```

Metadata stored on `RunarArtifact.Groth16WA` to identify Groth16 WA artifacts. [sdk_types.go](sdk_types.go).

#### `Hash160` / `Hash256` / `Sha256` / `Sha256Hash` / `Ripemd160Func`

Real hash functions. `Hash160` = RIPEMD-160(SHA-256(...)), `Hash256` = double SHA-256, `Sha256` = single SHA-256, `Sha256Hash` is a back-compat alias for `Sha256`. [runar.go](runar.go).

#### `Inscription` / `InscriptionInfo` / `InscriptionDetail`

```go
type Inscription struct { ContentType, Data string }
type InscriptionInfo struct { Txid string; Vout int; Origin, ContentType string; ContentLength, Height int }
type InscriptionDetail struct { InscriptionInfo; Data string }
```

[sdk_ordinals.go](sdk_ordinals.go), [sdk_gorillapool.go](sdk_gorillapool.go).

#### `InsertUnlockingScript`

```go
func InsertUnlockingScript(txHex string, inputIndex int, unlockScript string) string
```

Re-write the scriptSig at `inputIndex` in a raw transaction hex. **Panics** if `inputIndex` is out of range. Kept for backward compatibility — prefer setting `tx.Inputs[i].UnlockingScript` directly when you can. [sdk_calling.go](sdk_calling.go).

#### `Int`

```go
type Int = int64
```

The Rúnar runtime integer type (alias of `int64`, identical to `Bigint`). [runar.go](runar.go).

#### `KbField*` / `KbExt4*` / `BbField*` / `BbExt4*`

KoalaBear and BabyBear field arithmetic primitives used by the SP1 / Plonky3 verifier covenants. [runar.go](runar.go).

#### `Len`

```go
func Len(data ByteString) int64
```

Byte length. [runar.go](runar.go).

#### `LocalSigner`

```go
type LocalSigner struct { /* unexported */ }
func NewLocalSigner(keyInput string) (*LocalSigner, error)
```

`Signer` backed by an in-memory secp256k1 private key. `keyInput` is either a 64-char hex or a WIF (starts with `5`, `K`, or `L`). Real ECDSA + BIP-143 signing via `go-sdk`. Suitable for CLI tooling and tests; for production wallets use `ExternalSigner` or `WalletSigner`. [sdk_signer.go](sdk_signer.go).

#### `MatchesArtifact`

```go
func MatchesArtifact(artifact *RunarArtifact, scriptHex string) bool
```

Determine whether an on-chain script was produced from the given artifact (regardless of constructor args). [sdk_script_utils.go](sdk_script_utils.go).

#### `MerkleRootHash256` / `MerkleRootSha256` / `MerkleRootPoseidon2KB` / `MerkleRootPoseidon2KBv`

Merkle-root computation helpers — the SHA-256 forms accept a leaf, proof, index, and depth; the Poseidon2 KB forms work over 8-element field state. [runar.go](runar.go).

`MerkleRootPoseidon2KBv` returns `*big.Int` (`runar.BigintBig`), not `runar.Bigint`. The `merkleRootPoseidon2KB` builtin leaves the base-2^32 packing of all eight KoalaBear root limbs on the stack (up to 256 bits), which `int64` cannot hold. Contracts in the `.runar.go` DSL must therefore type the field they compare against as `runar.BigintBig` and compare with `runar.BigintBigEqual` — this maps to the same `===` and emits identical Script. See `integration/go/contracts/BasefoldVerifier.runar.go`.

#### `Min` / `Max` / `Within` / `Abs` / `AbsBig` / `Sign`

[runar.go](runar.go).

#### `MockPreimage`

```go
func MockPreimage() SigHashPreimage
```

181-byte zero placeholder. [runar.go](runar.go).

#### `MockProvider`

```go
type MockProvider struct { /* unexported */ }
func NewMockProvider(network string) *MockProvider

func (m *MockProvider) AddTransaction(tx *TransactionData)
func (m *MockProvider) AddUtxo(address string, utxo UTXO)
func (m *MockProvider) AddContractUtxo(scriptHash string, utxo *UTXO)
func (m *MockProvider) GetBroadcastedTxs() []string
func (m *MockProvider) SetFeeRate(rate int64)
```

Plus the standard `Provider` interface methods. `Broadcast` returns a deterministic fake txid. [sdk_provider.go](sdk_provider.go).

#### `MockSignerImpl`

```go
type MockSignerImpl struct { /* unexported */ }
func NewMockSigner(pubKeyHex, address string) *MockSignerImpl
```

Deterministic mock `Signer`. Returns a 72-byte placeholder DER signature on every call. Empty `pubKeyHex` / `address` get sensible zero defaults. [sdk_signer.go](sdk_signer.go).

#### `MulDiv` / `MulDivBig` / `PercentOf` / `PercentOfBig` / `Pow` / `PowBig` / `Safediv` / `Safemod` / `Sqrt` / `SqrtBig`

Builtin math helpers. [runar.go](runar.go).

#### `Num2Bin` / `Num2BinBig`

```go
func Num2Bin(v int64, length int64) ByteString
func Num2BinBig(v *big.Int, length int64) ByteString
```

Encode an integer as a little-endian sign-magnitude byte string of the requested length. Inverse of `Bin2Num`. [runar.go](runar.go).

#### `OpPushTxPubKeyHex`

```go
func OpPushTxPubKeyHex() string
```

Hex-encoded compressed public key (= generator point G) corresponding to the well-known `k=1` private key used for OP_PUSH_TX signatures. [sdk_oppushtx.go](sdk_oppushtx.go).

#### `OutputKind` / `OutputSnapshot`

```go
type OutputKind string
const (
	OutputKindState OutputKind = "state"
	OutputKindData  OutputKind = "data"
)

type OutputSnapshot struct {
	Satoshis int64
	Values   []any
	Kind     OutputKind
}
```

Used by `StatefulSmartContract` test instrumentation to record `AddOutput` / `AddDataOutput` calls. [runar.go](runar.go).

#### `OutputSpec`

```go
type OutputSpec struct {
	Satoshis int64
	State    map[string]interface{}
}
```

One continuation output for multi-output `Call`s. [sdk_types.go](sdk_types.go).

#### `P256Add` / `Mul` / `MulGen` / `Negate` / `OnCurve` / `EncodeCompressed` / `Keygen` / `Sign` / `VerifyECDSAP256` and the `P256Point` / `P256KeyPair` types

NIST P-256 helpers. [p256.go](p256.go).

#### `P384Add` / `Mul` / `MulGen` / `Negate` / `OnCurve` / `EncodeCompressed` / `Keygen` / `Sign` / `VerifyECDSAP384` and the `P384Point` / `P384KeyPair` types

NIST P-384 helpers. [p384.go](p384.go). `P384Sign` and `VerifyECDSAP384` hash the raw message with SHA-256, not SHA-384, matching the on-chain `verifyECDSA_P384`; a standard `SHA384withECDSA` signature never verifies.

#### `Point`

```go
type Point = ByteString
```

64-byte secp256k1 EC point (x[32]||y[32], big-endian, no prefix). [runar.go](runar.go).

#### `PreparedCall`

```go
type PreparedCall struct {
	Sighash    string  // 64-char hex; BIP-143 hash external signers sign
	Preimage   string  // hex; full BIP-143 preimage
	TxHex      string  // hex; built TX
	SigIndices []int   // user-visible arg positions awaiting external Sig values
	// ... unexported fields consumed by FinalizeCall
}
```

[sdk_types.go](sdk_types.go).

#### `Provider`

```go
type Provider interface {
	GetTransaction(txid string) (*TransactionData, error)
	GetRawTransaction(txid string) (string, error)
	Broadcast(tx *transaction.Transaction) (string, error)
	GetUtxos(address string) ([]UTXO, error)
	GetContractUtxo(scriptHash string) (*UTXO, error)
	GetNetwork() string
	GetFeeRate() (int64, error)
}
```

[sdk_provider.go](sdk_provider.go).

#### `PubKey` / `PubKeyFromPrivKey`

```go
type PubKey = ByteString
func PubKeyFromPrivKey(privKeyHex string) PubKey
```

Compressed (33-byte) public key derivation from a hex private key. [ecdsa.go](ecdsa.go).

#### `Rabin*` (`RabinSign`, `RabinSignToBytes`, `RabinTestKeyN`, `RabinTestP`, `RabinTestQ`)

Real Rabin-signature generation helpers for tests. [rabin.go](rabin.go).

#### `RabinPubKey` / `RabinSig`

Type aliases of `ByteString`. [runar.go](runar.go).

#### `Ripemd160Hash`

`type Ripemd160Hash = ByteString`. [runar.go](runar.go).

#### `RPCProvider`

```go
type RPCProvider struct { /* unexported */ }
func NewRPCProvider(url, user, pass string) *RPCProvider
func NewRegtestRPCProvider(url, user, pass string) *RPCProvider // auto-mines after each broadcast
```

Plus the standard `Provider` interface methods. [rpc_provider.go](rpc_provider.go).

#### `RunarArtifact`

```go
type RunarArtifact struct {
	Version              string
	CompilerVersion      string
	ContractName         string
	ABI                  ABI
	Script               string             // hex template (constructor slots are placeholders)
	ASM                  string
	StateFields          []StateField       // empty for stateless
	ConstructorSlots     []ConstructorSlot
	CodeSepIndexSlots    []CodeSepIndexSlot
	BuildTimestamp       string
	CodeSeparatorIndex   *int               // post-substitution single index
	CodeSeparatorIndices []int              // all indices
	ANF                  *ANFProgram        // ANF IR for state computation
	Groth16WA            *Groth16WAMeta
}
```

The compiled output of a Rúnar compiler. Loaded from JSON. [sdk_types.go](sdk_types.go).

#### `RunarContract`

```go
type RunarContract struct {
	Artifact *RunarArtifact
	// ... unexported fields
}
func NewRunarContract(artifact *RunarArtifact, constructorArgs []interface{}) *RunarContract

func (c *RunarContract) Connect(provider Provider, signer Signer)
func (c *RunarContract) WithInscription(inscription *Inscription) (*RunarContract, error)
func (c *RunarContract) GetInscription() *Inscription

func (c *RunarContract) Deploy(provider Provider, signer Signer, options DeployOptions) (string, *TransactionData, error)
func (c *RunarContract) Call(methodName string, args []interface{}, provider Provider, signer Signer, options *CallOptions) (string, *TransactionData, error)
func (c *RunarContract) PrepareCall(methodName string, args []interface{}, provider Provider, signer Signer, options *CallOptions) (*PreparedCall, error)
func (c *RunarContract) FinalizeCall(prepared *PreparedCall, signatures map[int]string, provider Provider) (string, *TransactionData, error)
func (c *RunarContract) DeployWithWallet(options *DeployWithWalletOptions) (*DeployWithWalletResult, error)

func (c *RunarContract) GetLockingScript() string
func (c *RunarContract) BuildUnlockingScript(methodName string, args []interface{}) string
func (c *RunarContract) GetState() map[string]interface{}
func (c *RunarContract) SetState(newState map[string]interface{})
func (c *RunarContract) GetCurrentUtxo() *UTXO
func (c *RunarContract) SetCurrentUtxo(utxo *UTXO)
```

The runtime contract object. **`NewRunarContract` panics** when the constructor arg count doesn't match the artifact ABI; **`BuildUnlockingScript` panics** when `methodName` is not a public method. Provider/signer arguments may be `nil` after `Connect` has been called. [sdk_contract.go](sdk_contract.go).

#### `SelectUtxos`

```go
func SelectUtxos(utxos []UTXO, targetSatoshis int64, lockingScriptByteLen int, feeRate ...int64) []UTXO
```

Largest-first UTXO selector. Returns the smallest set whose total value covers the target plus the estimated deploy fee. [sdk_deployment.go](sdk_deployment.go).

#### `SerializeGroth16WAWitnessForTests`

```go
func SerializeGroth16WAWitnessForTests(w *bn254witness.Witness) string
```

Public wrapper around the internal serializer for inspection in tests. Production callers should use `CallOptions.Groth16WAWitness`. [sdk_groth16.go](sdk_groth16.go).

#### `SerializeState`

```go
func SerializeState(fields []StateField, values map[string]interface{}) string
```

Encode state values as a hex Bitcoin-Script data section (no `OP_RETURN` prefix). [sdk_state.go](sdk_state.go).

#### `Sha256Compress` / `Sha256Finalize`

```go
func Sha256Compress(state, block ByteString) ByteString
func Sha256Finalize(state, remaining ByteString, msgBitLen int64) ByteString
```

Real SHA-256 compression and FIPS 180-4 padding for partial-hash verification patterns. **Panics** on wrong input lengths, and when `msgBitLen` is not `8 * len(remaining)` plus a multiple of 512. [runar.go](runar.go).

#### `Sha256Digest` / `Sha256Hash` / `Sha256` (functions)

See above. [runar.go](runar.go).

#### `Sig` / `SigHashPreimage`

`type Sig = ByteString`, `type SigHashPreimage = ByteString`. [runar.go](runar.go).

#### `SignFunc`

```go
type SignFunc func(txHex string, inputIndex int, subscript string, satoshis int64, sigHashType *int) (string, error)
```

The callback signature `ExternalSigner` adapts. Returns DER signature + sighash byte, hex-encoded. [sdk_signer.go](sdk_signer.go).

#### `SignTestMessage`

```go
func SignTestMessage(privKeyHex string) Sig
```

Signs `TestMessageDigest` so `CheckSig` against the corresponding pubkey returns `true` in tests. [ecdsa.go](ecdsa.go).

#### `Signer`

```go
type Signer interface {
	GetPublicKey() (string, error)
	GetAddress() (string, error)
	Sign(txHex string, inputIndex int, subscript string, satoshis int64, sigHashType *int) (string, error)
}
```

[sdk_signer.go](sdk_signer.go).

#### `SLHKeygen` / `SLHSign` / `SLHVerify` / `SLHParams` / `SLHKeyPair` / `AllSHA2Params`

Real SLH-DSA implementation (SPHINCS+) for the six SHA-2 parameter sets. 128s/128f are FIPS 205; the 192/256 sets are SHA-256-only, not FIPS 205 (FIPS 205 needs SHA-512 there and Bitcoin Script has none, #137). [slh_dsa.go](slh_dsa.go).

#### `SmartContract` / `StatefulSmartContract`

Base structs to embed in contract definitions. `StatefulSmartContract` provides `AddOutput`, `AddRawOutput`, `AddDataOutput`, `Outputs`, `DataOutputs`, `ResetOutputs`, `GetStateScript`, and a `TxPreimage` field for tests. [runar.go](runar.go).

#### `StateField`

```go
type StateField struct {
	Name         string
	Type         string
	Index        int
	InitialValue interface{}
	FixedArray   *ABIFixedArray
}
```

[sdk_types.go](sdk_types.go).

#### `Substr`

```go
func Substr(data ByteString, start, length int64) ByteString
```

Compiles to `OP_SUBSTR`. [runar.go](runar.go).

#### `TerminalOutput`

```go
type TerminalOutput struct {
	ScriptHex string
	Satoshis  int64
}
```

[sdk_types.go](sdk_types.go).

#### `TestKeyPair` / `Alice` / `Bob` / `Charlie`

Pre-computed test ECDSA key pairs. `Charlie` is derived deterministically at init time. [test_keys.go](test_keys.go).

#### `TestMessage` / `TestMessageDigest`

Constants used by `CheckSig`/`SignTestMessage`. [ecdsa.go](ecdsa.go).

#### `TokenWallet`

```go
type TokenWallet struct { /* unexported */ }
func NewTokenWallet(artifact *RunarArtifact, provider Provider, signer Signer) *TokenWallet

func (tw *TokenWallet) GetBalance() (int64, error)
func (tw *TokenWallet) GetUtxos() ([]UTXO, error)
func (tw *TokenWallet) Transfer(recipientAddr string, amount int64) (string, error)
func (tw *TokenWallet) Merge() (string, error)
```

Convenience wrapper for fungible-token contracts that have a `transfer(sig, to)` method and a `balance` / `supply` / `amount` state field. [sdk_token_wallet.go](sdk_token_wallet.go).

> **Deprecated and unsafe (N-239):** `Transfer` and `Merge` drive a `transfer(sig, to: Addr)` / `merge(sig, otherSupply, otherHolder)` ABI that cannot be made sound. `merge` cannot authenticate its companion input, so a holder can call it on one input with a made-up `otherSupply` (supply inflation); `transfer` cannot re-key the `PubKey` holder from an `Addr`, so the token does not move to the recipient. Each warns once at runtime on first use. They are kept, not removed. For a real token use the token-ft example (`FungibleTokenExample`, `examples/go/token-ft/`); `examples/ts/token-wallet-naive-INSECURE/` is the documented counter-example these methods target.

#### `ToBool`

```go
func ToBool(n int64) bool
```

[runar.go](runar.go).

#### `TransactionData` / `TxInput` / `TxOutput` / `UTXO`

The SDK's wire-shape structs for transactions and UTXOs. See full definitions in [sdk_types.go](sdk_types.go).

#### `VerifyRabinSig` / `VerifyWOTS` / `VerifySLHDSA_SHA2_*` / `VerifySP1FRI`

Real (`VerifyRabinSig`, `VerifyWOTS`, `VerifySLHDSA_SHA2_*`) or mocked (`VerifySP1FRI` returns `true`) verification helpers — see [Section 11.1](#111-off-chain-testing). `VerifyRabinSig`, `VerifyWOTS` and `VerifySLHDSA_SHA2_*` compile to on-chain verifiers. `VerifySP1FRI` does not: it is **refused at compile time in v1** (F-007), so a contract that calls it cannot be compiled, and the Go native function is only a test-mode mock. See `docs/sp1-fri-verifier.md` §8.0. [runar.go](runar.go).

#### `WalletActionOutput` / `WalletActionResult` / `WalletOutput`

Wire shapes used by `WalletClient` methods. [sdk_wallet.go](sdk_wallet.go).

#### `WalletClient`

```go
type WalletClient interface {
	GetPublicKey(protocolID [2]interface{}, keyID string) (string, error)
	CreateSignature(hashToDirectlySign []byte, protocolID [2]interface{}, keyID string) ([]byte, error)
	CreateAction(description string, outputs []WalletActionOutput) (*WalletActionResult, error)
	ListOutputs(basket string, tags []string, limit int) ([]WalletOutput, error)
}
```

The BRC-100 wallet abstraction; provide your own implementation. [sdk_wallet.go](sdk_wallet.go).

#### `WalletProvider` / `WalletProviderOptions`

```go
type WalletProviderOptions struct {
	Wallet        WalletClient
	Signer        Signer
	Basket        string
	FundingTag    string  // default "funding"
	ArcUrl        string  // optional ARC endpoint; default: BSV Broadcaster for Network
	OverlayUrl    string
	OverlayTopics []string
	Network       string  // default "mainnet"
	FeeRate       float64 // sat/KB; 0 means not set and gives 100
}
type WalletProvider struct { /* unexported */ }
func NewWalletProvider(opts WalletProviderOptions) *WalletProvider

func (p *WalletProvider) EnsureFunding(minSatoshis int64) error
```

Plus the standard `Provider` interface methods. Broadcasts via BSV Broadcaster (`POST /tx`, endpoint chosen by `Network`), or via ARC when `ArcUrl` is set; reads UTXOs from the wallet's basket; resolves transactions via the optional overlay service or local cache. `EnsureFunding` creates a funding UTXO via `CreateAction` if the wallet doesn't already hold enough. [sdk_wallet.go](sdk_wallet.go).

#### `WalletSigner` / `WalletSignerOptions`

```go
type WalletSignerOptions struct {
	ProtocolID [2]interface{}
	KeyID      string
	Wallet     WalletClient
}
type WalletSigner struct { /* unexported */ }
func NewWalletSigner(opts WalletSignerOptions) *WalletSigner
```

`Signer` that computes the BIP-143 sighash locally and delegates the ECDSA step to the wallet via `CreateSignature`. Pubkey is cached after the first call. [sdk_wallet.go](sdk_wallet.go).

#### `WhatsOnChainProvider`

```go
type WhatsOnChainProvider struct { Network string; /* unexported */ }
func NewWhatsOnChainProvider(network string) (*WhatsOnChainProvider, error)
```

Plus the standard `Provider` interface methods. [sdk_woc_provider.go](sdk_woc_provider.go).

#### `WotsKeygen` / `WotsSign` / `WOTSKeyPair`

Real WOTS+ key generation and signing for tests. Verification goes through `VerifyWOTS`. [wots.go](wots.go).

---

## 14. Error handling

The Go SDK follows the standard Go convention: every operation that can fail returns a trailing `error`, never throws. The error is descriptive and wraps the underlying cause with `%w` so `errors.Is` / `errors.As` work.

```go
txid, _, err := contract.Deploy(provider, signer, runar.DeployOptions{Satoshis: 5000})
if err != nil {
	// e.g. "RunarContract.Deploy: getting UTXOs: ..."
	return fmt.Errorf("deploy counter: %w", err)
}
```

Common error messages you will see (all string-matched, no exported sentinel error vars):

| Function | Condition | Message prefix |
|---|---|---|
| `RunarContract.Deploy` | no provider/signer connected | `RunarContract.Deploy: no provider/signer available` |
| `RunarContract.Deploy` | provider has no UTXOs for the signer's address | `RunarContract.Deploy: no UTXOs found for address` |
| `RunarContract.Call` / `PrepareCall` | unknown method name | `RunarContract.PrepareCall: method '...' not found` |
| `RunarContract.Call` / `PrepareCall` | wrong arg count | `RunarContract.PrepareCall: method '...' expects N args, got M` |
| `RunarContract.Call` / `PrepareCall` | called before `Deploy` / `FromTxId` | `RunarContract.PrepareCall: contract is not deployed` |
| `RunarContract.FinalizeCall` | no provider | `RunarContract.FinalizeCall: no provider available` |
| `BuildDeployTransaction` | insufficient funds | `buildDeployTransaction: insufficient funds. Need X sats, have Y` |
| `Groth16WAContract.CallWithWitness` | no current UTXO / nil witness / both or neither output specified | `Groth16WAContract.CallWithWitness: ...` |
| `LocalSigner` / `WalletSigner` | bad subscript hex, OOR input index, ECDSA failure | `LocalSigner: ...` / `WalletSigner: ...` |

### Programmer-error panics

Several functions panic instead of returning an error; the table lists the SDK entry points. These conditions only happen when calling code passes obviously-wrong arguments — they are not recoverable failure modes you should handle dynamically. The mock contract-surface helpers in [`runar.go`](runar.go) and the EC / BN254 / P-256 / P-384 helpers also panic on malformed operands. The ANF interpreter does not panic out of `ComputeNewState` / `ComputeNewStateAndDataOutputs`: script-level failures (a failed assertion, a division or modulo by zero, a rejected opcode operand) come back as errors (`*AssertionFailureError`, `*ScriptOpcodeError`, `*IntentIntrinsicError`), and only an unrecognised interpreter panic is re-raised. `RunarContract.BuildUnlockingScript` and the state encoder `SerializeState` panic as listed below.

| Function | Panic condition | Panic message format |
|---|---|---|
| `NewRunarContract` | constructor arg count doesn't match the artifact ABI | `RunarContract: expected N constructor args for ContractName, got M` |
| `RunarContract.BuildUnlockingScript` | method name is not a public method | `buildUnlockingScript: public method 'name' not found` |
| `InsertUnlockingScript` | input index is out of range for the raw transaction | `insertUnlockingScript: input index N out of range (M inputs)` |
| `BuildP2PKHScript` | address is not valid 40/66/130-char hex and not a valid Base58Check address | `BuildP2PKHScript: invalid address "...": ...` |
| `NewGroth16WAContract` | nil artifact, or an artifact with no `Groth16WA` metadata | `NewGroth16WAContract: nil artifact` / `NewGroth16WAContract: artifact has no Groth16WA metadata ...` |
| `SerializeState` | a state value that cannot be encoded for its field type (a non-boolean for a `bool` field, a bigint that does not fit a fixed-width field) | `runar: SerializeState: state field "..." ...` / `runar: SerializeState: bigint state field "..." = N does not fit ...` |

`NewRunarContract` also panics (with an `InvalidConstructorArgError`) when a constructor arg has the wrong type or shape for its ABI parameter. `Sha256Compress` / `Sha256Finalize` also panic on programmer errors — see their entries in the API reference.

---

## 15. Troubleshooting / FAQ

**Q: `RunarContract.Call: method 'increment' not found`. The artifact has it.**

A: Method names are case-sensitive and must match the ABI exactly. The Rúnar Go DSL parser converts Go-side `Increment` (capitalized) to ABI `increment` (lowercase first letter); pass the lowercase name to `Call` / `PrepareCall`.

**Q: `BuildUnlockingScript` panics with "public method 'name' not found".**

A: Same as above. The name must match `artifact.ABI.Methods[i].Name` for some method with `IsPublic == true`.

**Q: Stateful call gets rejected with a hashOutputs mismatch.**

A: The state you supplied (via `CallOptions.NewState`) does not match what `checkPreimage` expects. Either let the SDK auto-derive the state by passing `nil` for `NewState`, or — if you genuinely want to test a rejection path — accept the rejection as the correct behaviour.

**Q: `BuildP2PKHScript` panics on a Bech32 address.**

A: BSV does not use Bech32; addresses are Base58Check P2PKH. Convert before passing in, or pass the raw 20-byte pubkey hash hex directly.

**Q: `MockProvider.GetUtxos` returns an empty slice after `Deploy`.**

A: `MockProvider` does not auto-track outputs from broadcasts as new spendable UTXOs. The contract UTXO is tracked on the `RunarContract` itself (`GetCurrentUtxo`), not in the provider. For follow-up calls that need the deployed contract UTXO, the SDK reads it from the contract object — no provider lookup is required.

**Q: Why is `LocalSigner` always producing mainnet addresses?**

A: `NewLocalSigner` derives an `AddressString` with `mainnet=true`. If you need a testnet address, derive it yourself from the public key bytes via `go-sdk`'s `script.NewAddressFromPublicKey(..., false)` and wrap it in an `ExternalSigner` whose `GetAddress` returns the testnet form.

**Q: `WhatsOnChainProvider.GetUtxos` returns UTXOs with empty `Script`.**

A: No longer: WoC's `/address/{addr}/unspent` endpoint has no locking scripts, so since F-040 `GetUtxos` reads each script from the verified `/tx/{txid}/hex` and returns an error if it cannot. `GetContractUtxo` still returns an empty `Script`.

**Q: I want to use the SDK in async / concurrent code.**

A: Each `RunarContract` instance is **not** safe for concurrent use (state and current-UTXO mutation, no internal locking). Build one contract object per goroutine, or guard a shared one with a mutex. Provider and signer implementations should document their own concurrency story; `MockProvider` and `WalletProvider` are safe for concurrent reads via internal locking.

---

## 16. Versioning and stability

Module path: `github.com/icellan/runar/packages/runar-go`. The Rúnar project follows semantic versioning at the workspace level; the SDK and the compilers are released together. Breaking changes that affect either the runtime API surface (this README's [Section 13](#13-full-api-reference)) or the deployed locking script bytes (the conformance suite's golden hashes) are gated on a major version bump.

Stability tiers (use as a guide for what to build production code on top of):

| Tier | Surfaces |
|---|---|
| Stable | `RunarContract` lifecycle (`Deploy`, `Call`, `PrepareCall`, `FinalizeCall`, `FromTxId`, `FromUtxo`, `GetState`, `GetLockingScript`), all `Provider` / `Signer` interfaces, `MockProvider`, `MockSignerImpl`, `LocalSigner`, `ExternalSigner`, `RPCProvider`, `WhatsOnChainProvider`, `GorillaPoolProvider`, `BuildP2PKHScript`, `EncodePushData`, `EncodeScriptInt`, `FindLastOpReturn`, `SerializeState`, `DeserializeState`, the type aliases (`Bigint`, `PubKey`, ...). |
| Stable, surface still expanding | `WalletProvider` / `WalletSigner` (BRC-100), `Inscription` + BSV-20/21 helpers, `TokenWallet`, `GenerateGo`, `Groth16WAContract`. |
| Experimental | `VerifySP1FRI` (refused at compile time in v1, F-007; the Go runtime mock returns `true` and verifies nothing), Mode-3 witness-assisted Groth16 (`AssertGroth16WitnessAssisted*`, `Groth16PublicInput`, `CallOptions.Groth16WAWitness`). |

The `MockSignerImpl` name (rather than `MockSigner` as in the other SDKs) is preserved because changing it would be a breaking import-name change for existing callers.

---

## 17. Links

- Project root: <https://github.com/icellan/runar>
- Rúnar language playground: <https://runar.build> (hosted; not in this git tree)
- Language specification: [`spec/`](../../spec)
- Go compiler source: [`compilers/go/`](../../compilers/go)
- Go example contracts: [`examples/go/`](../../examples/go)
- Go integration tests (regtest): [`integration/go/`](../../integration/go)
- Cross-SDK output conformance suite: [`conformance/sdk-output/`](../../conformance/sdk-output)
- Sister SDKs: [`packages/runar-sdk/`](../runar-sdk) (TypeScript), [`packages/runar-rs/`](../runar-rs) (Rust), [`packages/runar-py/`](../runar-py) (Python), [`packages/runar-zig/`](../runar-zig) (Zig), [`packages/runar-rb/`](../runar-rb) (Ruby), [`packages/runar-java/`](../runar-java) (Java).

> **Hosted, not in this repository.** `runar.build` and `runar.run` are sites
> operated outside this git tree — no source for either is checked in, so their
> behaviour cannot be verified against this repository and does not move with it.
> The webapp under `examples/end2end-example/webapp/` is a DIFFERENT thing: a
> PriceBet demo whose playground pane compiles a pasted snippet and shows the
> script hex, the ASM and a collapsed ANF IR view. It has no gallery, no share links, no source-map view and no debugger.
> (R-228)

---

## How fund-path tests fail closed in the Go tier

`MockProvider.Broadcast` used to ack every transaction it was handed and return
a fake txid. Roughly half the SDK suite therefore never ran a single opcode, and
several tests were building transactions a real node would have rejected — they
just never found out. Testing-gap remediation Phase A5 flipped it to
**fail-closed by default**.

### What runs on every `Broadcast`

Go is the strongest tier here: it has a real script interpreter with full
transaction context.

1. **Script execution** — every input whose outpoint the provider knows is
   replayed through `github.com/bsv-blockchain/go-sdk/script/interpreter` with
   `WithTx(tx, i, prevOut)`, `WithAfterGenesis()`, `WithAfterChronicle()` and
   `WithForkID()`. That is the same engine `packages/runar-go/script_vm.go`
   wraps, and the same options the covenant-replay assertions in
   `sdk_g1_raw_outputs_test.go` / `sdk_continuation_satoshis_test.go` use. Real
   secp256k1, real BIP-143 sighash, real OP_PUSH_TX covenant checks.
2. **Non-vacuity** — the validated-input count is tracked, and **`Broadcast`
   fails when it is zero**. A transaction none of whose inputs the provider
   knows is REJECTED rather than waved through. (The TypeScript reference
   `packages/runar-sdk/src/providers/mock.ts` still accepts that case; the Go
   port deliberately does not. A gate that validates nothing is worse than no
   gate.) `LastValidatedInputCount()` / `LastBroadcastInputCount()` expose the
   counts so a test can assert non-vacuity directly.
3. **Value conservation** — when every input's outpoint is known, outputs may
   not exceed inputs.

Outputs of an accepted broadcast are registered as known outpoints, so a chained
call spending the continuation the previous broadcast created is validated too.

### The opt-out, and how it is governed

`NewAlwaysAckMockProvider(network)`, `DisableBroadcastValidation()` and
`EnableBroadcastValidation(false)` restore the old behaviour. Every file
that uses one, directly or through a helper, must have an entry in
**`always_ack_allowlist.json`** with a file, a reason and a category; `always_ack_allowlist_test.go` fails CI on unlisted
usage **and** on stale entries, so the list can only shrink.

Fund-path tests with a real `LocalSigner` and a real compiled contract are **not
allowlisted** — they all run under the validating provider. The allowlist covers
only tests driving a synthetic `makeArtifact("51", ...)` OP_TRUE contract with
`NewMockSigner`, whose placeholder signatures no OP_CHECKSIG can ever verify,
plus the negatives that verify script rejection themselves.

### What this caught

Seven fund-path tests were funding their transactions from a P2PKH coin locked
to `76a914 <20 zero bytes> 88ac` — a hash nobody holds. The SDK signed with the
real key, so `OP_EQUALVERIFY` on `hash160(pubkey)` failed: those deploys and
calls were **unspendable**, and the always-ack provider reported success. They
now use `BuildP2PKHScript(addr)` and pass under full script validation.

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
TypeScript cannot hold it exactly. `CanonicalJSON` and `SignEnvelope` return an error
for one, and `VerifyEnvelope` refuses a payload that holds one, in any field, with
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

This tier's API (`sdk_envelope.go`):

| primitive | symbol |
| --- | --- |
| canonical JSON | `CanonicalJSON(value any) (string, error)` |
| envelope shape | `type SignedEnvelope struct` |
| sign | `SignEnvelope(opts SignEnvelopeOpts) (SignedEnvelope, error)` |
| verify | `VerifyEnvelope(opts VerifyEnvelopeOpts) VerifyEnvelopeResult` |

`encoding/json` is NOT interchangeable with `CanonicalJSON` here: Go's marshaller
sorts map keys but not struct fields, and escapes differently.
