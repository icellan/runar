# Integration Guide

This guide walks through the full lifecycle of Rúnar smart contracts: writing, testing locally, compiling, deploying on-chain, and interacting with deployed contracts. It focuses on stateful contracts since they're the most interesting and the least obvious.

> **Before you go on-chain: the Chronicle opcode policy.** Stateful contracts —
> the subject of most of this guide — embed `OP_2MUL` in the `checkPreimage`
> binding blob, and the EC / NIST P-256 / P-384 / Merkle primitives emit
> `OP_2DIV` and `OP_RSHIFTNUM`. Those opcodes require the Chronicle policy
> (SV Node v1.2.0), which activated on BSV mainnet at block **943,816** on
> 7 April 2026. Nodes at or past that height accept these scripts. What still
> matters is the tooling you validate with: a library on the pre-Chronicle
> policy either aborts with `disabled opcode` or, for `0xb3`–`0xb7`, silently
> treats them as no-ops and returns a wrong answer. See
> [Chronicle Opcode Policy](./chronicle-opcode-policy.md).

---

## Local Development (No Blockchain Needed)

Most development happens locally with `TestContract`, which compiles a contract and runs each call through the reference interpreter and the compiled script, and throws when they disagree. No blockchain connection, no real keys, no fees.

### Stateless Contract

A stateless contract (like P2PKH) has only `readonly` properties. Spending is a single transaction that consumes the UTXO.

```typescript
import { readFileSync } from 'node:fs';
import { TestContract, TEST_KEYS, signTestMessage } from 'runar-testing';

// Load the contract source
const source = readFileSync('P2PKH.runar.ts', 'utf8');

// Create with constructor args (property values baked into the locking script)
const alice = TEST_KEYS[0];
const contract = TestContract.fromSource(source, {
  pubKeyHash: alice.pubKeyHash,  // hex-encoded 20-byte address
});

// Call the unlock method. The interpreter's checkSig is real ECDSA over a
// fixed test message (not a transaction sighash), so sign that message.
const result = contract.call('unlock', {
  sig: signTestMessage(alice.privKey),
  pubKey: alice.pubKey,
});

console.log(result.success);  // true or false
console.log(result.error);    // error message if false
```

### Stateful Contract (Counter)

A stateful contract has mutable properties. The state persists across transactions — each `call()` mutates the contract's state, and you can inspect it after each call.

```typescript
const source = readFileSync('Counter.runar.ts', 'utf8');

// Deploy with initial state: count = 0
const counter = TestContract.fromSource(source, { count: 0n });
console.log(counter.state.count);  // 0n

// Call increment — state updates in place
counter.call('increment');
console.log(counter.state.count);  // 1n

counter.call('increment');
counter.call('increment');
console.log(counter.state.count);  // 3n

// Call decrement
counter.call('decrement');
console.log(counter.state.count);  // 2n

// Decrement at zero fails
const zeroCounter = TestContract.fromSource(source, { count: 0n });
const result = zeroCounter.call('decrement');
console.log(result.success);  // false — assert(this.count > 0n) failed
```

This is the primary development loop: write contract, run `TestContract`, inspect state, iterate.

### Multi-Output Contract (Fungible Token)

Contracts that call `this.addOutput()` create multiple transaction outputs. This is how tokens split and merge.

```typescript
const source = readFileSync('FungibleTokenExample.runar.ts', 'utf8');

const token = TestContract.fromSource(source, {
  owner: '02' + 'aa'.repeat(32),   // Alice
  balance: 100n,
  tokenId: 'deadbeef',
});

// Transfer 30 tokens from Alice to Bob — creates 2 outputs
const result = token.call('transfer', {
  sig: '30' + 'ff'.repeat(35),
  to: '02' + 'bb'.repeat(32),       // Bob
  amount: 30n,
  outputSatoshis: 1000n,
});

console.log(result.success);          // true
console.log(result.outputs.length);   // 2

// Output 0: Bob gets 30 tokens
console.log(result.outputs[0].owner);    // Bob's pubkey
console.log(result.outputs[0].balance);  // 30n
console.log(result.outputs[0].satoshis); // 1000n

// Output 1: Alice keeps 70 tokens (change)
console.log(result.outputs[1].owner);    // Alice's pubkey
console.log(result.outputs[1].balance);  // 70n
```

Each output becomes a separate UTXO on-chain, each carrying its own copy of the contract code with updated state values.

### How `addOutput` Works

In the contract source:

```typescript
class FungibleToken extends StatefulSmartContract {
  owner: PubKey;           // mutable state field (index 0)
  balance: bigint;         // mutable state field (index 1)
  readonly tokenId: ByteString;

  public transfer(sig: Sig, to: PubKey, amount: bigint, outputSatoshis: bigint) {
    assert(checkSig(sig, this.owner));
    assert(amount > 0n && amount <= this.balance);

    // addOutput(satoshis, <state fields in declaration order>)
    this.addOutput(outputSatoshis, to, amount);                      // recipient
    this.addOutput(outputSatoshis, this.owner, this.balance - amount); // change
  }
}
```

The arguments after `satoshis` correspond to the mutable properties in declaration order (`owner`, `balance`). The compiler verifies this at typecheck time.

### Raw Outputs with `addRawOutput`

For outputs with arbitrary scripts (not stateful continuations), use `addRawOutput`:

```typescript
this.addRawOutput(satoshis, scriptBytes);
```

- **`satoshis`**: `bigint` -- the output value.
- **`scriptBytes`**: `ByteString` -- the complete locking script bytes.

Unlike `addOutput`, which wraps the contract's own code with updated state, `addRawOutput` uses the caller-specified script bytes directly. This enables protocols that need heterogeneous outputs (e.g., paying to a P2PKH address alongside a contract continuation).

A path that calls `addRawOutput` must also reach an `addOutput`; the compiler refuses it otherwise. To pay everything out, end the contract in a method that declares no outputs and checks a signature. See "An output list that names no input" in `docs/language-reference.md`.

---

## Compiling to Artifacts

### CLI

```bash
runar compile Counter.runar.ts                   # => artifacts/Counter.runar.json
runar compile Counter.runar.ts --output ./build  # Custom output directory
runar compile Counter.runar.ts --ir              # Include ANF IR in artifact
```

### Programmatic

```typescript
import { compile } from 'runar-compiler';

const source = readFileSync('Counter.runar.ts', 'utf8');
const result = compile(source, { fileName: 'Counter.runar.ts' });

if (!result.success) {
  throw new Error(result.diagnostics.filter(d => d.severity === 'error').map(d => d.message).join('\n'));
}

const artifact = result.artifact!;
console.log(artifact.contractName);   // "Counter"
console.log(artifact.script);         // hex-encoded Bitcoin Script
console.log(artifact.stateFields);    // [{ name: "count", type: "bigint", index: 0 }]
```

### Artifact Structure

```json
{
  "version": "runar-v1.0.0-rc.1",
  "contractName": "Counter",
  "abi": {
    "constructor": { "params": [{ "name": "count", "type": "bigint" }] },
    "methods": [
      { "name": "increment", "params": [], "isPublic": true },
      { "name": "decrement", "params": [], "isPublic": true }
    ]
  },
  "script": "5179...",
  "asm": "OP_1 OP_PICK ...",
  "stateFields": [
    { "name": "count", "type": "bigint", "index": 0 }
  ]
}
```

The `stateFields` array is present only for `StatefulSmartContract`. It tells the SDK which fields are mutable and their serialization order.

A state field carries `"invariant": true` when no public method can change it: every continuation the contract builds carries the value over. Together with the readonly properties, these fields are the fixed terms of a deployed instance.

- The flag is absent, never `false`, when a method may change the field, when the compiler cannot prove that none does, and in artifacts compiled before the flag existed. Treat an absent flag as "may change".
- The flag covers only the contract's own continuations. An output built from caller-supplied bytes (`addRawOutput`, `addDataOutput`) can hold the same code with another value, and so can a contract that someone deploys after a method ended this one.

---

## On-Chain Lifecycle: Stateful Counter

This is the complete lifecycle of a stateful contract from deployment through multiple state transitions.

### Step 1: Compile

```typescript
import { compile } from 'runar-compiler';
import { RunarContract, LocalSigner, WhatsOnChainProvider } from 'runar-sdk';

const source = readFileSync('Counter.runar.ts', 'utf8');
const { artifact } = compile(source, { fileName: 'Counter.runar.ts' });
```

### Step 2: Deploy (count = 0)

```typescript
const provider = new WhatsOnChainProvider('mainnet');
const signer = new LocalSigner(privateKey);

// Instantiate with initial state
const counter = new RunarContract(artifact, [0n]);

// Deploy: creates a UTXO with the locking script + state
const { txid } = await counter.deploy(provider, signer, { satoshis: 10_000 });
console.log('Deployed:', txid);
// The UTXO now contains: <compiled code> OP_RETURN <count=0>
```

### Step 3: Call increment (count → 1)

```typescript
const { txid: tx2 } = await counter.call('increment', [], provider, signer);
console.log('Incremented:', tx2);
console.log('State:', counter.state);  // { count: 1n }
// The old UTXO is spent. A new UTXO is created with: <code> OP_RETURN <count=1>
```

### Step 4: Call increment again (count → 2)

```typescript
const { txid: tx3 } = await counter.call('increment', [], provider, signer);
console.log('State:', counter.state);  // { count: 2n }
```

### Step 5: Reconnect to an existing contract

```typescript
// On a different machine, reconnect to the deployed contract
const existing = await RunarContract.fromTxId(artifact, tx3, 0, provider);
console.log('Reconnected state:', existing.state);  // { count: 2n }
```

### What Happens On-Chain

Each state transition is a Bitcoin transaction:

```
TX1 (deploy):
  Input:  funding UTXO
  Output: Counter locking script with count=0, 10000 sats

TX2 (increment):
  Input:  TX1 output 0 (unlocking script proves method call)
  Output: Counter locking script with count=1, 10000 sats

TX3 (increment):
  Input:  TX2 output 0
  Output: Counter locking script with count=2, 10000 sats
```

The contract code is identical in every output. Only the state suffix changes. The OP_PUSH_TX pattern (automatic preimage verification) ensures that the spending transaction actually contains the correct updated state.

---

## On-Chain Lifecycle: Token Split

Multi-output contracts create multiple UTXOs per transaction, enabling token splitting and merging.

### Deploy with 100 tokens

```typescript
const tokenArtifact = compile(tokenSource, { fileName: 'FungibleToken.runar.ts' }).artifact!;
const token = new RunarContract(tokenArtifact, [alicePubKey, 100n, tokenIdHex]);
const { txid } = await token.deploy(provider, signer, { satoshis: 10_000 });
```

### Transfer 30 tokens to Bob (split)

```typescript
const { txid: splitTx } = await token.call(
  'transfer',
  [aliceSig, bobPubKey, 30n, 5000n],
  provider,
  signer,
);
```

This creates a single transaction with **two outputs**:

```
TX (transfer):
  Input:  deploy UTXO (Alice owns 100 tokens)
  Output 0: FungibleToken { owner: Bob,   balance: 30 }, 5000 sats
  Output 1: FungibleToken { owner: Alice, balance: 70 }, 5000 sats
```

Each output is an independent UTXO that can be spent separately. Bob can now transfer his 30 tokens, and Alice can transfer her 70.

---

## State Management

### Serialization

The SDK serializes state values into the locking script suffix:

```typescript
import { serializeState, deserializeState, extractStateFromScript } from 'runar-sdk';

// Serialize state to hex (for embedding in custom transactions)
// Every field needs a value, also the hidden _spentOutpointHash, so start from the current state
const stateHex = serializeState(artifact.stateFields!, { ...contract.state, count: 42n });

// Deserialize from a data section
const state = deserializeState(artifact.stateFields!, stateHex);
console.log(state.count);  // 42n

// Extract state directly from a full locking script
const state = extractStateFromScript(artifact, scriptHex);
```

### State Encoding

The state section follows `OP_RETURN` and holds the fields in `stateFields[].index` order. It is data, not executed script, and most fields are not push data: a fixed-width field is written as its raw bytes with no length prefix. The SDK (`serializeState`) and the locking script (`getStateScript`) write the same bytes.

| Type | Encoding | Example value | Bytes |
|------|----------|---------------|-------|
| `bigint` | 8 bytes, little-endian sign-magnitude (`OP_NUM2BIN 8`) | `42n` | `2a00000000000000` |
| `boolean` | 1 raw byte, `00` or `01` | `true` | `01` |
| `ByteString` | Length prefix then data (`<len><data>`; `4c`/`4d`/`4e` forms above 75 bytes). No `OP_1`..`OP_16` short forms | `beef` | `02beef` |
| `PubKey` | 33 raw bytes | `02` then 32 x `11` | `021111...` |

`Addr` / `Ripemd160` (20 bytes), `Sha256` (32), `Point` / `P256Point` (64) and `P384Point` (96) are raw fixed-width fields like `PubKey`.

---

## Script VM Testing (Advanced)

For testing that the compiled Bitcoin Script actually executes correctly (not just the interpreter), use `ScriptExecutionContract`:

```typescript
import { ScriptExecutionContract } from 'runar-testing';

const compiled = ScriptExecutionContract.fromSource(source, { count: 0n });
const result = compiled.execute('increment', []);
console.log(result.success);  // true
```

This compiles the contract with baked constructor args, then executes the locking + unlocking scripts through the BSV SDK's production script interpreter. Use this for validation that the compiled Bitcoin Script matches the interpreter.

---

## Production Integration: TypeScript (@bsv/sdk)

For production deployments with full control over transaction construction, use `@bsv/sdk` directly with the compiled locking script.

### Deploy a Contract

```typescript
import { readFileSync } from 'node:fs';
import { PrivateKey, Transaction, P2PKH, ARC, LockingScript } from '@bsv/sdk';
import { RunarContract } from 'runar-sdk';

// Load compiled artifact
const artifact = JSON.parse(readFileSync('artifacts/Counter.runar.json', 'utf8'));
const contract = new RunarContract(artifact, [0n]); // count = 0

// The locking script is the contract bytecode + embedded constructor args
// For stateful contracts, it also includes the OP_RETURN-delimited state suffix
const lockingScript = LockingScript.fromHex(contract.getLockingScript());

// Build deployment transaction
const privKey = PrivateKey.fromWIF('...');
const deployTx = new Transaction();
deployTx.addInput({
  sourceTransaction: fundingTx,
  sourceOutputIndex: 0,
  unlockingScriptTemplate: new P2PKH().unlock(privKey),
});
deployTx.addOutput({ lockingScript, satoshis: 10_000 });
deployTx.addOutput({
  lockingScript: new P2PKH().lock(privKey.toAddress()),
  change: true,
});
await deployTx.fee();
await deployTx.sign();

// Broadcast via ARC
const broadcaster = new ARC('https://arc.taal.com');
const { txid } = await deployTx.broadcast(broadcaster);
```

### Call a Stateless Method (Spend)

For stateless contracts (P2PKH, Escrow), spending consumes the UTXO with no continuation:

```typescript
import { UnlockingScript } from '@bsv/sdk';

// Build the unlocking script: method arguments + method selector
const unlockHex = contract.buildUnlockingScript('unlock', [sigHex, pubKeyHex]);

const spendTx = new Transaction();
spendTx.addInput({
  sourceTransaction: deployTx,
  sourceOutputIndex: 0,
  unlockingScript: UnlockingScript.fromHex(unlockHex),
});
// Add outputs (payment, change, etc.)
spendTx.addOutput({ ... });
await spendTx.fee();
await spendTx.sign();
await spendTx.broadcast(broadcaster);
```

### Call a Stateful Method (State Transition)

Stateful contracts (Counter, FungibleToken) spend the current UTXO and create a new one with updated state. The compiler-injected `checkPreimage` (the OP_PUSH_TX pattern) makes the script check that the spending transaction contains the correct updated output.

Let the SDK build the spending transaction, the BIP-143 preimage and the unlocking script:

The `contract` you call must come from `deploy()` / `fromTxId()`. A `RunarContract` you built with `new` and deployed by hand with raw `@bsv/sdk` (as above) does not know its UTXO, and `call()` throws "contract is not deployed". Reconnect it to the UTXO you broadcast:

```typescript
import { RunarContract } from 'runar-sdk';

// `provider` and `signer` as in the Counter walkthrough above
const deployTxid = deployTx.id('hex');
const contract = await RunarContract.fromTxId(artifact, deployTxid, 0, provider);
const { txid } = await contract.call('increment', [], provider, signer);
```

You never sign the preimage. Since BUG-100 the OP_PUSH_TX signature that authenticates `txPreimage` is derived on-chain from the preimage itself, so the spender supplies no `<sig>` for it; an unlocking script that still pushes one has an extra item and fails. The unlocking script of a stateful method is:

```
[_codePart] <declared parameters> <txPreimage> [method selector]
```

- `_codePart` is present only when the method's ABI entry has `usesCodePart: true` (it builds a continuation output or reads variable-length state).
- `<declared parameters>` are the ABI parameters before `txPreimage`, in order: the ones you declared, then `_changePKH` / `_changeAmount` / `_newAmount` where the method has them.
- `<txPreimage>` is the BIP-143 sighash preimage.
- The method selector is present only when the contract has more than one public method.

For `Counter.increment` that is `<_codePart> <_newAmount> <txPreimage> <method selector>`. The full rules are in [spec/abi.md](../spec/abi.md) section 7.4. `buildUnlockingScript` assembles only the declared arguments, the optional witness and the selector, which is all a stateless method needs; use `call()` for stateful methods.

### Multi-Method Dispatch

For contracts with multiple public methods, the unlocking script includes a method selector index:

```typescript
// Escrow has 2 methods: release(0), refund(1). Each takes two signatures.
const unlock = contract.buildUnlockingScript('refund', [buyerSigHex, arbiterSigHex]);
// Internally appends OP_1 (method index 1) after the arguments
```

### Read State from an Existing UTXO

```typescript
import { extractStateFromScript } from 'runar-sdk';

// Fetch the UTXO's locking script from the blockchain
const utxo = await provider.getTransaction(txid);
const scriptHex = utxo.outputs[0].script;

// Extract the state fields
const state = extractStateFromScript(artifact, scriptHex);
console.log(state.count);  // 2n
```

---

## Production Integration: Go (go-sdk)

The Go BSV SDK (`github.com/bsv-blockchain/go-sdk`) provides the same capabilities for transaction construction.

### Deploy a Contract

```go
package main

import (
    "encoding/hex"
    "log"

    "github.com/bsv-blockchain/go-sdk/primitives/ec"
    "github.com/bsv-blockchain/go-sdk/script"
    "github.com/bsv-blockchain/go-sdk/transaction"
    "github.com/bsv-blockchain/go-sdk/transaction/sighash"
)

func main() {
    // Load the compiled locking script hex from the artifact
    lockingScriptHex := artifact.Script // from JSON artifact

    // Generate or load a keypair
    privKey, _ := ec.NewPrivateKey()
    pubKey := privKey.PubKey()
    address, _ := script.NewAddressFromPublicKey(pubKey, true)

    // Build deployment transaction
    deployTx := transaction.NewTransaction()

    // Add funding input (P2PKH UTXO you control)
    _ = deployTx.AddInputFrom(
        fundingTxID,   // hex txid of the funding UTXO
        0,             // output index
        fundingScript, // P2PKH locking script of the funding UTXO
        100_000,       // satoshis in the funding UTXO
        nil,           // unlocking script (will be signed below)
    )

    // Output 0: contract UTXO
    lockScript, _ := script.NewFromHex(lockingScriptHex)
    deployTx.AddOutput(&transaction.TransactionOutput{
        Satoshis:      10_000,
        LockingScript: lockScript,
    })

    // Output 1: change back to sender
    changeScript, _ := script.NewP2PKHFromAddress(address)
    deployTx.AddOutput(&transaction.TransactionOutput{
        Satoshis:      89_000, // 100k - 10k - ~1k fee
        LockingScript: changeScript,
    })

    // Sign the funding input
    sigHash, _ := deployTx.CalcInputSignatureHash(0, sighash.AllForkID)
    sig, _ := privKey.Sign(sigHash)
    sigBytes := append(sig.Serialize(), byte(sighash.AllForkID))

    unlockScript := &script.Script{}
    _ = unlockScript.AppendPushData(sigBytes)
    _ = unlockScript.AppendPushData(pubKey.Compressed())
    deployTx.Inputs[0].UnlockingScript = unlockScript

    // Broadcast (use your preferred provider)
    rawTx := hex.EncodeToString(deployTx.Bytes())
    log.Printf("Deploy txid: %s", deployTx.TxID())
}
```

### Call a Stateful Method

Use the Rúnar Go SDK (`packages/runar-go`) to build the spending transaction, the preimage and the unlocking script. `Call` signs and broadcasts through your `Provider` and `Signer`:

As in the TypeScript section, the contract must come from `Deploy()` / `FromTxId()`: a contract deployed by hand with go-sdk (as above) does not know its UTXO, and `Call` returns an error ("contract is not deployed"). Reconnect it first:

```go
// artifact is the runar.RunarArtifact loaded from the JSON artifact; provider is a
// runar.Provider (for example runar.NewWhatsOnChainProvider("mainnet")); signer is a
// runar.Signer (for example runar.NewLocalSigner(privKeyHex)).
contract, err := runar.FromTxId(&artifact, deployTx.TxID().String(), 0, provider)
if err != nil {
    log.Fatalf("reconnect failed: %v", err)
}
txid, _, err := contract.Call("increment", []interface{}{}, provider, signer, nil)
if err != nil {
    log.Fatalf("call failed: %v", err)
}
log.Printf("Call txid: %s", txid)
```

Do not sign the preimage yourself. The OP_PUSH_TX signature is derived on-chain from the preimage (BUG-100), so the unlocking script of a stateful method is `[_codePart] <declared parameters> <txPreimage> [method selector]` with no spender-supplied `<sig>` for it. See the TypeScript section above and [spec/abi.md](../spec/abi.md) section 7.4.

### Script Execution (Local Verification)

Verify that a spending transaction is valid before broadcasting:

```go
import "github.com/bsv-blockchain/go-sdk/script/interpreter"

eng := interpreter.NewEngine()
err := eng.Execute(
    interpreter.WithScripts(lockingScript, unlockingScript),
    interpreter.WithAfterGenesis(),   // enable BSV Genesis opcodes
    interpreter.WithAfterChronicle(), // Chronicle policy: stateful, EC and NIST scripts use OP_2MUL / OP_2DIV
    interpreter.WithForkID(),         // enable BIP-143 sighash
    // Scripts that run checkSig or checkPreimage also need
    // interpreter.WithTx(spendTx, 0, prevOut), as packages/runar-go/script_vm.go does.
)
if err != nil {
    log.Fatalf("Script execution failed: %v", err)
}
```

---

## Provider & Signer Interfaces

The SDK abstracts blockchain access and key management:

### Provider

```typescript
interface Provider {
  getTransaction(txid: string): Promise<Transaction>;
  getRawTransaction(txid: string): Promise<string>;  // returns raw tx hex
  broadcast(rawTx: string): Promise<string>;  // returns txid
  getUtxos(address: string): Promise<UTXO[]>;
  getContractUtxo(scriptHash: string): Promise<UTXO | null>;
  getNetwork(): 'mainnet' | 'testnet';
  getFeeRate(): Promise<number>;  // satoshis per KB (default: 100, i.e. 0.1 sat/byte for BSV)
}
```

Built-in implementations: `WhatsOnChainProvider` (production), `MockProvider` (testing).

### Signer

```typescript
interface Signer {
  getPublicKey(): Promise<string>;
  getAddress(): Promise<string>;
  sign(txHex: string, inputIndex: number, subscript: string, satoshis: number, sigHashType?: number): Promise<string>;
}
```

Built-in implementations: `LocalSigner` (in-memory key, testing/CLI), `ExternalSigner` (hardware wallet callback).

---

## Cross-Compiler Workflow

The maintained compilers (TypeScript, Go, Rust, Python, Zig) target byte-identical Bitcoin Script for the same contract on the shared conformance corpus. You can:

1. **Write** in any supported format (`.runar.ts`, `.runar.zig`, `.runar.go`, `.runar.rs`, `.runar.sol`, `.runar.move`, `.runar.py`)
2. **Test** with the native test runner (`vitest`, `cd examples/zig && zig build test`, `go test`, `cargo test`, `pytest`)
3. **Compile** with any compiler
4. **Deploy** the same artifact from any language

The ANF IR is the portable interchange format. Compile only IR that you made yourself from source that you have read: IR input skips the parser, the validator and the type checker, see [IR input must be trusted](../spec/ir-format.md#ir-input-must-be-trusted).

```bash
runar compile Counter.runar.ts --ir          # generates Counter-anf.json
runar-go --ir Counter-anf.json -o Counter.json
runar-rust --ir Counter-anf.json -o Counter.json
```

Compilers that consume the same ANF IR produce identical `script` hex. The conformance test suite validates this on the shared corpus.

---

## Deployment SDKs

Deployment SDKs are available in seven languages: TypeScript, Go, Rust, Python, Zig, Ruby and Java (see each package README; Go, Rust and Python are shown below). Each provides the same API surface: `RunarContract` for lifecycle management, `Provider` for blockchain access, and `Signer` for key operations.

### Go SDK (`packages/runar-go/`)

```go
import runar "github.com/icellan/runar/packages/runar-go"

// Load artifact
artifact := runar.RunarArtifact{}
json.Unmarshal(data, &artifact)

// Create contract
contract := runar.NewRunarContract(&artifact, []interface{}{pubKeyHash})

// Deploy
provider := runar.NewMockProvider("testnet")
signer, err := runar.NewLocalSigner(wifKey) // WIF or 64-char hex private key
txid, tx, err := contract.Deploy(provider, signer, runar.DeployOptions{Satoshis: 50000})

// Call
txid, tx, err = contract.Call("unlock", []interface{}{sig, pubKey}, provider, signer, nil)
```

This Go snippet shows call shapes only. It adds no funding UTXO, so `Deploy` fails as written; add one for the signer's address with `provider.AddUtxo`.

The Go SDK provides `LocalSigner` which wraps `github.com/bsv-blockchain/go-sdk` for real ECDSA signing with BIP-143 sighash computation. It accepts either a WIF-encoded key or a 64-char hex private key. For custom signing logic (hardware wallets, custodial APIs), use `ExternalSigner` with a callback instead.

### Rust SDK (`packages/runar-rs/src/sdk/`)

```rust
use runar::sdk::*;

// Load artifact
let artifact: RunarArtifact = serde_json::from_str(&data)?;

// Create contract
let mut contract = RunarContract::new(artifact, vec![SdkValue::Bytes(pub_key_hash)]);

// Deploy
let mut provider = MockProvider::new("testnet");
let signer = MockSigner::new();
let (txid, _) = contract.deploy(&mut provider, &signer, &DeployOptions {
    satoshis: 50000,
    ..Default::default()
})?;

// Call
let (txid, _) = contract.call("unlock", &[sig, pub_key], &mut provider, &signer, None)?;
```

This Rust snippet shows call shapes only and fails as written. The default `MockProvider` validates broadcasts, so a working version needs a funding UTXO (`provider.add_utxo`) and real signatures (`LocalSigner`, not `MockSigner`).

The Rust SDK provides `LocalSigner` which uses `k256` for real ECDSA signing with manual BIP-143 sighash computation. It accepts either a WIF-encoded key or a 64-char hex private key. For custom signing logic (hardware wallets, custodial APIs), use `ExternalSigner` with a closure instead.

### Python SDK (`packages/runar-py/runar/sdk/`)

```python
import json
from runar.sdk import (
    RunarContract, RunarArtifact, MockProvider, LocalSigner,
    DeployOptions, Utxo, build_p2pkh_script,
)

# Load artifact
with open("artifacts/Counter.runar.json") as f:
    artifact = RunarArtifact.from_dict(json.load(f))

# Provider, signer and a funding UTXO locked to the signer's own key
signer = LocalSigner("11" * 32)  # throwaway test key
provider = MockProvider("testnet")
provider.add_utxo(signer.get_address(), Utxo(
    txid="aa" * 32, output_index=0,
    satoshis=100_000, script=build_p2pkh_script(signer.get_public_key()),
))

# Create, deploy, call
contract = RunarContract(artifact, [0])
txid, tx = contract.deploy(provider, signer, DeployOptions(satoshis=50000))
txid, tx = contract.call("increment", [], provider, signer)
```

The Python SDK provides `MockSigner` for unit tests; its placeholder signatures are refused by a validating `MockProvider` when `bsv-sdk` is installed. For custom signing logic (hardware wallets, custodial APIs), use `ExternalSigner` with a callback. Zero required dependencies — hash functions use stdlib `hashlib`.
