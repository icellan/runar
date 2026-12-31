# Rúnar ABI Specification

**Version:** 1.0.0-rc.1
**Status:** Draft

This document specifies the Application Binary Interface (ABI) for Rúnar smart contracts. The ABI defines how constructor parameters, method parameters, and state fields are encoded and decoded for on-chain interaction.

---

## 1. Overview

The ABI serves as the interface contract between:

- The **compiler**, which produces the ABI as part of the artifact.
- The **SDK**, which uses the ABI to construct unlocking scripts and decode state.
- **External tools**, which may inspect or interact with deployed contracts.

The ABI describes:
1. Constructor parameters (for deployment).
2. Public method signatures (for spending).
3. State field layout (for stateful contracts).

---

## 2. ABI Schema

```json
{
    "constructor": {
        "params": [
            { "name": "string", "type": "string" }
        ]
    },
    "methods": [
        {
            "name": "string",
            "params": [
                { "name": "string", "type": "string" }
            ],
            "isPublic": true
        }
    ]
}
```

---

## 3. Constructor ABI

### 3.1 Structure

```json
{
    "constructor": {
        "params": [
            { "name": "paramName", "type": "TypeName" }
        ]
    }
}
```

### 3.2 Fields

| Field | Type | Description |
|---|---|---|
| `params` | `Param[]` | Ordered list of constructor parameters |

Each `Param`:

| Field | Type | Description |
|---|---|---|
| `name` | `string` | Parameter name (matches source code) |
| `type` | `string` | Rúnar type name (see Type Encoding below) |

### 3.3 Semantics

Constructor parameters correspond to the values embedded in the locking script at deployment time. They fill the placeholders in the script template.

### 3.4 Parameter Order

Parameters are listed in **declaration order** (matching the constructor signature in source). Order is significant: each `constructorSlots` entry names its argument by position (`paramIndex`), and SDKs splice `constructorArgs[paramIndex]` into the script. Reordering `params` binds the wrong values.

### 3.5 Example

Source:
```typescript
constructor(pubKeyHash: Addr, minAmount: bigint) {
    super(pubKeyHash, minAmount);
    this.pubKeyHash = pubKeyHash;
    this.minAmount = minAmount;
}
```

ABI:
```json
{
    "constructor": {
        "params": [
            { "name": "pubKeyHash", "type": "Addr" },
            { "name": "minAmount", "type": "bigint" }
        ]
    }
}
```

---

## 4. Method ABI

### 4.1 Structure

```json
{
    "methods": [
        {
            "name": "methodName",
            "params": [
                { "name": "paramName", "type": "TypeName" }
            ],
            "isPublic": true
        }
    ]
}
```

### 4.2 Fields

Each method entry:

| Field | Type | Description |
|---|---|---|
| `name` | `string` | Method name |
| `params` | `Param[]` | Ordered list of method parameters |
| `isPublic` | `boolean` | Whether the method is a public entry point |
| `isTerminal` | `boolean` (optional) | Set to `true` on a public method of a `StatefulSmartContract` that mutates no state and emits no state or data output, so it builds no continuation. Absent otherwise, and absent on stateless contracts |
| `usesCodePart` | `boolean` (optional) | Set to `true` when the method's script reads `_codePart`, which the SDK must then supply in the unlocking script. Absent means it must not |
| `sigHashType` | `number` (optional) | BIP-143 sighash byte the method's covenant commits to, set by `@sighash` (or by the `SIGHASH_SINGLE` default of mutate-only contracts, §7.4). The SDK builds the preimage under it. Absent means `ALL\|FORKID` (`0x41`) |
| `bindingVariant` | `"all"` (optional) | The method, or a private helper it calls, checks its preimage with the `@bindingVariant all` construction. Only a spending transaction with nVersion greater than 1 can satisfy it, so an SDK must build version 2. Absent means the default construction, which is valid at every nVersion. An artifact from a compiler without this field does not say which one a stateless method uses |

### 4.3 Method Dispatch

For multi-method contracts, the unlocking script includes a method index as the last push data item. The locking script's dispatch table routes to the correct method based on this index. The dispatch index is the position of the method among the `isPublic` methods, in `methods` array order. The array also lists private methods, which are not counted.

- **Single-method contracts**: No method selector is pushed onto the unlocking script.
- **Multi-method contracts**: The unlocking script includes the method index as the last push data item.

### 4.4 Parameter Order and Unlocking Script Layout

For a method with parameters `[p1, p2, ..., pn]`, the unlocking script pushes values in **forward order** (matching declaration order):

```
Unlocking script: <p1> <p2> ... <pn-1> <pn> [<method_index>]
```

This results in `p1` at the bottom of the stack and `pn` on top when the locking script begins execution. The first parameter is pushed first (ending up deepest), and the last parameter is pushed last (ending up on top).

### 4.5 Example

Source:
```typescript
public unlock(sig: Sig, pubKey: PubKey): void { ... }
public refund(sig: Sig, preimage: SigHashPreimage): void { ... }
```

ABI:
```json
{
    "methods": [
        {
            "name": "unlock",
            "params": [
                { "name": "sig", "type": "Sig" },
                { "name": "pubKey", "type": "PubKey" }
            ],
            "isPublic": true
        },
        {
            "name": "refund",
            "params": [
                { "name": "sig", "type": "Sig" },
                { "name": "preimage", "type": "SigHashPreimage" }
            ],
            "isPublic": true
        }
    ]
}
```

Unlocking script to call `unlock`:
```
<sig> <pubKey> OP_0
```
(OP_0 is the method index for `unlock`)

Unlocking script to call `refund`:
```
<sig> <preimage> OP_1
```
(OP_1 is the method index for `refund`)

---

## 5. Type Encoding

### 5.1 Type Names

Types are encoded as strings in the ABI:

| Rúnar Type | ABI Type String | Encoding Description |
|---|---|---|
| `bigint` | `"bigint"` | Script number (LE sign-magnitude, minimal) |
| `boolean` | `"boolean"` | `OP_TRUE` (0x01) or `OP_FALSE` (empty) |
| `ByteString` | `"ByteString"` | Raw bytes |
| `PubKey` | `"PubKey"` | 33 bytes (compressed secp256k1 key) |
| `Sig` | `"Sig"` | DER-encoded signature + sighash byte |
| `Sha256` | `"Sha256"` | 32 bytes |
| `Ripemd160` | `"Ripemd160"` | 20 bytes |
| `Addr` | `"Addr"` | 20 bytes |
| `SigHashPreimage` | `"SigHashPreimage"` | Variable-length bytes |
| `Point` | `"Point"` | 64 bytes (x[32] || y[32], big-endian, no prefix) |
| `P256Point` | `"P256Point"` | 64 bytes (NIST P-256, same layout as `Point`) |
| `P384Point` | `"P384Point"` | 96 bytes (NIST P-384, x[48] || y[48], big-endian) |
| `RabinSig` | `"RabinSig"` | Script number |
| `RabinPubKey` | `"RabinPubKey"` | Script number |
| `FixedArray<T, N>` | `"FixedArray<T, N>"` | N consecutive push data items |

### 5.2 bigint Encoding

Integers are encoded as **Bitcoin Script numbers**:

1. Little-endian byte order.
2. Sign-magnitude: the most significant bit of the last byte is the sign bit.
3. Minimal encoding: no unnecessary leading zero bytes (except when needed for the sign bit).

| Value | Hex Encoding | Push Opcode |
|---|---|---|
| `0` | (empty) | `OP_0` |
| `1` | `01` | `OP_1` |
| `-1` | `81` | `OP_1NEGATE` |
| `127` | `7f` | `<1> 7f` |
| `128` | `8000` | `<2> 8000` |
| `-128` | `8080` | `<2> 8080` |
| `255` | `ff00` | `<2> ff00` |
| `256` | `0001` | `<2> 0001` |

### 5.3 boolean Encoding

| Value | Script Encoding |
|---|---|
| `true` | `OP_TRUE` (0x51, which pushes byte `0x01`) |
| `false` | `OP_FALSE` (0x00, which pushes empty byte vector) |

### 5.4 ByteString and Domain Type Encoding

Byte data is pushed using the standard push data opcodes:

| Data Length | Push Method |
|---|---|
| 0 bytes | `OP_0` |
| 1-75 bytes | `<length_byte> <data>` (direct push) |
| 76-255 bytes | `OP_PUSHDATA1 <1-byte-length> <data>` |
| 256-65535 bytes | `OP_PUSHDATA2 <2-byte-length-LE> <data>` |
| 65536+ bytes | `OP_PUSHDATA4 <4-byte-length-LE> <data>` |

Domain types (PubKey, Sig, Sha256, Ripemd160, Addr, SigHashPreimage, Point, P256Point, P384Point) use the same encoding -- they are just byte vectors with expected sizes. A public method's fixed-width parameters (`Point`, `P256Point`, `P384Point`, `Sha256`, `Ripemd160`, `Addr`, and `PubKey` unless its value only reaches `checkSig` / `checkMultiSig` / `hash160`) are length-checked at method entry; `Sig` and variable-length types are not. See `spec/type-system.md`, "Fixed-width parameters".

### 5.5 FixedArray Encoding

A `FixedArray<T, N>` is encoded as N separate push data items, one per element, in **forward order** (element 0 is pushed first, ending up deepest on the stack):

```
FixedArray<PubKey, 3> = [pk1, pk2, pk3]

Script: <pk1> <pk2> <pk3>
Stack:  [pk3, pk2, pk1]   (pk3 on top)
```

---

## 6. State Field Descriptors

### 6.1 Structure

State fields are described separately from the ABI but are included in the artifact:

```json
{
    "stateFields": [
        {
            "name": "counter",
            "type": "bigint",
            "index": 0,
            "ctorParamIndex": 0
        },
        {
            "name": "owner",
            "type": "PubKey",
            "index": 1,
            "ctorParamIndex": 1
        }
    ]
}
```

### 6.2 Fields

| Field | Type | Description |
|---|---|---|
| `name` | `string` | Property name |
| `type` | `string` | Rúnar type (same encoding as ABI types) |
| `index` | `number` | Declaration position of the property among ALL contract properties (after `FixedArray` expansion), initialized and readonly properties included. Use it only to order state fields: it is monotonic but neither 0-based-contiguous nor a constructor-argument position |
| `ctorParamIndex` | `number` (optional) | Position in `abi.constructor.params` of the constructor argument that seeds this field at deploy, i.e. its position among the properties that have no `initialValue`, the expanded leaves of one `FixedArray` counted once (for any source-compiled contract this is also the position `constructorSlots[].paramIndex` uses, since no constructor parameter can be a `FixedArray`). Present exactly when `initialValue` is absent. SDKs seed the field from `constructorArgs[ctorParamIndex]` and refuse a field that carries neither `initialValue` nor `ctorParamIndex` (an artifact that predates the field must be recompiled) |
| `initialValue` | (optional) | Compile-time default of an initialized property; the field is not a constructor argument |

### 6.3 State Serialization Format

State is encoded in the locking script after an `OP_RETURN` separator:

```
<code_part> OP_RETURN <field_0> <field_1> ... <field_n>
```

Fixed-width fields are written as raw bytes and variable-length fields with a length prefix. The width follows from the field's `type`; artifacts from the TypeScript compiler also state it in the top-level `stateFields[].encoding` (see `artifact-format.md` §3.9). Fields are appended in **index order** (field 0 first). The `OP_RETURN` opcode terminates script execution, so the state fields are never executed as opcodes. The contract reads its state from the sighash preimage (which includes the full scriptCode).

### 6.4 State Reading

The contract reads its current state from the **sighash preimage** rather than from the stack. The preimage contains the scriptCode, which includes the state data. The compiler generates code to parse the state from the scriptCode portion of the preimage.

### 6.5 State Writing

When a stateful method modifies state, the compiler generates code to:

1. Serialize the new state values.
2. Construct the new locking script: `<code_part> OP_RETURN <field_0> ... <field_n>`.
3. Place the result in the expected output.
4. Use `checkPreimage` to verify the output matches.

---

## 7. ABI for Common Patterns

### 7.1 P2PKH (Pay-to-Public-Key-Hash)

```json
{
    "constructor": {
        "params": [
            { "name": "pubKeyHash", "type": "Addr" }
        ]
    },
    "methods": [
        {
            "name": "unlock",
            "params": [
                { "name": "sig", "type": "Sig" },
                { "name": "pubKey", "type": "PubKey" }
            ],
            "isPublic": true
        }
    ]
}
```

### 7.2 Multi-Sig (2-of-3)

```json
{
    "constructor": {
        "params": [
            {
                "name": "pk1",
                "type": "PubKey"
            },
            {
                "name": "pk2",
                "type": "PubKey"
            },
            {
                "name": "pk3",
                "type": "PubKey"
            }
        ]
    },
    "methods": [
        {
            "name": "unlock",
            "params": [
                {
                    "name": "sig1",
                    "type": "Sig"
                },
                {
                    "name": "sig2",
                    "type": "Sig"
                }
            ],
            "isPublic": true
        }
    ]
}
```

### 7.3 Counter (Stateful)

```json
{
    "constructor": {
        "params": [
            {
                "name": "count",
                "type": "bigint"
            }
        ]
    },
    "methods": [
        {
            "name": "increment",
            "params": [
                {
                    "name": "_newAmount",
                    "type": "bigint"
                },
                {
                    "name": "txPreimage",
                    "type": "SigHashPreimage"
                }
            ],
            "isPublic": true,
            "sigHashType": 67,
            "usesCodePart": true
        },
        {
            "name": "decrement",
            "params": [
                {
                    "name": "_newAmount",
                    "type": "bigint"
                },
                {
                    "name": "txPreimage",
                    "type": "SigHashPreimage"
                }
            ],
            "isPublic": true,
            "sigHashType": 67,
            "usesCodePart": true
        }
    ]
}
```

State fields:
```json
[
    { "name": "count", "type": "bigint", "index": 0, "ctorParamIndex": 0,
      "encoding": "num2bin-le8", "byteLength": 8, "byteOffset": 0, "tailOffset": -8 }
]
```

### 7.4 Implicit Parameters for Stateful Contracts

Stateful contract public methods get **implicit parameters** injected by the compiler. They do not appear in the source code, they are listed in the ABI, and the SDK/caller **must** provide them when constructing the unlocking script:

| Parameter | Type | Description |
|---|---|---|
| `_changePKH` | `Ripemd160` | Change address hash. Present on methods that build a continuation, except under `SIGHASH_SINGLE` |
| `_changeAmount` | `bigint` | Change satoshis. Present with `_changePKH` |
| `_newAmount` | `bigint` | Satoshis of the continuation output. Present on methods that mutate state or add data outputs without calling `addOutput` or `addRawOutput` |
| `txPreimage` | `SigHashPreimage` | The sighash preimage for BIP-143. Used by the compiler-injected `checkPreimage` call to verify the transaction context. |
| `_prevOutScript_<i>` | `ByteString` | Witness for `extractPrevOutputScript(i, ...)`, in any contract method that calls it |
| `_serialisedOutputs` | `ByteString` | Witness for `requireOutputP2PKH` |

**Unlocking script layout:** the OP_PUSH_TX signature that authenticates `txPreimage` is derived ON-CHAIN from the preimage itself (the compiler-injected `checkPreimage` binding lowers to a fixed `OP_CHECKSIGVERIFY` against the well-known generator-point key) — the spender never supplies it. The unlocking script is therefore, in order: `_codePart` (present exactly when the ABI entry has `usesCodePart: true`), the user-declared parameters in declaration order, `_changePKH`/`_changeAmount`/`_newAmount` where applicable, `txPreimage`, any intent witnesses, then the method selector on multi-method contracts. For the Counter example above, whose methods declare no parameters, calling `increment` requires the following unlocking script (the final item is the method selector):

```
<_codePart> <_newAmount> <txPreimage> OP_0
```

The `txPreimage` parameter is appended to the ABI method params (as shown in section 7.3). Compiler-injected intent witnesses follow it in ABI order: `_prevOutScript_<i>` (from `extractPrevOutputScript`) and `_serialisedOutputs` (from `requireOutputP2PKH`). On a multi-method contract the method selector is pushed last and is the top-most item. `txPreimage` is top-most only on a single-method contract with no intent witness.

**D25 (one continuation per input):** in a contract whose continuation methods are all mutate-only, those methods commit under `SIGHASH_SINGLE|FORKID` by default: their ABI entry carries `"sigHashType": 67` (`195` for `SINGLE|ANYONECANPAY|FORKID`), they declare `_newAmount` but no `_changePKH` / `_changeAmount`, the SDK builds the preimage under that mode, and the continuation must sit at the output index equal to the contract's input index. A contract that mixes a default continuation with `addOutput` methods or data outputs keeps `ALL|FORKID`. Both kinds of contract, and a contract with only `addOutput` methods of which at least one commits under a `SIGHASH_SINGLE` base, gain a trailing state field `_spentOutpointHash` (`Sha256`, 32 zero bytes at deploy, not a constructor parameter) that every continuation sets to `sha256(spent outpoint)`. An SDK reads the field from `stateFields`; an artifact without it, from an older compiler, is spent as before. In every stateful contract, a path of an `addOutput` / `addRawOutput` method that declares raw or data outputs and no `addOutput` is a compile error under every sighash mode (F-0163). See `docs/language-reference.md`, "One continuation per input (D25)".

**Note:** The `txPreimage` parameter name uses the compiler-internal name `txPreimage` (not `preimage`). This matches the implicit parameter registered during ANF lowering.

**History:** an earlier revision of this section (pre-BUG-100) described a second implicit parameter, `_opPushTxSig`, pushed as the bottom-most stack item. BUG-100's fix moved signature derivation on-chain, removing that stack slot; an SDK that still pushes a spender-supplied `_opPushTxSig` value produces an unlocking script with one extra item and fails.

---

## 8. ABI Validation Rules

A conforming ABI must satisfy:

1. **Non-empty constructor**: The constructor should typically have at least one parameter. Note: this is a recommendation, not enforced by the validator.
2. **Non-empty methods**: There must be at least one public method.
3. **Unique method names**: No two methods may share the same name.
4. **Public method presence**: At least one method must have `isPublic: true`.
5. **Valid types**: All type strings must be recognized Rúnar types.
6. **Unique parameter names**: Within each method, parameter names must be unique.
7. **Constructor-property alignment**: Constructor parameters must correspond 1:1 to contract properties (both readonly and mutable) in declaration order.
