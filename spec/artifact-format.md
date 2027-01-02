# Rúnar Compiled Artifact Format

**Version:** 1.0.0-rc.1
**Status:** Draft

This document specifies the JSON artifact produced by the Rúnar compiler. The artifact contains everything needed to deploy and interact with a compiled smart contract on Bitcoin SV.

---

## 1. Overview

When the Rúnar compiler processes a `.ts` source file, it produces a `.json` artifact file. This artifact is consumed by the Rúnar SDK at runtime to:

1. Deploy the contract (create the locking script with constructor parameters).
2. Call public methods (construct unlocking scripts).
3. Manage stateful contract interactions (encode/decode state).

---

## 2. Artifact Schema

```json
{
    "version": "string",
    "compilerVersion": "string",
    "contractName": "string",
    "abi": { ... },
    "script": "string",
    "asm": "string",
    "parentClass": "string",
    "sourceMap": { ... },
    "ir": { ... },
    "anf": { ... },
    "stateFields": [ ... ],
    "constructorSlots": [ ... ],
    "templateDigest": { ... },
    "codeSepIndexSlots": [ ... ],
    "codePartLenSlots": [ ... ],
    "codeSeparatorIndex": 0,
    "codeSeparatorIndices": [ ... ],
    "rawScriptSpans": [ ... ],
    "unsoundPrimitives": [ ... ],
    "pqPubKeyParams": [ ... ],
    "scriptCodeParams": [ ... ],
    "scriptCodePaths": [ ... ],
    "buildTimestamp": "string"
}
```

> **`ir.anf` and top-level `anf` are different fields and are not
> interchangeable.** `ir` is an optional debugging snapshot, written only when
> the compiler is invoked with `--ir`. Top-level `anf` is written whenever the
> contract has mutable state, and it is the one the SDKs read to compute state
> transitions. An SDK that looked under `ir.anf` would work on artifacts built
> with `--ir` and fail on every ordinary build of the same contract.

---

## 3. Field Definitions

### 3.1 `version`

- **Type**: `string`
- **Required**: Yes
- **Description**: Artifact format version. Uses `runar-v` prefix followed by semantic versioning.
- **Example**: `"runar-v1.0.0-rc.1"` (the value `ARTIFACT_VERSION` in `packages/runar-compiler/src/artifact/assembler.ts` stamps today)
- **Rules**: The SDK SHOULD reject artifacts with a major version it does not support.
- **Status**: **Not enforced by any tier.** No SDK currently inspects this field; an artifact carrying any `version` string, or a future major version, is accepted and deployed. The rule is stated as a requirement on future work, not as a description of current behaviour — treat a version mismatch as undetected, not as rejected.

### 3.2 `compilerVersion`

- **Type**: `string`
- **Required**: Yes
- **Description**: Version of the Rúnar compiler that produced this artifact.
- **Example**: `"1.0.0-rc.1"` (the value `DEFAULT_COMPILER_VERSION` in `packages/runar-compiler/src/artifact/assembler.ts` stamps today)
- **Rules**: Informational. The SDK MAY warn if the compiler version is significantly older or newer than the SDK version.

### 3.3 `contractName`

- **Type**: `string`
- **Required**: Yes
- **Description**: The name of the contract class.
- **Example**: `"P2PKH"`
- **Rules**: Must match the class name in the source file.

### 3.4 `abi`

- **Type**: `ABI` object (see `abi.md` for full specification)
- **Required**: Yes
- **Description**: The Application Binary Interface describing the constructor and all public methods.
- **Example**:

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

Method entries may carry these optional fields (full definitions in `abi.md` §4.2):

| Field | Type | Description |
|---|---|---|
| `isTerminal` | `boolean` | Stateful method that builds no continuation. Absent means false |
| `usesCodePart` | `boolean` | The unlocking script must supply `_codePart`. Absent means false |
| `sigHashType` | `number` | Non-default BIP-143 sighash byte for the preimage. Absent means `0x41` |

### 3.5 `script`

- **Type**: `string` (hexadecimal)
- **Required**: Yes
- **Description**: The compiled locking script as a hex-encoded byte string. This is the **script template** -- it contains `OP_0` (`00`) byte placeholders at positions where constructor parameter values will be spliced in during deployment.
- **Example**: `"76a90088ac"` (the `00` at byte offset 2 is a placeholder for `pubKeyHash`)

#### Placeholder Mechanism

The compiler emits `OP_0` (hex `00`) as a 1-byte placeholder wherever a constructor parameter value belongs. The byte offset of each placeholder is recorded in the `constructorSlots` array (see section 3.10). At deployment time, the SDK replaces the 2-hex-char `00` at each recorded byte offset with the encoded argument value (push data opcode + serialized value).

For example, given `constructorSlots: [{ "paramIndex": 0, "byteOffset": 2 }]`, the SDK knows to replace the `00` at byte offset 2 in the script hex with the serialized `pubKeyHash` value.

### 3.6 `asm`

- **Type**: `string`
- **Required**: Yes
- **Description**: Human-readable assembly representation of the script. Uses standard Bitcoin Script opcode mnemonics.
- **Example**: `"OP_DUP OP_HASH160 OP_0 OP_EQUALVERIFY OP_CHECKSIG"`
- **Rules**: Opcodes are separated by single spaces. Constructor parameter placeholders appear as `OP_0` in the assembly. Literal data is shown as hex.

### 3.7 `sourceMap`

- **Type**: `SourceMap` object
- **Required**: No (may be omitted for production builds)
- **Description**: Maps byte offsets in the compiled script back to source locations for debugging.

```json
{
    "mappings": [
        {
            "opcodeIndex": 0,
            "sourceFile": "P2PKH.ts",
            "line": 12,
            "column": 8
        },
        {
            "opcodeIndex": 1,
            "sourceFile": "P2PKH.ts",
            "line": 12,
            "column": 8
        }
    ]
}
```

#### SourceMap Mapping Entry

| Field | Type | Description |
|---|---|---|
| `opcodeIndex` | `number` | 0-based index of the opcode in the compiled script, a push with its data counting as one. Every opcode of `script` counts, also those in a `rawScriptSpans` range (section 3.17) and those in a branch that is not taken. A raw span has at most one mapping, at its first opcode |
| `sourceFile` | `string` | Source file name |
| `line` | `number` | 1-based line number in source |
| `column` | `number` | 0-based column in source |

### 3.8 `ir`

- **Type**: `{ anf?: ANFProgram; stack?: StackProgram }` (see `ir-format.md` and `stack-ir.md`)
- **Required**: No (optional, included when compiler flag `--ir` is set)
- **Description**: Optional IR snapshots for debugging and conformance checking. Contains optional `anf` (the canonical ANF IR) and optional `stack` (the Stack IR) sub-fields.

### 3.9 `stateFields`

- **Type**: `StateField[]`
- **Required**: No (optional; omitted for stateless contracts)
- **Description**: Describes the mutable state fields of the contract, their types, and their order in the state serialization. Only present for stateful contracts.

```json
[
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
```

#### StateField Entry

| Field | Type | Description |
|---|---|---|
| `name` | `string` | Property name |
| `type` | `string` | Rúnar type |
| `index` | `number` | Declaration position of the property among ALL contract properties (after `FixedArray` expansion), initialized and readonly properties included. Use it only to order state fields: it is monotonic but neither 0-based-contiguous nor a constructor-argument position |
| `ctorParamIndex` | `number` (optional) | Position in `abi.constructor.params` of the constructor argument that seeds this field at deploy, i.e. its position among the properties that have no `initialValue`, the expanded leaves of one `FixedArray` counted once (for any source-compiled contract this is also the position `constructorSlots[].paramIndex` uses, since no constructor parameter can be a `FixedArray`). Present exactly when `initialValue` is absent. SDKs seed the field from `constructorArgs[ctorParamIndex]` and refuse a field that carries neither `initialValue` nor `ctorParamIndex` (an artifact that predates the field must be recompiled) |
| `initialValue` | (optional) | Compile-time default of an initialized property; the field is not a constructor argument |
| `encoding` | `string` (optional) | Wire form of the field: `num2bin-le8` (bigint, 8 bytes little-endian sign-magnitude), `bool1` (1 byte), `raw` (fixed-size byte types, no framing) or `pushdata` (variable length, push-data framed) |
| `byteLength` | `number` (optional) | Serialized length. Omitted for `pushdata` fields. For a `FixedArray` field, the total over its leaves |
| `byteOffset` | `number` (optional) | Offset from the byte after `OP_RETURN`. Omitted when any preceding field is variable-length |
| `tailOffset` | `number` (optional) | Negative offset from the end of the locking script. Omitted when this or any following field is variable-length |
| `fixedArray` | `object` (optional) | On a regrouped `FixedArray` field: `elementType`, `length` and the `syntheticNames` of its scalar leaves |
| `invariant` | `true` (optional) | Present only when the compiler proves that no public method can change the field: every continuation the contract builds carries the value over. A `FixedArray` field has it only when every leaf does. Never `false`: when it is absent, the field may change, the compiler could not prove that it does not, or the artifact predates the key. Outputs built from caller-supplied bytes (`addRawOutput`, `addDataOutput`) are not covered. Emitted by all seven compilers |

The four layout descriptors (`encoding`, `byteLength`, `byteOffset`, `tailOffset`) are additive and are emitted by the TypeScript compiler only. Do not require them: an artifact from any other compiler omits them. `annotateStateFieldLayout` in `runar-ir-schema` computes them from `type`, `index` and, for a `FixedArray` field, `fixedArray.syntheticNames`.

For stateless contracts (no mutable properties), this field is omitted.

### 3.10 `constructorSlots`

- **Type**: `ConstructorSlot[]`
- **Required**: No (omitted when there are no constructor parameter placeholders)
- **Description**: Specifies byte offsets within the `script` hex string where constructor parameter values should be spliced in during deployment. Each slot identifies which constructor parameter it corresponds to and the exact byte offset in the compiled script.

```json
[
    {
        "paramIndex": 0,
        "byteOffset": 2
    }
]
```

#### ConstructorSlot Entry

| Field | Type | Description |
|---|---|---|
| `paramIndex` | `number` | Index into the constructor's `params` array (0-based) |
| `byteOffset` | `number` | Byte offset in the compiled script hex where this parameter's push data begins |

The SDK uses these offsets to splice serialized constructor argument values directly into the script bytes, rather than relying on string-based placeholder replacement. This is the preferred mechanism for deployment as it is more robust than textual substitution.

### 3.11 `parentClass`

- **Type**: `"SmartContract" | "StatefulSmartContract" | "UnsafeSmartContract"`
- **Required**: No (present on artifacts produced by current compilers)
- **Description**: The base class the contract extends. This is the authoritative stateful signal: a `StatefulSmartContract` with zero mutable fields still needs the terminal sighash subscript trim, and `stateFields` being absent does not distinguish it from a stateless contract.

### 3.12 `anf`

- **Type**: `ANFProgram` (see `ir-format.md`)
- **Required**: No — present whenever the contract has mutable state
- **Description**: The canonical ANF IR, at the TOP LEVEL of the artifact. This is the field the seven SDKs read to compute state transitions without a caller-supplied `newState`. It is emitted independently of the `--ir` flag and is **not** the same field as `ir.anf` (§3.8), which is an optional debugging snapshot.

### 3.13 `templateDigest`

- **Type**: `TemplateDigest`
- **Required**: No (emitted by the TypeScript compiler only, whenever it emits `constructorSlots`)
- **Description**: The recipe for recomputing the slot-excised template identity hash — the digest of the code part with every constructor slot's value bytes removed. Two deployments share a digest only when their arguments also have the same push headers, so values of different lengths give different digests. This is what lets a verifier recognise the contract behind an on-chain script.

| Field | Type | Description |
|---|---|---|
| `algorithm` | `"hash256-excised-slots"` | `hash256` (double SHA-256) over the resolved code part (the template with constructor args, codeSepIndex values and `codePartLenSlots` lengths filled in; no state section) with each constructor slot's VALUE bytes removed. The push header of a `data` or multi-byte `scriptnum` push stays in the hashed bytes. A single-opcode value (`OP_0`, `OP_1`..`OP_16`, `OP_1NEGATE`, a boolean) has no header, and its opcode byte is removed. `computeTemplateHash` in `runar-sdk` is the reference |
| `pieces` | `object[]` | Alternating code and slot pieces in script order, starting and ending with a code piece |

Each piece has `kind` (`"code"` or `"slot"`). A slot piece also has `byteOffset` (the slot's offset in the template script) and `slot` (the constructor parameter name, when known).

### 3.14 `codeSepIndexSlots`

- **Type**: `CodeSepIndexSlot[]`
- **Required**: No (omitted when the script contains no codeSepIndex placeholder)
- **Description**: Byte offsets of `push_codesep_index` placeholders in the script, in the same shape and for the same reason as `constructorSlots`: the value is not known until byte offsets exist, so the emitter reserves space and records where to patch.

### 3.15 `codePartLenSlots`

- **Type**: `{ byteOffset: number }[]`
- **Required**: No (omitted unless a `SIZE(_codePart)` pin's value is unknown at compile time)
- **Description**: A stateful contract with a variable-length state section pins `SIZE(_codePart)` with `OP_DUP <04 LL LL LL LL> OP_BIN2NUM OP_NUMEQUAL OP_VERIFY`. When a variable-width readonly constructor argument (`ByteString`, `bigint`) is baked into the code, the compiler cannot know the deployed length. Each entry gives the TEMPLATE byte offset of the first of the four little-endian length bytes. When an SDK deploys, it writes the deployed code-part length into those four bytes, in place, after splicing every constructor and codeSepIndex slot. That length includes any inscription envelope, because the envelope is part of `_codePart`. The field is fixed-width, so writing it moves no offset. The template carries a compile-time lower bound as a placeholder; the comparison is always an equality (N-051: a lower bound let a spender claim a truncated `_codePart` ending at a `0x6a` inside the baked value). An artifact matcher compares these four bytes against the candidate's own code-part length, not against the template.

### 3.16 `codeSeparatorIndex` / `codeSeparatorIndices`

- **Type**: `number` / `number[]`
- **Required**: No (present only for stateful contracts)
- **Description**: Byte offset(s) of `OP_CODESEPARATOR` in the locking script, needed to compute the BIP-143 sighash subscript. `codeSeparatorIndices` has one entry per **emitted** separator, in script order, not one per public method: a stateless method without `checkPreimage` emits none, and a method with several emits several. `codeSeparatorIndex` is the last of them. Which separator a method's params are checked after is in [`scriptCodeParams`](#320-scriptcodeparams--scriptcodepaths); do not index `codeSeparatorIndices` by method.

### 3.17 `rawScriptSpans`

- **Type**: `RawScriptSpan[]`
- **Required**: No (present only when the script has a raw span: a `checkPreimage` binding block or an `asm(...)` body)
- **Description**: Byte ranges produced by `raw_script` ANF nodes. These bytes are opaque: the stack analyzer cannot model their effect and relies on the declared arity, so a consumer must treat these ranges as unanalysable rather than as ordinary script.

### 3.18 `unsoundPrimitives`

- **Type**: `string[]`
- **Required**: No — **absent**, not empty, on any artifact that reaches no such builtin
- **Description**: Names of unsound primitives this artifact's script reaches. Read by the SDKs (`packages/runar-sdk/src/unsound-primitives.ts`) and by all six native tiers.

### 3.19 `pqPubKeyParams`

- **Type**: `{ index: number, name: string, scheme: string, length: number }[]`
- **Required**: No — **absent**, not empty, when no constructor param is a post-quantum public key
- **Description**: Constructor params passed directly as the public key of `verifyWOTS`, `verifyWOTSPlus` or a `verifySLHDSA_SHA2_*` verifier. `index` is the param's position in `abi.constructor.params`, `scheme` the verifier builtin, `length` the exact byte length that verifier splits its key at (WOTS+ 64; SLH-DSA 128s/128f 32, 192s/192f 48, 256s/256f 64). A key of any other length deploys fine and then refuses every valid signature, so all seven SDKs refuse a wrong-length value at construction, before anything is broadcast, with the same message. Entries are sorted by (`index`, `scheme`); the value is byte-identical across the seven compilers.
- **Rules**: Computed from the final ANF: a property load (directly, or through a local alias) reaching the verifier's third argument, in any method including private helpers. Not covered: a key passed to a private helper as an argument, a key supplied at spend time (e.g. hash-committed), a FixedArray element, and an initialized property. For artifacts that predate the field, the SDKs fall back to the same walk over top-level `anf` (stateful artifacts only).

### 3.20 `scriptCodeParams` / `scriptCodePaths`

- **Type**: `{ method: string, param: string, separator: number }[]`
- **Required**: No, **absent**, not empty, when no method has an entry
- **Description**: Which part of the locking script each `Sig` and `SigHashPreimage` param of a public method is checked against. A BIP-143 digest covers the script after the last executed `OP_CODESEPARATOR`, and `checkPreimage` emits one, so a `checkSig` before it and a `checkSig` after it need different digests. `separator` is the position in `codeSeparatorIndices` of the last separator executed before the check. `-1` means none: the whole script. `-2` means every path checks the param against more than one part: no single digest covers it.
- **Rules**: Computed from the final ANF, following branches, loops, private helpers and local aliases, for contracts that emit at least one separator. For a `StatefulSmartContract` it is recorded only when it differs from what an SDK infers without it (the separator at method entry), for example when the method calls `checkPreimage` itself. A method has no entry when its `checkPreimage` argument is not a `SigHashPreimage` param, or when the part depends on the path taken: some path checks its `Sig` params, or its `SigHashPreimage` params, against a different part than another path does, and not every path needs two parts. Such a method can be spendable on one path with the part an SDK uses without the field, so it is left to that rule and not refused. The whole field is absent when an `asm` body contains the byte `0xab`, because the compiler does not interpret it. Entries follow method order, then param order. The value is byte-identical across the seven compilers, and it does not change the script or the ANF. An SDK signs the `Sig` params the caller left to it over the recorded part, and builds the covenant preimage over the part recorded for the `SigHashPreimage` param it supplies. When the `Sig` params it signs record different parts, `scriptCodePaths` (below) decides. When one of them records `-2`, when the `SigHashPreimage` params it supplies record different parts or `-2`, or when a recorded preimage part names a separator the script does not have, the SDK refuses the call before it builds or broadcasts anything.
- **Artifacts and methods without an entry**: call building behaves as it did before the field existed. The SDKs then index `codeSeparatorIndices` by public method and do not know the statement order, so some spends of stateless contracts that call `checkPreimage` are rejected by the network. Recompile the contract to get the field; the locking script does not change, so existing outputs can be spent with the new artifact.

#### `scriptCodePaths`

- **Type**: `{ method: string, params: string[] }[]`
- **Required**: No, **absent**, not empty, when no method has an entry
- **Description**: Written for a method with `scriptCodeParams` entries whose `Sig` params cover different parts. Each entry lists `Sig` params of the method that one path through it checks together. Sets that contain another listed set are left out. An entry with no `params` means that some path checks none of them, or that the compiler does not know which ones are checked together.
- **Rules**: Computed with `scriptCodeParams`. Branch conditions are not compared, so an entry can describe a path that no spend takes. A check of one of several params (for example a local that a branch reassigns) gives one entry per param; `checkMultiSig` of an array literal checks all of its elements. When a method has more than 64 such sets, one entry with no `params` is written instead. `params` follows param order; entries follow method order, then the positions of their params. The value is byte-identical across the seven compilers.
- **Use**: Suppose the `Sig` params an SDK signs record different parts. If every entry of the method holds two of them with different parts, every spend needs two digests: the SDK refuses the call before it builds or broadcasts anything. An artifact without entries for the method is refused too. Otherwise at least one path needs a single digest, and the SDK does not know which path the spend takes. `call` then signs each `Sig` over its own recorded part. `prepareCall` returns one sighash per `Sig` in the Java and Zig SDKs, each over that `Sig`'s part. In the other five it returns one sighash for all of them. If the entries that need a single digest all need the same part, it covers that part. Otherwise it is the sighash returned before the field existed (the part after the separator the covenant preimage uses), and an external signer that needs the other part has to compute that digest itself.

### 3.21 `buildTimestamp`

- **Type**: `string` (ISO 8601)
- **Required**: Yes
- **Description**: Timestamp of when the artifact was produced.
- **Example**: `"2025-06-15T10:30:00Z"`
- **Rules**: UTC timezone. Informational only -- not used for artifact identity.

### 3.22 `leanCertificate`

- **Type**: `{ theorem: string, deployment: "direct" | "canonical-ctor", fold: "fold-off" | "fold-on", compilerAxioms: number, nativeDecideInTCB: boolean, scriptSha256?: string }`
- **Required**: No — **absent** unless compiled with `runar compile --verify-lean`
- **Description**: Proof-carrying compilation certificate attached by `runar compile --verify-lean` after `runarVerify` validates byte-for-byte locking-script parity against the Lean 4 verified compiler pipeline. `theorem` names the exact zero-compiler-axiom Lean 4 soundness theorem that certified the contract, `deployment` records `"direct"` or `"canonical-ctor"`, `fold` records `"fold-off"` or `"fold-on"`, `compilerAxioms` is `0`, `nativeDecideInTCB` is `false`, and `scriptSha256` binds the certificate to the lowercase hex SHA-256 digest of the emitted locking-script bytes.
- **Rules**: Informational/attestation metadata only; ignored by SDK deployment and spend paths and does not affect locking-script bytes, state framing, or ABI encoding.

---

## 4. Deployment Flow

The SDK uses the artifact to deploy a contract as follows:

### Step 1: Instantiate

```typescript
import { RunarContract } from 'runar-sdk';

const artifact = JSON.parse(fs.readFileSync('P2PKH.json', 'utf8'));
const contract = new RunarContract(artifact, [pubKeyHash]);
```

### Step 2: Build Locking Script

The SDK uses the `constructorSlots` array to splice constructor argument values into the `script` template at the recorded byte offsets:

```
Template:      "76a90088ac"
                    ^^ OP_0 placeholder at byteOffset 2
constructorSlots: [{ paramIndex: 0, byteOffset: 2 }]
Value:         pubKeyHash = "89abcdef01234567890abcdef01234567890abcd"
Result:        "76a91489abcdef01234567890abcdef01234567890abcd88ac"
```

For each constructor slot, the SDK:

1. Serializes the value according to its type (see Type Encoding in `abi.md`).
2. Wraps it with the appropriate push data opcode.
3. Replaces the 2-hex-char `00` (OP_0) at the recorded `byteOffset` with the hex-encoded result.

### Step 3: Create Transaction Output

The final locking script bytes are placed in a transaction output.

---

## 5. Method Invocation Flow

To spend a UTXO locked by a Rúnar contract:

### Step 1: Select Method

The caller specifies which public method to invoke and provides its arguments.

### Step 2: Build Unlocking Script

The SDK constructs the unlocking script:

```
For single-method contracts:
    <param_1> <param_2> ... <param_n>

For multi-method contracts:
    <param_1> <param_2> ... <param_n> <method_index>
```

Parameters are pushed in **forward declaration order** (matching the order in the ABI `params` array). The first parameter is pushed first (ending up deepest on the stack) and the last parameter is pushed last (ending up on top).

### Step 3: Create Transaction Input

The unlocking script is placed in the transaction input's scriptSig.

---

## 6. Stateful Contract Flow

For stateful contracts, the deployment and invocation flows are extended:

### Deployment

The initial locking script includes the initial state appended after an `OP_RETURN` separator:

```
<code_part> OP_RETURN <field_0> <field_1> ... <field_n>
```

### State Transition

When a stateful method is called:

1. The unlocking script provides method parameters and the sighash preimage.
2. The locking script reads the current state from the preimage.
3. The method logic updates the state.
4. The method constructs the expected new locking script (with updated state).
5. `checkPreimage` verifies the transaction output matches.

The SDK handles serialization/deserialization of state using the `stateFields` descriptor.

---

## 7. Complete Example Artifact

```json
{
    "version": "runar-v1.0.0-rc.1",
    "compilerVersion": "1.0.0-rc.1",
    "contractName": "P2PKH",
    "abi": {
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
    },
    "script": "76a90088ac",
    "asm": "OP_DUP OP_HASH160 OP_0 OP_EQUALVERIFY OP_CHECKSIG",
    "constructorSlots": [
        { "paramIndex": 0, "byteOffset": 2 }
    ],
    "sourceMap": {
        "mappings": [
            { "opcodeIndex": 0, "sourceFile": "P2PKH.ts", "line": 12, "column": 8 },
            { "opcodeIndex": 1, "sourceFile": "P2PKH.ts", "line": 12, "column": 8 },
            { "opcodeIndex": 2, "sourceFile": "P2PKH.ts", "line": 12, "column": 8 },
            { "opcodeIndex": 3, "sourceFile": "P2PKH.ts", "line": 12, "column": 8 },
            { "opcodeIndex": 4, "sourceFile": "P2PKH.ts", "line": 13, "column": 8 }
        ]
    },
    "buildTimestamp": "2025-06-15T10:30:00Z"
}
```

---

## 8. Versioning and Compatibility

### Forward Compatibility

The SDK SHOULD ignore unknown fields in the artifact. This allows newer compilers to add fields without breaking older SDKs.

### Backward Compatibility

The SDK SHOULD reject artifacts with a `version` major number it does not support. Minor and patch version differences are acceptable.

> **Unimplemented.** No tier reads the `version` field. This rule describes intended behaviour; it does not describe any SDK shipping today, and an artifact from an incompatible future major version will be deployed rather than refused. Stated here so that the gap is visible rather than assumed closed.

### Version History

| Version | Changes |
|---|---|
| `0.1.0` | Initial specification |
| `1.0.0-rc.1` | Current. Adds `parentClass`, top-level `anf`, `templateDigest`, `codeSepIndexSlots`, `codeSeparatorIndex` / `codeSeparatorIndices`, `rawScriptSpans`, `unsoundPrimitives`, `scriptCodeParams`, `scriptCodePaths`, the ABI method fields `isTerminal`, `usesCodePart`, `sigHashType`, and the ANF `check_preimage` fields `sighashFlag`, `bindingVariant` |
