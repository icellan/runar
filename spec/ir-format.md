# Rúnar ANF IR Specification

**Version:** 1.0.0-rc.1
**Status:** Draft

This document specifies the Administrative Normal Form (ANF) Intermediate Representation used by Rúnar. The ANF IR is the **canonical conformance boundary**: all Rúnar compilers MUST produce byte-identical ANF IR for the same input program. This enables interoperability, testing, and verification across implementations.

---

## 1. Design Principles

1. **Canonical**: There is exactly one valid ANF IR for any given Rúnar source program. Two conforming compilers must produce identical output.
2. **Explicit**: All intermediate computations are named. There are no nested expressions.
3. **Serializable**: The IR has a well-defined JSON serialization using RFC 8785 (JSON Canonicalization Scheme / JCS).
4. **Flat**: Method bodies are flat lists of bindings -- no nested blocks except for `if` and `loop` nodes.
5. **Typed** (planned): Per-binding type annotations may be added in a future version as an optional `type` field on bindings.

> **Implementation note:** Per-binding type annotations are a planned future extension. If added, they would appear as a `type` field on `ANFBinding`.

### IR input must be trusted

A compiler that reads ANF IR directly (`--ir`, `runar compile --from-ir`, `runar-zig compile-ir`, or the library functions
such as `loadANFFromJSON` and `compileFromANF`) skips the parser, the validator and the type checker. The IR loader and the
stack-lowering checks refuse many invalid programs, but not all of them. A hand-made IR can reuse the name of a parameter or
a property and so pass a key rule or a covenant rule that the resulting script does not enforce. No source program is known
to produce such an IR.

Compile only IR that a Rúnar compiler made from source that you have read. Do not lock coins with a script made from IR that
someone else gave you: compile the source yourself.

---

## 2. Top-Level Structure

### ANFProgram

```
ANFProgram = {
    contractName: string,         // Name of the contract class
    properties: ANFProperty[],    // Property declarations in order
    methods: ANFMethod[],         // Constructor first, then methods in declaration order
    parentClass?: string          // "SmartContract" | "StatefulSmartContract" |
                                  // "UnsafeSmartContract"; every current compiler
                                  // emits it, optional only for older IR
}
```

### ANFProperty

```
ANFProperty = {
    name: string,                 // Property name
    type: ANFType,                // Property type
    readonly: boolean,            // true = immutable, false = stateful
    initialValue?: string | bigint | boolean, // Omitted when there is no initializer
    syntheticArrayChain?: {       // Only on a scalar leaf minted from a FixedArray;
        base: string,             // omitted otherwise. Outermost level first.
        index: number,
        length: number
    }[]
}
```

### ANFMethod

```
ANFMethod = {
    name: string,                 // Method name
    params: ANFParam[],           // Parameters in declaration order
    body: ANFBinding[],           // Flat list of bindings
    isPublic: boolean,            // true = entry point, false = helper
    sigHashType?: number          // non-default BIP-143 sighash byte from @sighash;
                                  // omitted for ALL|FORKID (0x41)
}
```

### ANFParam

```
ANFParam = {
    name: string,                 // Parameter name
    type: ANFType                 // Parameter type
}
```

---

## 3. ANF Bindings

Every intermediate result in the IR is assigned to a named temporary. A method body is a sequence of bindings.

```
ANFBinding = {
    name: string,                 // Temporary name: t0, t1, t2, ...
    value: ANFValue               // The computation
}
```

### Naming Convention

Temporaries are named sequentially starting from `t0` within each method body:

```
t0, t1, t2, t3, ...
```

The numbering starts at `t0` in each method. The method body, `if` arms and `loop` bodies draw from one counter as they are lowered, but the final names are not a dense or ordered sequence. Two sibling arms can both use the same `t{i}`. An `if` can carry the same name as a temporary inside one of its arms. Later passes remove bindings (gaps) and insert new ones with numbers above the method's maximum, so textual order need not be numeric order. Resolve a reference by name and scope, never by comparing numbers.

**Exception: variable declarations and reassignments.** When the source code declares a variable (e.g., `let x = ...`) or reassigns one, the compiler emits a binding using the original variable name (e.g., `x`) instead of a sequential temp name. These named bindings are interleaved with the `t{i}` temporaries and do not affect the sequential numbering of temp names. For example, a method body might contain: `t0, t1, x, t2, t3, counter, t4, ...`.

**Other compiler-generated names.** `@` cannot occur in a source identifier. The other families below are reserved, and a source program that declares such a name is refused (the EC optimizer instead picks names the method does not use).

| Name | Meaning |
|---|---|
| `__merge$<i>` | Copy of the `i`-th entry of `results`. An `if` that carries `results` ends each arm with one `__merge$<i>` binding per result, followed by one rebind per result (`update_prop` for a property) |
| `<name>@local` | Local, loop variable or private-helper parameter whose name equals a property name |
| `<name>@<n>` | Block-scoped declaration that reuses a name already in scope, or a name already bound by an earlier inlined helper. `n` counts from 1 per method |
| `<name>__<i>` | Element `i` of an expanded `FixedArray` |
| `__idx_<n>`, `__val_<n>` | Hoisted index and value of a `FixedArray` element access. `n` is one counter shared by both families |
| `<binding>_<suffix>` | Bindings the EC optimizer inserts, for example `t2_inf`, `t2_ok`, `t2_gate` |

---

## 4. ANF Value Nodes

Each `ANFValue` is a tagged union. The `kind` field determines which other fields are present.

### 4.1 `load_param`

Load a method parameter.

```json
{
    "kind": "load_param",
    "name": "sig"
}
```

| Field | Type | Description |
|---|---|---|
| `kind` | `"load_param"` | Node discriminator |
| `name` | `string` | Parameter name |

### 4.2 `load_prop`

Load a contract property (via `this.propName`).

```json
{
    "kind": "load_prop",
    "name": "pubKeyHash"
}
```

| Field | Type | Description |
|---|---|---|
| `kind` | `"load_prop"` | Node discriminator |
| `name` | `string` | Property name |

### 4.3 `load_const`

Load a compile-time constant.

```json
{
    "kind": "load_const",
    "value": "42"
}
```

| Field | Type | Description |
|---|---|---|
| `kind` | `"load_const"` | Node discriminator |
| `value` | `string \| bigint \| boolean` | The constant value |

The `value` field holds the constant directly. An integer whose magnitude is at most 2^53 - 1 is a bare JSON number; a larger one is the string `"<decimal>n"` (`n` is not a hex digit, so it cannot be read as a byte string). `boolean` is a JSON boolean and a byte string literal is a hex string. The string `"@this"` stands for a bare `this` expression.

> **Implementation note:** When the `value` field is a string with the prefix `@ref:` (e.g., `"@ref:t3"`), it represents an alias to another binding rather than a literal constant. This is used internally by the ANF lowerer for variable aliasing (e.g., `let x = y` or reassignment `x = expr`). The stack lowerer resolves `@ref:` values by looking up the referenced binding on the virtual stack. This convention affects cross-compiler conformance: all compilers must emit identical `@ref:` aliases for the same source input.

### 4.4 `bin_op`

Binary operation on two previously-bound values.

```json
{
    "kind": "bin_op",
    "op": "+",
    "left": "t0",
    "right": "t1"
}
```

| Field | Type | Description |
|---|---|---|
| `kind` | `"bin_op"` | Node discriminator |
| `op` | `string` | Operator (see table below) |
| `left` | `string` | Name of left operand binding |
| `right` | `string` | Name of right operand binding |
| `result_type` | `string?` | Optional operand type hint: `"bytes"` for ByteString/PubKey/Sig/Sha256 etc., omitted for numeric |

Supported operators:

| Operator | Types | Description |
|---|---|---|
| `"+"` | bigint, ByteString | Addition or concatenation |
| `"-"` | bigint | Subtraction |
| `"*"` | bigint | Multiplication |
| `"/"` | bigint | Truncating division |
| `"%"` | bigint | Modulo |
| `"==="` | any | Equality |
| `"!=="` | any | Inequality |
| `"<"` | bigint | Less than |
| `"<="` | bigint | Less than or equal |
| `">"` | bigint | Greater than |
| `">="` | bigint | Greater than or equal |
| `"&&"` | boolean | Logical AND. **Compiler-synthesised only** — source-level `&&` short-circuits and never reaches this node (see below) |
| `"\|\|"` | boolean | Logical OR. **Compiler-synthesised only** — source-level `\|\|` short-circuits and never reaches this node (see below) |
| `"&"` | bigint | Bitwise AND |
| `"\|"` | bigint | Bitwise OR |
| `"^"` | bigint | Bitwise XOR |
| `"<<"` | bigint | Left shift |
| `">>"` | bigint | Right shift |

**On `"&&"` / `"||"`.** These operators SHORT-CIRCUIT at the source level
(`spec/semantics.md` §3.7), so ANF lowering desugars them to the conditional —
`a && b` to `a ? b : false`, `a || b` to `a ? true : b` — and a source-level
`&&` / `||` therefore appears in the IR as an `if` node, never as a `bin_op`.
They must, because an operand the source skips may be *partial*: division by
zero, an out-of-range `OP_SPLIT` and an undersized `OP_NUM2BIN` all abort the
script, so evaluating it is not free.

A `bin_op` carrying `"&&"` / `"||"` is still legal in the wire format and is
still lowered to `OP_BOOLAND` / `OP_BOOLOR`: the compiler synthesises one when
folding if/else-chain guard conditions, where both operands are already-bound
refs to plain comparison results and so cannot abort. A consumer of this format
must therefore still handle the node — it just will not originate from `&&` /
`||` in a contract's source.

### 4.5 `unary_op`

Unary operation.

```json
{
    "kind": "unary_op",
    "op": "!",
    "operand": "t3"
}
```

| Field | Type | Description |
|---|---|---|
| `kind` | `"unary_op"` | Node discriminator |
| `op` | `string` | `"!"` (logical NOT), `"-"` (negate), `"~"` (bitwise NOT) |
| `operand` | `string` | Name of operand binding |
| `result_type` | `string?` | `"bytes"` when the operand is a byte type; omitted otherwise |

### 4.6 `call`

Call a built-in function.

```json
{
    "kind": "call",
    "func": "checkSig",
    "args": ["t0", "t1"]
}
```

| Field | Type | Description |
|---|---|---|
| `kind` | `"call"` | Node discriminator |
| `func` | `string` | Built-in function name |
| `args` | `string[]` | Names of argument bindings |

Three `func` names are compiler-internal rather than built-ins:

- `super` appears in the `constructor` method. The constructor is emitted as a non-public method named `constructor`: one load per `super` argument (`load_prop` when the parameter has a property's name, otherwise `load_param`), the `super` call, then a load of the same form and an `update_prop` per `this.x = x` assignment (section 8).
- `__array_access` reads one byte of a `ByteString` as an unsigned number, with `args` `[object, index]` (see `semantics.md`, section 3.10). `FixedArray` elements never reach the ANF; pass 3b expands them.
- `computeStateOutput`, `args` `[preimage, stateScript, newAmount]`, builds the serialized continuation output of a single-output stateful method.

### 4.7 `method_call`

Call a private method on the contract.

```json
{
    "kind": "method_call",
    "object": "t1",
    "method": "square",
    "args": ["t2"]
}
```

| Field | Type | Description |
|---|---|---|
| `kind` | `"method_call"` | Node discriminator |
| `object` | `string` | Name of the receiver binding (typically `this`) |
| `method` | `string` | Private method name |
| `args` | `string[]` | Names of argument bindings |

Note: In the canonical ANF IR, `method_call` nodes are preserved (not inlined). Inlining happens in a later compiler phase. This keeps the ANF IR closer to the source and enables independent verification of inlining correctness.

### 4.8 `if`

Conditional with two branches. Both branches are sequences of bindings that produce a result.

```json
{
    "kind": "if",
    "cond": "t5",
    "then": [
        { "name": "t6", "value": { "kind": "load_const", "value": "1" } }
    ],
    "else": [
        { "name": "t7", "value": { "kind": "load_const", "value": "0" } }
    ]
}
```

| Field | Type | Description |
|---|---|---|
| `kind` | `"if"` | Node discriminator |
| `cond` | `string` | Name of boolean binding |
| `then` | `ANFBinding[]` | Bindings in the then branch |
| `else` | `ANFBinding[]` | Bindings in the else branch |
| `results` | `string[]?` | Named slots (locals or properties) that both arms leave behind, deepest first. Emitted when the arms rebind two or more outer locals, or when there is at least one result and the else arm is not empty. A local is a result when an arm rebinds it directly, or when an `if` nested in an arm, at any depth, has an arm that rebinds it directly and something reads it after this `if`. A rebinding that sits directly in a loop body does not count. A property is a result when an arm writes it, itself or through a private method it calls. Not emitted when an arm emits an output, for a property-update chain the compiler flattens, or for the terminal `if` of a public method. Omitted otherwise, never `[]` |

Temporaries in the arms follow the naming rules of section 3.

### 4.9 `loop`

Bounded loop with a count and body. The loop body is a sequence of bindings executed `count` times with an iteration variable. On iteration `i` (0-based) that variable holds `start + i * step`.

```json
{
    "kind": "loop",
    "count": 3,
    "body": [
        { "name": "t10", "value": { "kind": "load_const", "value": "0" } }
    ],
    "iterVar": "i",
    "start": 3,
    "step": 1
}
```

| Field | Type | Description |
|---|---|---|
| `kind` | `"loop"` | Node discriminator |
| `count` | `number` | Number of iterations |
| `body` | `ANFBinding[]` | Bindings executed each iteration |
| `iterVar` | `string` | Name of the iteration variable |
| `start` | `integer \| "<decimal>n"` | Value the iteration variable takes on iteration 0. Serialized as a bare integer when it fits, or as the `"<decimal>n"` bigint form otherwise |
| `step` | `1 \| -1` | `1` for `i++` with a `<` bound, `-1` for `i--` with a `>` bound |

> **`start` and `step` are REQUIRED.** Both are always serialized, including the `start: 0`, `step: 1` case. An earlier revision of this section omitted them, and the consequence is worse than an incomplete document: the Go and Rust loaders default a missing `start` to `0` and a missing `step` to `1` (`compilers/go/ir/types.go`, `compilers/rust/src/ir/loader.rs`), so an IR produced from the shorter spec loads WITHOUT a schema error and unrolls a `for (let i = 3n; ...)` loop as if it began at zero. Under §1's requirement that two conforming compilers produce identical output, that is a silent cross-tier divergence in emitted script bytes.

### 4.10 `assert`

Assert a condition.

```json
{
    "kind": "assert",
    "value": "t4"
}
```

| Field | Type | Description |
|---|---|---|
| `kind` | `"assert"` | Node discriminator |
| `value` | `string` | Name of boolean binding |
| `isAutoInjectedStateCheck` | `boolean?` | `true` only on the compiler-injected `hash256(outputs) === extractOutputHash(txPreimage)` assert of a stateful method; omitted on every other assert |

### 4.11 `update_prop`

Update a mutable property.

```json
{
    "kind": "update_prop",
    "name": "counter",
    "value": "t8"
}
```

| Field | Type | Description |
|---|---|---|
| `kind` | `"update_prop"` | Node discriminator |
| `name` | `string` | Property name |
| `value` | `string` | Name of new value binding |

### 4.12 `get_state_script`

Get the serialized state script for the current contract state.

```json
{
    "kind": "get_state_script"
}
```

| Field | Type | Description |
|---|---|---|
| `kind` | `"get_state_script"` | Node discriminator. No other fields |

### 4.13 `check_preimage`

Verify the sighash preimage.

```json
{
    "kind": "check_preimage",
    "preimage": "t9"
}
```

| Field | Type | Description |
|---|---|---|
| `kind` | `"check_preimage"` | Node discriminator |
| `preimage` | `string` | Name of preimage binding |
| `sighashFlag` | `number` (optional) | BIP-143 sighash byte the on-chain OP_PUSH_TX binding appends to the derived signature. Omitted for the default `ALL\|FORKID` (`0x41`); in a public method it must equal the method's `sigHashType` |
| `bindingVariant` | `"lowS"` or `"all"` (optional) | Binding construction from `@bindingVariant`. Omitted for the default `lowS`. `all` is spendable only when the spending transaction has `nVersion` > 1 |

### 4.14 `add_output`

Add an output to the transaction being constructed (used by stateful contracts for multi-output patterns).

```json
{
    "kind": "add_output",
    "satoshis": "t10",
    "stateValues": ["t11", "t12"],
    "preimage": ""
}
```

| Field | Type | Description |
|---|---|---|
| `kind` | `"add_output"` | Node discriminator |
| `satoshis` | `string` | Name of binding holding the satoshis amount |
| `stateValues` | `string[]` | Names of bindings for each mutable property value, in declaration order |
| `preimage` | `string` | Name of the verified preimage binding. The source lowering emits the empty string `""`; the field is always present |

### 4.15 `deserialize_state`

Deserialize contract state fields from a verified preimage (used by stateful contracts). The compiler emits this node after `check_preimage` to extract the current values of mutable state properties from the transaction preimage.

```json
{
    "kind": "deserialize_state",
    "preimage": "t5"
}
```

| Field | Type | Description |
|---|---|---|
| `kind` | `"deserialize_state"` | Node discriminator |
| `preimage` | `string` | Name of binding holding the verified preimage (from `check_preimage`) |

After this node executes, the compiler creates bindings for each mutable property's current value, extracted from the preimage's output script.

### 4.16 `add_raw_output`

Add an output whose locking script is caller-supplied bytes rather than the contract's own code part. Emitted by `this.addRawOutput(satoshis, scriptBytes)`.

```json
{
    "kind": "add_raw_output",
    "satoshis": "t10",
    "scriptBytes": "t11"
}
```

| Field | Type | Description |
|---|---|---|
| `kind` | `"add_raw_output"` | Node discriminator |
| `satoshis` | `string` | Name of binding holding the satoshis amount |
| `scriptBytes` | `string` | Name of binding holding the verbatim locking-script bytes |

Unlike `add_output`, this node carries no state continuation: the emitted output is not required to be spendable by the same contract.

### 4.17 `add_data_output`

Add a data-carrying output. Same shape as `add_raw_output`; the two are distinct node kinds because they lower differently — a data output is not a value-bearing continuation and the two have separate side-effect and arity rules.

```json
{
    "kind": "add_data_output",
    "satoshis": "t10",
    "scriptBytes": "t11"
}
```

| Field | Type | Description |
|---|---|---|
| `kind` | `"add_data_output"` | Node discriminator |
| `satoshis` | `string` | Name of binding holding the satoshis amount |
| `scriptBytes` | `string` | Name of binding holding the output's script bytes |

### 4.18 `array_literal`

An array literal, produced by a `FixedArray` property initializer or an array-literal expression. The elements are binding references, in declaration order.

```json
{
    "kind": "array_literal",
    "elements": ["t3", "t4", "t5"]
}
```

| Field | Type | Description |
|---|---|---|
| `kind` | `"array_literal"` | Node discriminator |
| `elements` | `string[]` | Names of the element bindings, in order |

`FixedArray` properties are expanded into scalar siblings by the expand-fixed-arrays pass (pass 3b) before ANF lowering, so a well-formed program's array literals appear only where the pass leaves them.

An array has no stack slot. Its consumer (`checkMultiSig`) reads the element bindings by name, so none of those names, nor the array's own, may be bound again between the literal and the consumer, unless the array itself is bound to a new literal in the same block. ANF lowering guarantees it, by copying an element or by binding the elements as locals (`<array>@e<i>`) and building the literal where it is read. Stack lowering refuses an ANF file that breaks the rule.

### 4.19 `raw_script`

A verbatim span of opcode bytes, emitted by the `asm()` escape hatch on an `UnsafeSmartContract`. The compiler does not interpret the bytes; it splices them in and trusts the declared stack effect.

```json
{
    "kind": "raw_script",
    "bytes": "76a914",
    "in_arity": 1,
    "out_arity": 2
}
```

| Field | Type | Description |
|---|---|---|
| `kind` | `"raw_script"` | Node discriminator |
| `bytes` | `string` | Hex string of the verbatim opcode bytes |
| `in_arity` | `number` | Stack elements consumed |
| `out_arity` | `number` | Stack elements produced |

**This node is opaque to every analysis.** Dead-code elimination must never remove it, the stack model cannot verify its declared arity, and no type information crosses it. See `spec/grammar.md` for the `UnsafeSmartContract` base class that admits it.

A `raw_script` with `in_arity` above 0 reads its operands by stack position; no field names the bindings it pops. The optimizer passes between ANF and Stack IR (constant folding, EC rewriting, dead-code elimination) therefore leave a method unchanged when it contains such a node at any depth, when it reaches one through `method_call`, and when it is called from such a method. For the same reason, in a public method that reaches such a node, stack lowering drops what an inlined private method leaves below its result (an unread parameter or local); it keeps the outputs of a `raw_script` in that method. It refuses a `method_call` or `if` whose value no later binding reads, unless that value is such an output, an `if` arm that leaves such an output below a later value, and an `if` whose arms differ in the enclosing slots their `raw_script` nodes pop or in whether they leave such an output; an empty arm pops none and leaves none. The arms of an `if` that ends the method are not compared.

---

## 5. ANF Types

Types are represented as strings in the IR:

| Rúnar Type | ANF Type Representation | Description |
|---|---|---|
| `bigint` | `"bigint"` | Arbitrary-precision integer |
| `boolean` | `"boolean"` | Boolean value |
| `ByteString` | `"ByteString"` | Raw byte sequence |
| `PubKey` | `"PubKey"` | 33-byte compressed public key |
| `Sig` | `"Sig"` | DER-encoded ECDSA signature |
| `Sha256` | `"Sha256"` | 32-byte SHA-256 hash |
| `Ripemd160` | `"Ripemd160"` | 20-byte RIPEMD-160 hash |
| `Addr` | `"Addr"` | 20-byte address (RIPEMD-160 of SHA-256) |
| `SigHashPreimage` | `"SigHashPreimage"` | BIP-143 sighash preimage |
| `Point` | `"Point"` | 64-byte EC point (x[32] \|\| y[32], big-endian) |
| `P256Point` | `"P256Point"` | 64-byte NIST P-256 point |
| `P384Point` | `"P384Point"` | 96-byte NIST P-384 point |
| `RabinSig` | `"RabinSig"` | Rabin signature value |
| `RabinPubKey` | `"RabinPubKey"` | Rabin public key |
| `void` | `"void"` | No value |
| `FixedArray<T, N>` | `"FixedArray<T, N>"` | Fixed-length array of element type T |

---

## 6. Canonical Serialization

The ANF IR MUST be serialized according to **RFC 8785 (JSON Canonicalization Scheme)**:

1. **Object keys** are sorted lexicographically by Unicode code point.
2. **No whitespace** between tokens (most compact form).
3. **Numbers** use shortest representation with no trailing zeros.
4. **Strings** use minimal escaping (only `"`, `\`, and control characters are escaped).
5. **No duplicate keys**.
6. **UTF-8 encoding** for the output byte stream.

This ensures that any two conforming compilers produce byte-identical JSON for the same Rúnar source.

### Verification

Given a Rúnar source file `input.ts`, any conforming compiler must satisfy:

```
sha256(compile_to_anf(input.ts)) == sha256(reference_compile_to_anf(input.ts))
```

---

## 7. Transformation from Source to ANF

### 7.1 Algorithm

The ANF transformation processes the TypeScript AST top-down:

1. **Flatten expressions**: Every sub-expression that is not a trivial value (variable reference or literal) is bound to a temporary.
2. **Preserve evaluation order**: Left-to-right, depth-first.
3. **Lower control flow**: `if`/`else` becomes `if` nodes. `for` loops become `loop` nodes with explicit iterations.
4. **Resolve `this`**: Property accesses become `load_prop` nodes. Method calls become `method_call` nodes.

### 7.2 Canonicalization Rules

To ensure deterministic output:

- Temporaries are numbered sequentially per method.
- Sub-expressions are flattened left-to-right.
- Constants are always wrapped in `load_const` (never inlined into `bin_op` etc.).
- Logical operators (`&&`, `||`) are lowered to `if` nodes, not `bin_op` nodes: they short-circuit (section 7.3).

### 7.3 Logical Operator Lowering

Source-level `&&` and `||` short-circuit (`spec/semantics.md` section 3.7), so they are desugared to the conditional of `spec/semantics.md` section 3.9 and lowered to an `if` node. The right operand is evaluated only inside the branch that needs it:

```
a && b   ≡   a ? b : false
a || b   ≡   a ? true : b
```

The expression `a && b` therefore becomes:

```
t0 = <evaluate a>
t1 = if t0
       then  <evaluate b>            -- the branch result is b
       else  load_const(false)
```

and `a || b` becomes:

```
t0 = <evaluate a>
t1 = if t0
       then  load_const(true)
       else  <evaluate b>            -- the branch result is b
```

The operands are not evaluated unconditionally, and purity does not make that safe: an operand the source skips may be partial (division by zero, an out-of-range `OP_SPLIT`, an undersized `OP_NUM2BIN`), and evaluating it aborts the script. `assert(d === 0n || (100n / d) > 1n)` must therefore not divide when `d` is zero. A producer that emitted `bin_op("||", ...)` here would build a script that consensus rejects for exactly the input the guard protects.

The only `bin_op` carrying `"&&"` or `"||"` is the compiler-synthesised one documented in section 4.4; it never originates from a source-level `&&` or `||`.

---

## 8. Complete Example

### Source

```typescript
import { SmartContract, assert, checkSig, PubKey, Sig } from 'runar-lang';

export class P2PKH extends SmartContract {
    readonly pubKeyHash: Addr;

    constructor(pubKeyHash: Addr) {
        super(pubKeyHash);
        this.pubKeyHash = pubKeyHash;
    }

    public unlock(sig: Sig, pubKey: PubKey): void {
        assert(hash160(pubKey) === this.pubKeyHash);
        assert(checkSig(sig, pubKey));
    }
}
```

### ANF IR (pretty-printed for readability)

```json
{
    "contractName": "P2PKH",
    "methods": [
        {
            "body": [
                {
                    "name": "t0",
                    "value": {
                        "kind": "load_prop",
                        "name": "pubKeyHash"
                    }
                },
                {
                    "name": "t1",
                    "value": {
                        "args": [
                            "t0"
                        ],
                        "func": "super",
                        "kind": "call"
                    }
                },
                {
                    "name": "t2",
                    "value": {
                        "kind": "load_prop",
                        "name": "pubKeyHash"
                    }
                },
                {
                    "name": "t3",
                    "value": {
                        "kind": "update_prop",
                        "name": "pubKeyHash",
                        "value": "t2"
                    }
                }
            ],
            "isPublic": false,
            "name": "constructor",
            "params": [
                {
                    "name": "pubKeyHash",
                    "type": "Addr"
                }
            ]
        },
        {
            "body": [
                {
                    "name": "t0",
                    "value": {
                        "kind": "load_param",
                        "name": "pubKey"
                    }
                },
                {
                    "name": "t1",
                    "value": {
                        "args": [
                            "t0"
                        ],
                        "func": "hash160",
                        "kind": "call"
                    }
                },
                {
                    "name": "t2",
                    "value": {
                        "kind": "load_prop",
                        "name": "pubKeyHash"
                    }
                },
                {
                    "name": "t3",
                    "value": {
                        "kind": "bin_op",
                        "left": "t1",
                        "op": "===",
                        "result_type": "bytes",
                        "right": "t2"
                    }
                },
                {
                    "name": "t4",
                    "value": {
                        "kind": "assert",
                        "value": "t3"
                    }
                },
                {
                    "name": "t5",
                    "value": {
                        "kind": "load_param",
                        "name": "sig"
                    }
                },
                {
                    "name": "t6",
                    "value": {
                        "kind": "load_param",
                        "name": "pubKey"
                    }
                },
                {
                    "name": "t7",
                    "value": {
                        "args": [
                            "t5",
                            "t6"
                        ],
                        "func": "checkSig",
                        "kind": "call"
                    }
                },
                {
                    "name": "t8",
                    "value": {
                        "kind": "assert",
                        "value": "t7"
                    }
                }
            ],
            "isPublic": true,
            "name": "unlock",
            "params": [
                {
                    "name": "sig",
                    "type": "Sig"
                },
                {
                    "name": "pubKey",
                    "type": "PubKey"
                }
            ]
        }
    ],
    "parentClass": "SmartContract",
    "properties": [
        {
            "name": "pubKeyHash",
            "readonly": true,
            "type": "Addr"
        }
    ]
}
```

Note: The above is pretty-printed for readability. The canonical form (per RFC 8785) has no whitespace and keys sorted lexicographically.

---

## 9. Validation Rules

A conforming ANF IR must satisfy:

1. **Sequential naming**: Bindings (nested arms and loop bodies included) use `t{i}` names for compiler-generated temporaries, except for user-declared variables (e.g., `let x = ...` or reassignments) which retain their original names. Named bindings are interleaved with the `t{i}` sequence and do not affect the numbering of temporaries (see Section 3, Naming Convention).
2. **Forward references only**: A binding may only reference temporaries defined earlier in the same body or an enclosing one.
3. **No orphan references**: Every name referenced in an `ANFValue` must be either a method parameter, a property name, or a previously defined temporary.
4. **Public method assertion**: For `SmartContract` (stateless) contracts, the last binding in a public method's body must have kind `assert`. For `StatefulSmartContract` contracts, the compiler auto-injects bindings (preimage check, state continuation) so this rule does not apply.

---

## 10. Extensibility

New `ANFValue` kinds may be added in future versions. A conforming implementation MUST reject unknown kinds rather than silently ignoring them.
