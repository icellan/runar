# Rúnar Frontend Specification

**Version:** 1.0.0-rc.1
**Status:** Draft

This document specifies the **language-agnostic contract** of Rúnar frontend parsers. Every parser -- regardless of input format (TypeScript, Solidity-like, Move-like, Go, Rust, Python, Zig, Ruby, Java) -- must produce a `ContractNode` AST that conforms to this specification. The AST is the universal interface between the frontend (parsing) and the backend (validate, typecheck, ANF lower, stack lower, emit).

---

## 1. Design Principles

1. **One AST for all formats.** There is exactly one AST definition. All parsers target it. The backend never knows which format the source was written in.
2. **Canonical field names use camelCase.** Parsers for languages that use snake_case (Move, Rust) or PascalCase (Go) must convert identifiers to camelCase.
3. **Constructor is always present.** Even if the source format does not have explicit constructor syntax (Go, Rust), the parser must synthesize one.
4. **Source locations are best-effort.** Parsers should attach source locations for error reporting, but the exact line/column values are format-specific and not part of conformance testing.

---

## 2. ContractNode

The root of the AST. Every parser produces exactly one `ContractNode`.

```
ContractNode = {
    kind: "contract",
    name: string,                              // PascalCase contract name
    parentClass: "SmartContract" | "StatefulSmartContract" | "UnsafeSmartContract",
    properties: PropertyNode[],                // in declaration order
    constructor: MethodNode,                   // always present
    methods: MethodNode[],                     // in declaration order (excludes constructor)
    sourceFile: string                         // path to the source file
}
```

### Rules

- `name` must be a valid PascalCase identifier.
- `parentClass` must be exactly `"SmartContract"`, `"StatefulSmartContract"` or `"UnsafeSmartContract"`. `UnsafeSmartContract` is stateless and additionally allows the `asm()` escape hatch (see `grammar.md`).
- `properties` must be in the same order as they appear in the source (or struct definition).
- `constructor` is the synthetic or explicit constructor method.
- `methods` must be in declaration order and must not include the constructor.

### Format Mapping

| Format | Contract name source | parentClass source |
|--------|--------------------|--------------------|
| TypeScript | `class Name extends Base` | `extends SmartContract` / `StatefulSmartContract` / `UnsafeSmartContract` |
| Solidity | `contract Name is Base` | `is SmartContract` / `is StatefulSmartContract` / `is UnsafeSmartContract` |
| Move | `module Name { ... }` | Inferred: stateful if it has a `resource struct`, `has StatefulSmartContract`, a mutable field or a `&mut` receiver; `unsafe module` selects `UnsafeSmartContract` |
| Go | `type Name struct { runar.SmartContract; ... }` | embedded `runar.SmartContract` / `runar.StatefulSmartContract` / `runar.UnsafeSmartContract` |
| Rust | `#[runar::contract] struct Name` / `#[runar::stateful_contract] struct Name` | `#[runar::contract]` (auto-detects if any field lacks `#[readonly]`) / `#[runar::stateful_contract]` / `#[runar::unsafe_contract]` |
| Python | `class Name(Base)` | `SmartContract` / `StatefulSmartContract` / `UnsafeSmartContract` base class |
| Zig | `pub const Name = struct` | `pub const Contract = runar.SmartContract;` / `runar.StatefulSmartContract` / `runar.UnsafeSmartContract` |
| Ruby | `class Name < Base` | `< Runar::SmartContract` / `Runar::StatefulSmartContract` / `Runar::UnsafeSmartContract` |
| Java | `class Name extends Base` | `extends SmartContract` / `StatefulSmartContract` / `UnsafeSmartContract` |

---

## 3. PropertyNode

Declares a contract property (on-chain state or baked-in constant).

```
PropertyNode = {
    kind: "property",
    name: string,                    // camelCase property name
    type: TypeNode,                  // the property's type
    readonly: boolean,               // true = immutable, false = mutable (stateful)
    initializer?: Expression,        // optional literal default value
    embedAlways?: boolean,           // keep a readonly field in the script even if unused
    __syntheticArrayChain?: { base, index, length }[],  // set by pass 3b only, never by a parser
    sourceLocation: SourceLocation
}
```

### Rules

- `name` must be camelCase.
- For `SmartContract`, all properties should have `readonly: true`.
- For `StatefulSmartContract`, at least one property should have `readonly: false`.
- Properties MAY have literal initializer expressions. Properties with initializers do not need to be assigned in the constructor. Only literal values are allowed (`BigIntLiteral`, `BoolLiteral`, `ByteStringLiteral`, or negated `BigIntLiteral`).

### Format Mapping

| Format | Property syntax | Readonly marker | Initializer syntax |
|--------|----------------|-----------------|-------------------|
| TypeScript | `readonly name: Type;` / `name: Type;` | `readonly` keyword | `= value` after type |
| Solidity | `Type immutable name;` / `Type name;` | `immutable` keyword | `= value` before `;` |
| Move | `name: Type readonly,` / `name: Type,` | `readonly` suffix | `= value` before `,` |
| Python | `name: Type` / `name: Readonly[Type]` | `Readonly[T]` wrapper | `= value` after type |
| Go | `Name runar.Type \`runar:"readonly"\`` | struct tag | `init()` method |
| Rust | `#[readonly] name: Type` / `name: Type` | `#[readonly]` attribute | `init()` method |
| Zig | `name: runar.Type,` / `name: runar.Readonly(T),` | `runar.Readonly(T)`, or inferred | `= value` after type |
| Ruby | `prop :name, Type` / `prop :name, Type, readonly: true` | `readonly: true` option | `default:` option |
| Java | `Type name;` / `@Readonly Type name;` | `@Readonly` annotation | `= value` after name |

`embedAlways` is spelled `/** @embedAlways */` (TypeScript), the `embedAlways` modifier (Solidity), `#[embed_always]` (Move, Rust), `EmbedAlways[T]` (Python), the `runar:"readonly,embedAlways"` struct tag (Go), `runar.EmbedAlways(T)` (Zig), `embed_always: true` (Ruby) or `@EmbedAlways` (Java). It is only meaningful on readonly fields.

---

## 4. MethodNode

Declares a contract method (spending entry point or private helper).

```
MethodNode = {
    kind: "method",
    name: string,                        // camelCase method name
    params: ParamNode[],                 // in declaration order
    body: Statement[],                   // statement list
    visibility: "public" | "private",
    sighashType?: number,                // declared BIP-143 sighash type; absent = ALL|FORKID (0x41)
    bindingVariant?: "lowS" | "all",     // `.runar.ts` only; absent = "lowS"
    returnType?: TypeNode,               // declared return type, when the surface can spell one
    sourceLocation: SourceLocation
}
```

### Rules

- `name` must be camelCase.
- Public methods must have `visibility: "public"`.
- Private methods must have `visibility: "private"`.
- The constructor method has `name: "constructor"` and `visibility: "public"`.
- Public method bodies must not contain `return` statements with values.
- Private method bodies may contain `return` statements.

### Format Mapping

| Format | Public marker | Private marker |
|--------|--------------|----------------|
| TypeScript | `public methodName(...)` | `private methodName(...)` |
| Solidity | `function name(...) public` | `function name(...) private` |
| Move | `public fun name(...)` | `fun name(...)` |
| Go | `func (c *T) Name(...)` (exported) | `func (c *T) name(...)` (unexported) |
| Rust | `pub fn name(...)` | `fn name(...)` |
| Python | `@public` decorator | no decorator |
| Zig | `pub fn name(...)` | `fn name(...)` |
| Ruby | `runar_public` before `def` | `def` without `runar_public` |
| Java | `@Public` annotation | no `@Public` |

A public method may declare its sighash type: `/** @sighash <FLAGS> */` (TypeScript), the `sighash(<FLAGS>)` modifier (Solidity), `#[sighash(<FLAGS>)]` (Move, Rust), `@public(sighash="<FLAGS>")` (Python), `//runar:sighash <FLAGS>` (Go), `runar_sighash '<FLAGS>'` (Ruby), the return type `runar.Sighash("<FLAGS>")` (Zig) or `@Sighash("<FLAGS>")` (Java). `@bindingVariant` exists only in TypeScript.

### ParamNode

```
ParamNode = {
    kind: "param",
    name: string,         // camelCase parameter name
    type: TypeNode
}
```

Parameter names must be camelCase. Parsers for snake_case languages must convert.

---

## 5. Constructor Synthesis

For formats without explicit constructor syntax (Go, Rust), the parser must synthesize a constructor with the following structure:

```
MethodNode = {
    kind: "method",
    name: "constructor",
    params: [
        // one ParamNode per property, in declaration order
        { kind: "param", name: prop.name, type: prop.type }
        ...
    ],
    body: [
        // super call (ExpressionStatement wrapping CallExpr)
        {
            kind: "expression_statement",
            expression: {
                kind: "call_expr",
                callee: { kind: "identifier", name: "super" },
                args: [ { kind: "identifier", name: prop.name } ... ]
            }
        },
        // property assignments
        {
            kind: "assignment",
            target: { kind: "property_access", property: prop.name },
            value: { kind: "identifier", name: prop.name }
        }
        ...
    ],
    visibility: "public"
}
```

For TypeScript and Solidity-like formats with explicit constructors, the parser reads the constructor from the source but must validate that it follows the same pattern (super call first, then property assignments).

---

## 6. TypeNode

Types are represented as tagged unions.

```
TypeNode =
    | PrimitiveTypeNode
    | FixedArrayTypeNode
    | CustomTypeNode

PrimitiveTypeNode = {
    kind: "primitive_type",
    name: PrimitiveTypeName
}

FixedArrayTypeNode = {
    kind: "fixed_array_type",
    element: TypeNode,
    length: integer       // compile-time constant, > 0
}

CustomTypeNode = {
    kind: "custom_type",
    name: string
}
```

### PrimitiveTypeName

```
PrimitiveTypeName =
    | "bigint"
    | "boolean"
    | "ByteString"
    | "PubKey"
    | "Sig"
    | "Sha256"
    | "Ripemd160"
    | "Addr"
    | "SigHashPreimage"
    | "Point"
    | "P256Point"
    | "P384Point"
    | "RabinSig"
    | "RabinPubKey"
    | "void"
```

`Point` is the secp256k1 point type; `P256Point` and `P384Point` are its NIST
peers, consumed by the `p256*` / `p384*` builtins. All three are ByteString
subtypes carrying `x ‖ y` big-endian unsigned with no prefix byte, at 32, 32
and 48 bytes per coordinate respectively.

### Type Normalization Rules

Parsers must normalize format-specific type names to Rúnar canonical names:

| Input (any format) | Canonical PrimitiveTypeName |
|--------------------|---------------------------|
| `bigint`, `int256`, `i64`, `int64`, `BigInt` | `"bigint"` |
| `boolean`, `bool` | `"boolean"` |
| `ByteString`, `bytes` | `"ByteString"` |
| `Addr`, `address` | `"Addr"` |
| All other type names (`PubKey`, `Sig`, etc.) | Used as-is (already canonical) |

---

## 7. Statement Types

All parsers must produce statements using these exact `kind` values.

### VariableDeclStatement

```
{
    kind: "variable_decl",
    name: string,               // camelCase
    type?: TypeNode,            // optional; omitted when type is inferred
    mutable: boolean,           // false = const, true = let
    init: Expression,
    sourceLocation: SourceLocation
}
```

| Format | Immutable | Mutable |
|--------|-----------|---------|
| TypeScript | `const x = ...` | `let x = ...` |
| Solidity | `Type x = ...` (inferred const) | `Type x = ...` (if reassigned) |
| Move | `let x = ...` | `let x = ...` (if reassigned) |
| Go | `x := ...` (inferred) | `var x Type = ...` |
| Rust | `let x = ...` | `let mut x = ...` |

### AssignmentStatement

```
{
    kind: "assignment",
    target: Expression,         // PropertyAccessExpr, Identifier, or IndexAccessExpr
    value: Expression,
    sourceLocation: SourceLocation
}
```

### IfStatement

```
{
    kind: "if_statement",
    condition: Expression,
    then: Statement[],
    else?: Statement[],         // optional; may contain a single nested IfStatement for else-if
    sourceLocation: SourceLocation
}
```

### ForStatement

```
{
    kind: "for_statement",
    init: VariableDeclStatement,
    condition: Expression,
    update: Statement,            // ExpressionStatement wrapping IncrementExpr or DecrementExpr
    body: Statement[],
    sourceLocation: SourceLocation
}
```

All nine surfaces, ascending and descending. Every row in a column lowers to
the same ANF `loop` node, which carries `{count, iterVar, start, step}` and
synthesizes iteration `k` as `start + k*step` with `step` of `+1` or `-1`.

| Format | Counting up | Counting down |
|--------|-------------|---------------|
| TypeScript | `for (let i = 0n; i < 10n; i++)` | `for (let i = 10n; i > 0n; i--)` |
| Solidity | `for (int256 i = 0; i < 10; i++)` | `for (int256 i = 10; i > 0; i--)` |
| Move | `let i = 0; while (i < 10) { ... i = i + 1; }` (desugared to for) | `let i = 10; while (i > 0) { ... i = i - 1; }` |
| Go | `for i := 0; i < 10; i++` | `for i := 10; i > 0; i--` |
| Rust | `for i in 0..10` | `for i in (0..10).rev()` |
| Python | `for i in range(0, 10)` | `for i in range(10, 0, -1)` |
| Zig | `while (i < 10) : (i += 1)` | `while (i > 0) : (i -= 1)` |
| Ruby | `for i in 0...10` | `for i in 10.downto(1)` |
| Java | `for (Bigint i = ...; i.lt(...); i = i.plus(Bigint.ONE))` | `for (Bigint i = ...; i.gt(...); i = i.minus(Bigint.ONE))` |

Only a **unit** step is representable, in either direction. A non-unit step —
`i += 2`, `range(0, 10, 2)`, a Move body ending `i = i + 2` — is a compile
error in every tier rather than a loop silently rounded to `i++`, and so is a
step whose sign disagrees with the comparison direction.

### ReturnStatement

```
{
    kind: "return_statement",
    value?: Expression,
    sourceLocation: SourceLocation
}
```

### ExpressionStatement

```
{
    kind: "expression_statement",
    expression: Expression,
    sourceLocation: SourceLocation
}
```

Used for function calls (including `assert`), increment/decrement as statements, and the `super(...)` call.

---

## 8. Expression Types

### BinaryExpr

```
{
    kind: "binary_expr",
    op: BinaryOp,
    left: Expression,
    right: Expression,
    operandType?: "bytes" | "numeric",   // set by the type checker, never by a parser
    sourceLocation?: SourceLocation
}
```

```
BinaryOp = "+" | "-" | "*" | "/" | "%" |
           "<<" | ">>" |
           "===" | "!==" | "<" | "<=" | ">" | ">=" |
           "&&" | "||" | "&" | "|" | "^"
```

**Operator normalization:** Parsers must convert `==` to `===` and `!=` to `!==`. The AST always uses strict equality.

### UnaryExpr

```
{
    kind: "unary_expr",
    op: UnaryOp,
    operand: Expression,
    operandType?: "bytes" | "numeric",   // set by the type checker, never by a parser
    sourceLocation?: SourceLocation
}
```

```
UnaryOp = "!" | "-" | "~"
```

### CallExpr

```
{
    kind: "call_expr",
    callee: Expression,         // Identifier or MemberExpr
    args: Expression[],
    asmReturnType?: PrimitiveTypeName,   // only on the expression form `asm<T>({...})`, `.runar.ts`
    sourceLocation?: SourceLocation
}
```

### MemberExpr

```
{
    kind: "member_expr",
    object: Expression,
    property: string,   // camelCase
    sourceLocation?: SourceLocation
}
```

### Identifier

```
{
    kind: "identifier",
    name: string,   // camelCase
    sourceLocation?: SourceLocation
}
```

### BigIntLiteral

```
{
    kind: "bigint_literal",
    value: bigint,   // arbitrary-precision integer
    sourceLocation?: SourceLocation
}
```

All integer literals from all formats (with or without `n` suffix) must be represented as `BigIntLiteral`.

### BoolLiteral

```
{
    kind: "bool_literal",
    value: boolean,
    sourceLocation?: SourceLocation
}
```

### ByteStringLiteral

```
{
    kind: "bytestring_literal",
    value: string,   // hex-encoded, lowercase, even number of characters
    sourceLocation?: SourceLocation
}
```

### TernaryExpr

```
{
    kind: "ternary_expr",
    condition: Expression,
    consequent: Expression,
    alternate: Expression,
    sourceLocation?: SourceLocation
}
```

| Format | Ternary syntax |
|--------|---------------|
| TypeScript | `cond ? a : b` |
| Solidity | `cond ? a : b` |
| Python | `a if cond else b` |
| Ruby | `cond ? a : b` |
| Java | `cond ? a : b` |
| Move | Not supported (use if/else statement) |
| Go | Not supported (use if/else statement) |
| Rust | Not supported (use if/else statement) |
| Zig | Not supported (use if/else statement) |

### PropertyAccessExpr

```
{
    kind: "property_access",
    property: string,   // camelCase property name
    sourceLocation?: SourceLocation
}
```

Represents `this.x` access. The `this`/`self`/`c.` prefix is stripped; only the property name remains.

### IndexAccessExpr

```
{
    kind: "index_access",
    object: Expression,
    index: Expression,
    sourceLocation?: SourceLocation
}
```

### IncrementExpr

```
{
    kind: "increment_expr",
    operand: Expression,
    prefix: boolean,
    sourceLocation?: SourceLocation
}
```

| Format | Increment syntax | Representation |
|--------|-----------------|----------------|
| TypeScript | `x++` / `++x` | `prefix: false` / `prefix: true` |
| Solidity | `x++` | `prefix: false` |
| Move | Not available (use `x = x + 1`) | Parser desugars assignment to increment when pattern matches |
| Go | `x++` | `prefix: false` (Go only has postfix) |
| Rust | Not available (use `x += 1`) | Parser desugars `+= 1` to increment |

### DecrementExpr

```
{
    kind: "decrement_expr",
    operand: Expression,
    prefix: boolean,
    sourceLocation?: SourceLocation
}
```

Same pattern as IncrementExpr, with `--` / `-= 1` / `x = x - 1`.

### ArrayLiteralExpr

```
{
    kind: "array_literal",
    elements: Expression[],
    sourceLocation?: SourceLocation
}
```

The initializer for a `FixedArray<T, N>` property. Element count and element
types are validated in `03b-expand-fixed-arrays`, not by the parser: the
parser's job is to produce the node with `elements` in source order. A literal
whose length does not match the declared `N` is a compile-time diagnostic, not
a parse error.

---

## 9. SourceLocation

```
SourceLocation = {
    file: string,         // source file path
    line: integer,        // 1-based line number
    column: integer       // 0-based column offset
}
```

Source locations are attached to all `PropertyNode`, `MethodNode`, and `Statement` nodes. Expression nodes may carry one too. They are used for error reporting and are not part of conformance testing (different parsers may report slightly different positions for the same logical construct).

---

## 10. Conformance Requirements

A parser is conformant if, for every valid input in its format, it produces a `ContractNode` that satisfies:

1. **Structural correctness.** All required fields are present with correct types.
2. **Name normalization.** All identifier names are camelCase (except the contract name, which is PascalCase).
3. **Type normalization.** All type names are canonical Rúnar type names.
4. **Operator normalization.** `==` is `===`, `!=` is `!==`.
5. **Constructor presence.** A constructor `MethodNode` is always present, even if synthesized.
6. **Declaration order.** Properties and methods appear in the same order as in the source.
7. **Semantic equivalence.** The AST produced from format X for a given contract must be structurally identical (modulo source locations) to the AST produced from the TypeScript version of the same contract.

Requirement 7 is the key conformance test: write the same contract in TypeScript and in another format, parse both, strip source locations, and assert deep equality.
