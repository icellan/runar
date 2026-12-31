import type { SourceLocation, TypeNode } from './ir/index.js';

/**
 * Severity levels for compiler diagnostics.
 */
export type Severity = 'error' | 'warning';

/**
 * A single compiler diagnostic (error or warning).
 */
export interface CompilerDiagnostic {
  message: string;
  loc?: SourceLocation;
  severity: Severity;
}

/**
 * Base error class for the Rúnar compiler.
 */
export class CompilerError extends Error {
  public readonly loc?: SourceLocation;

  constructor(message: string, loc?: SourceLocation) {
    const prefix = loc
      ? `${loc.file}:${loc.line}:${loc.column}`
      : '<unknown>';
    super(`${prefix}: ${message}`);
    this.name = 'CompilerError';
    this.loc = loc;
  }
}

/**
 * Thrown during Pass 1 (parse) when the TypeScript source cannot be
 * translated into a Rúnar AST.
 */
export class ParseError extends CompilerError {
  constructor(message: string, loc?: SourceLocation) {
    super(message, loc);
    this.name = 'ParseError';
  }
}

/**
 * Thrown during Pass 2 (validate) when the Rúnar AST violates subset
 * constraints.
 */
export class ValidationError extends CompilerError {
  constructor(message: string, loc?: SourceLocation) {
    super(message, loc);
    this.name = 'ValidationError';
  }
}

/**
 * Thrown during Pass 3 (typecheck) when expressions have incompatible types.
 */
export class TypeError extends CompilerError {
  constructor(message: string, loc?: SourceLocation) {
    super(message, loc);
    this.name = 'TypeError';
  }
}

/**
 * F-011: the one diagnostic every tier's hand-written tokenizers emit, at the
 * opening quote, for a quoted literal that reaches a line break or end of file
 * before its closing quote. On `.runar.rs`, for Python triple-quoted strings
 * and for `.runar.go` backtick raw strings, which may span lines, only end of
 * file counts.
 */
export const UNTERMINATED_STRING_LITERAL = 'unterminated string literal';

/**
 * F-0183: a `.runar.rs` or `.runar.move` block comment still open at end of
 * file (those block comments nest, as in rustc and the Move compiler),
 * reported at the outermost opener.
 */
export const UNTERMINATED_BLOCK_COMMENT = 'unterminated block comment';

/**
 * N-121 (user decision R85): optional chaining is disallowed (spec/grammar.md).
 * Every tier refuses a `.runar.ts` `?.` with this diagnostic, at the `?`.
 * Only the first `?.` in a file is reported.
 */
export const OPTIONAL_CHAINING = "optional chaining '?.' is not supported";

/**
 * F-026: a .runar.zig call argument list or array literal whose elements are
 * not separated by commas. Zig requires the comma (a trailing one is allowed).
 */
export const ZIG_LIST_COMMA = "expected ',' between list elements";

/**
 * N-410: a .runar.zig struct-body token that is not a `pub const Contract`
 * marker, a method or a `name:` field, and a struct-init field without its
 * leading `.` (Zig's `FieldInit <- DOT IDENTIFIER EQUAL Expr`). The parser
 * used to skip the first and take the dot as optional. Every tier refuses
 * with these texts; `token` is the token's source text.
 */
export function unexpectedStructBodyTokenMessage(token: string): string {
  return `Unexpected token in struct body: '${token}'`;
}

export const ZIG_STRUCT_INIT_DOT = "expected '.' before struct-init field name";

/**
 * F-026: a .runar.py statement (or class-level field) followed by more code on
 * the same line. Rúnar's Python surface has no `;`, so a statement must end at
 * the line break.
 */
export const PY_STATEMENT_LINE_BREAK = 'expected a line break between statements';

/**
 * N-053: a .runar.rb / .runar.py statement whose first token can begin neither
 * a statement nor an expression. The dispatchers used to skip such a token and
 * carry on, which dropped keywords, `!` and parentheses out of a statement
 * (inverting a Ruby helper's implicit return). Every tier refuses it with this
 * diagnostic; `token` is the token's source text.
 */
export function unsupportedStatementMessage(token: string): string {
  return `Unsupported statement starting with '${token}'`;
}

/** F-0916: a second comparison operator in one .runar.py comparison. */
export const PY_CHAINED_COMPARISON =
  'chained comparison: Python reads `a == b == c` as `a == b and b == c`; add parentheses or `and`';

/**
 * F-0296: an unparenthesised expression that the host language of a surface
 * groups differently than the shared precedence ladder does.
 */
export function hostPrecedenceMessage(ext: string, host: string, expr: string): string {
  return `ambiguous operator precedence in ${ext}: \`${expr}\` groups differently in ${host} ` +
    `than in Rúnar's other surfaces; add parentheses`;
}

/**
 * N-004: a .runar.rb class-body token that is not `prop`, `runar_public`,
 * `params`, `def` or a bare `private` / `public` marker, and the first token
 * after the class's `end`. The parser used to skip both silently, so an
 * indented `=begin` (lexed as `=`, `begin`) let a "commented-out" method
 * become the only spend path. Every tier refuses with these texts; `token`
 * is the token's source text.
 */
export function unexpectedClassBodyTokenMessage(token: string): string {
  return `Unexpected token in class body: '${token}'`;
}

export function unexpectedTokenAfterClassMessage(token: string): string {
  return `Unexpected token after class end: '${token}'`;
}

/**
 * N-050: a static or class-level method is not a contract method, and must
 * never become a spending entry point. Every tier refuses each surface's
 * spelling of one (`static`, `@staticmethod` / `@classmethod`, `def self.m`,
 * a `.rs` / `.zig` `pub fn` without a self receiver) with this diagnostic.
 * `name` is the method name as written in the source.
 */
export function staticMethodMessage(name: string): string {
  return `static methods are not allowed in Rúnar contracts; method '${name}' is declared static`;
}

/**
 * F-0340 / F-0359: a `static` field on .runar.java. A static field lives on
 * the class, not the instance, so it is not a contract property; it used to
 * become an ordinary property (a synthesized constructor parameter, or
 * mutable state when stateful). `name` is the field name as written in the
 * source. (.runar.ts drops a static property instead, F-0176.)
 */
/**
 * F-0358: an ordinary .runar.java method named `constructor`. `constructor`
 * is the AST name of the real constructor, so such a method was installed as
 * the constructor (Go, Python) or dropped from the method list (TS, Rust,
 * Ruby, Java) while Zig kept it. The constructor is declared with the class
 * name.
 */
/**
 * F-0363: a .runar.java `x.fromHex("...")` whose receiver is not a Rúnar
 * byte-string type (`T` or `runar.lang.types.T`). The literal fold used to
 * erase any receiver, so `pk.fromHex("..")` or `Foo.fromHex("..")` compiled as
 * the bare literal.
 */
/**
 * F-0362 (round 2): type arguments after `new` in .runar.java. Generic array
 * creation is not legal Java (javac: "generic array creation"), and the
 * arguments used to be skipped, so the verdict depended on whether a nested
 * `>>` closer was spelled adjacent or spaced.
 */
export const JAVA_GENERIC_NEW =
  "type arguments are not supported after 'new' (generic array creation is not legal Java)";

/**
 * F-0426: a .runar.java string literal outside `fromHex("...")` and `asm("...", ...)`.
 * Java reads it as text; it used to compile as hex bytes.
 */
export const JAVA_BARE_STRING =
  'bare String literals are not allowed in contracts; use ByteString.fromHex("...")';

export const JAVA_FROM_HEX_RECEIVER =
  'fromHex("...") is only supported on a Rúnar byte-string type, e.g. ByteString.fromHex("...")';

/**
 * F-0758: a top-level declaration after the .runar.java contract class. A
 * .runar.java file declares exactly one class; anything after the contract
 * class's closing brace used to be silently discarded.
 */
/** F-0760: a .runar.java method declared without a body (`void f(...);`,
 * abstract or not). It used to be given an empty body by TS, Go, Zig and Java. */
export function javaMethodWithoutBody(name: string): string {
  return `method '${name}' has no body; a .runar.java method must be declared with a body`;
}

export const JAVA_EXTRA_TOP_LEVEL_DECLARATION =
  'only one class declaration is allowed in a .runar.java file; nothing may follow the contract class';

/**
 * F-0789: the Java `assert` keyword statement in a .runar.java method body.
 * The Rúnar Java subset has no assertion statement (docs/formats/java.md);
 * assertions are assertThat(...). javac reads `assert` as an AssertTree and a
 * JVM runs it only under -ea.
 */
export const JAVA_ASSERT_STATEMENT =
  "the Java 'assert' statement is not supported in Rúnar contracts; use assertThat(...)";

/**
 * F-0284: a method whose AST name is `constructor` on any surface but
 * .runar.java (which has its own sentence, F-0358). `constructor` is the AST
 * name of the real constructor, so stack lowering and emit dropped the method
 * by name (an empty script when it was the only one), or the parser installed
 * it in place of the real constructor.
 */
export const METHOD_NAMED_CONSTRUCTOR =
  "a method named 'constructor' is not allowed: the name is reserved for the contract constructor";

export const JAVA_METHOD_NAMED_CONSTRUCTOR =
  "a method named 'constructor' is not allowed in .runar.java; declare the constructor with the class name";

export function staticFieldMessage(name: string): string {
  return `static fields are not allowed in Rúnar contracts; field '${name}' is declared static`;
}

/**
 * F-0176: a .runar.ts property or method whose name is not an identifier (a quoted,
 * numeric or computed name). The TS and Go tiers used to take `'count'` for a
 * second state field (TS) or drop it (Go); the other five refused it, each in
 * its own words. Shared wording, all seven tiers.
 */
export const NON_IDENTIFIER_MEMBER_NAME =
  'a class member name must be an identifier: quoted, numeric and computed member names are not supported';

/** F-0269: a .runar.ts class member the contract AST has no place for. */
export function unsupportedClassMemberMessage(kind: string): string {
  return `unsupported class member: ${kind}. A contract class holds only properties, a constructor and methods`;
}

/**
 * F-0255: a `public` get/set accessor on .runar.ts. An accessor is never a
 * contract method (ts-morph's getMethods() returns none, so it is ignored);
 * a `public` one reads as a spending path that would silently not exist.
 * Shared wording with the six other tiers.
 */
export function publicAccessorMessage(name: string): string {
  return `accessor '${name}' is declared public: a get/set accessor is not a contract method and never a spending entry point; declare a public method instead`;
}

/**
 * A get/set accessor or a static property of a .runar.ts contract is ignored, so
 * one that may hold a check (a call, throw or new) is refused. `private set
 * super(n) { assert(n > 5n); }` with a bare super(x) compiled without the assert.
 * `what`: "accessor 'n'" or "static property 'n'". Shared wording, all seven tiers.
 */
export function callInIgnoredMemberMessage(what: string): string {
  return `${what} may hold a check (a call, throw or new), but it is not part of the contract and never runs: the check would be dropped. Declare a method instead`;
}

/** A .runar.ts method declaration without `{ ... }` (an overload, an abstract method). */
export function methodWithoutBodyMessage(name: string): string {
  return `method '${name}' has no body, so nothing would be compiled for it`;
}

/** A decorator on a .runar.ts contract class or member. */
export const DECORATOR_NOT_SUPPORTED =
  'decorators are not supported in a contract: a check in one would be dropped';

/**
 * F-0035: `.runar.py` and `.runar.rb` have no declaration keyword, so a plain
 * `name = expr` whose name is not yet a local of the method DECLARES one. When
 * the name is a parameter and the statement sits in an if branch or a loop
 * body, that declaration is block-local: reads after the block see the
 * caller's argument, not the value just written. Every tier's Python and Ruby
 * parser refuses it with this diagnostic. `name` is the parameter as written
 * in the source. (The same statement at the top level of a method is refused
 * by the validator's re-declaration rule.)
 */
/**
 * F-0260: a local declaration with no initializer is refused. spec/grammar.md's
 * VariableDeclaration production requires `= Expression`. This is the text the
 * .runar.ts parser (01-parse.ts) has always used; the other surfaces that can
 * spell an uninitialised local share it. Defaulting the local to 0 instead
 * turned `assert(paid >= fee)` into `paid >= 0`. `name` is the variable name
 * as written in the source.
 */
export function missingInitializerMessage(name: string): string {
  return `Variable '${name}' must have an initializer`;
}

/**
 * F-0775: `true` or `false` read as a value in .runar.py. Python has only
 * `True` and `False`; four tiers took the lowercase name for the literal and
 * three left it undefined.
 */
export const PY_LOWERCASE_BOOL = 'true and false are not Python names: write True or False';

/**
 * F-0723: `vector<T>` in .runar.move. A script value has no dynamic length:
 * one tier read the type as T, five as ByteString for any T, and one refused
 * it.
 */
export const MOVE_NO_VECTOR = 'vector<T> is not supported in .runar.move: use ByteString for bytes or FixedArray<T, N> for an array';

/**
 * F-0717: `/*` in .runar.zig. Zig has no block comments, and an unclosed one
 * hid the rest of the file.
 */
export const ZIG_BLOCK_COMMENT = 'Zig has no block comments: use // on each line';

/**
 * F-0717: a token that continues an expression at the start of a line in
 * .runar.go. Go ends the statement at the line break, so `b := a` with `+ 1`
 * below is not `a + 1`. The four tiers without automatic semicolons read it
 * as one statement.
 */
export const GO_LINE_BREAK = 'Go ends the statement at the line break before this token: put the operator at the end of the line above';

/**
 * F-0717: two statements on one line of .runar.go without a `;` between them.
 */
export const GO_GLUED_STATEMENTS = 'expected \';\' or a line break between statements';

/** F-0717: a `return` in .runar.go with its value on a later line. */
export const GO_RETURN_LINE_BREAK = 'Go ends the return statement at the line break: put the value on the same line as return';

/** F-0793: a `const` declaration inside a .runar.go method. */
export const GO_LOCAL_CONST = 'const is not supported in a .runar.go method: declare the value with := or var';

/** F-0038: `var ( ... )` inside a .runar.go method. */
export const GO_VAR_GROUP = 'var ( ... ) is not supported in a .runar.go method: write one var statement per name';

/** F-0717: a `,` before the closing `)` or `]` in .runar.sol. Solidity refuses it. */
export const SOL_TRAILING_COMMA = 'a trailing comma is not allowed in .runar.sol';

/** F-0793: `for (let i = ...`, `for (let int i = ...` or `for (const i = ...` in .runar.sol. */
export const SOL_FOR_TYPE = 'declare the loop variable with its type, as in for (int i = 0; ...)';

/**
 * X-0014: `None` used as a value in .runar.py (`fee = None`, `f(None)`,
 * `return None`, `x == None`, a property `= None`) is refused. Rúnar has no
 * null value, and mapping `None` to 0 turned `fee = None; assert(paid >= fee)`
 * into `paid >= 0`. The `-> None` return annotation is not a value and stays
 * legal.
 */
export const PY_NONE_VALUE = 'None is not supported: Rúnar has no null value; initialise with an explicit value';

/**
 * F-0424: source before or after the one contract of a .runar.zig, .runar.sol
 * or .runar.move file, and a stray closing bracket at the top level of a
 * .runar.rs file, used to be skipped, so a method written there was lost.
 */
export const OUTSIDE_CONTRACT = 'unexpected source outside the contract: a contract file holds exactly one contract';

/** F-0424: a second struct in a .runar.move module added its fields to the constructor. */
export const MOVE_SECOND_STRUCT = 'more than one struct in the module: a contract module holds exactly one struct';

/**
 * F-0483: a second visibility keyword on a .runar.sol function was skipped, so a
 * function also marked private became a spending entry point.
 */
export const SOL_SECOND_VISIBILITY =
  'more than one visibility on a function: write exactly one of public, private, external or internal';

/**
 * F-0484: the second argument of a .runar.sol require was parsed and dropped, so
 * a checkSig written there was not in the script.
 */
export const SOL_REQUIRE_ARGS =
  'require takes one argument: a second one, such as an error message, is not supported';

/**
 * F-0455: &mut on a value parameter of a .runar.move function was dropped, and the
 * TypeScript and Go tiers made the contract stateful for it.
 */
export const MOVE_MUT_PARAM =
  '&mut on a parameter that is not the contract receiver: a method gets a copy, so its writes do not reach the caller';

/**
 * F-0484: the error code of a .runar.move assert is not compiled. Any expression
 * was accepted there, so a check_sig written there was not in the script.
 */
export const MOVE_ASSERT_CODE = 'the error code of a Move assert must be an integer literal';

/** F-0484: `assert_eq!` has no error code; four tiers accepted one. */
export const MOVE_ASSERT_EQ_CODE = 'assert_eq! takes two arguments, without an error code';

/**
 * F-0424: anything else in a .runar.move module, such as a misspelled `public`,
 * was skipped, so a method written there was lost.
 */
export const MOVE_UNKNOWN_ITEM =
  'unexpected source in the module: a contract module holds only use lines, one struct and functions';

/**
 * F-0424: a function outside the contract's `impl` block in a .runar.rs file was
 * skipped, so a method written there was lost.
 */
export const RUST_OUTSIDE_FUNCTION =
  "function outside the contract's impl block: a method written there would not be part of the contract";

/** F-0424: a .runar.zig struct without the marker is not a contract. */
export const ZIG_MISSING_CONTRACT_MARKER =
  "missing 'pub const Contract = runar.SmartContract;' or 'runar.StatefulSmartContract;'";

/**
 * F-0427: `as` on a .runar.py import line is refused unless both names mean
 * the same built-in (see pyImportAliasRenames). Import lines are otherwise not
 * read, so `from runar import sha256 as hash160` compiled `hash160(x)` to
 * OP_HASH160 while Python calls sha256.
 */
export const PY_IMPORT_ALIAS =
  "import aliases that rename what they import are not supported: Rúnar resolves built-ins by name, so the alias would not mean the imported name; import it without 'as'";

/**
 * False for `require_output_p2pkh as requireOutputP2PKH` (one name in two
 * spellings) and for `bool_cast as bool`, the Python package's name for `bool`.
 * The first letters must agree in case: `Sha256` is a type and `sha256` a hash.
 */
export function pyImportAliasRenames(name: string, alias: string): boolean {
  const fold = (s: string) => s.replaceAll('_', '').replace(/(?<=.).+/, (rest) => rest.toLowerCase());
  return fold(name) !== fold(alias) && !(name === 'bool_cast' && alias === 'bool');
}

/**
 * F-0428: a `.runar.py` / `.runar.rb` `for` loop whose variable already names
 * a parameter or a local of the method. Python and Ruby leave the last
 * iterated value bound after the loop; Rúnar scopes the loop variable to the
 * unrolled body, so a read after the loop saw the pre-loop value (or the
 * caller's argument). Refused rather than lowered. `name` is the loop variable
 * as written in the source.
 */
export function loopVariableRebindMessage(name: string): string {
  return `for-loop variable '${name}' already names a parameter or local variable of this method, or a property of the contract: `
    + 'Python and Ruby keep the last iterated value in it after the loop, but Rúnar scopes the loop variable '
    + 'to the loop body, so a read after the loop would see the old value. '
    + 'Give the loop variable a name of its own.';
}

/**
 * F-0429: a `.runar.rb` `runar_public` or `params` line that is not followed
 * by the `def` it describes. The parsers kept it pending across a `prop`, a
 * bare `private` / `public` marker or the end of the class, so a later helper
 * became a public spending path (the native DSL attaches it to the `prop`'s
 * reader, or to nothing). `directive` is `runar_public` or `params`.
 */
export function danglingRubyMethodDirectiveMessage(directive: string): string {
  return `'${directive}' must be followed directly by the 'def' of the method it describes `
    + "(only 'runar_public', 'params' or 'runar_sighash' may come between); "
    + "a 'prop', a 'private' or 'public' marker, or the end of the class in between leaves it attached to no method. "
    + 'Move it to the line above the method it describes.';
}

/**
 * F-0432: `.runar.py` `bytes.fromhex(...)` takes exactly one str literal. Any
 * other argument used to be read as text: an identifier's NAME became the hex
 * (`bytes.fromhex(ab)` pushed 0xab and ignored the parameter `ab`), a bytes
 * literal's bytes became the hex (CPython raises TypeError), and an empty call
 * became an empty ByteString.
 */
export const PY_FROMHEX_STRING_LITERAL = 'expected a string literal in bytes.fromhex()';

export function parameterRebindInBlockMessage(name: string): string {
  return `'${name}' is a method parameter, and this format has no declaration keyword: `
    + 'assigning to it inside an if branch or loop body would declare a new block-local variable '
    + 'and leave the parameter unchanged after the block. '
    + 'Copy the parameter into a local variable before the block and assign to that instead.';
}

/**
 * N-331: a method whose RETURN-type annotation names a type that is not a
 * Rúnar type. The AST has no return-type field, so every surface parser checks
 * the annotation where it is spelled, with this one diagnostic. `typeName` is
 * the unknown name, `methodName` the method it annotates.
 */
export function unknownReturnTypeMessage(typeName: string, methodName: string): string {
  return `Type '${typeName}' of the return value of method '${methodName}' is not a Rúnar type`;
}

/**
 * N-331: push the unknown-return-type diagnostic when `type` (the parsed return
 * annotation) is a named type that is not a Rúnar type. `unknown` is the
 * missing-annotation placeholder, diagnosed elsewhere.
 */
/**
 * D12 FE-F4: the declared return type a method node carries, or undefined when
 * the declaration names no usable Rúnar type (an unknown name is refused by
 * `checkReturnType`; the parser placeholder `unknown` means "not given").
 */
export function declaredReturnType(type: TypeNode): TypeNode | undefined {
  return type.kind === 'custom_type' ? undefined : type;
}

export function checkReturnType(
  type: TypeNode,
  methodName: string,
  loc: SourceLocation,
  errors: CompilerDiagnostic[],
  isPublic = false,
): void {
  if (type.kind === 'custom_type') {
    if (type.name !== 'unknown') {
      errors.push(makeDiagnostic(unknownReturnTypeMessage(type.name, methodName), 'error', loc));
    }
  } else if (isPublic && !(type.kind === 'primitive_type' && type.name === 'void')) {
    errors.push(makeDiagnostic(publicReturnTypeMessage(methodName), 'error', loc));
  }
}

/**
 * N-332: a PUBLIC method that declares a non-void return type. Public methods
 * are spending entry points and return nothing (spec/grammar.md:161). Every
 * tier's surface parsers emit this one wording.
 */
export function publicReturnTypeMessage(methodName: string): string {
  return `Public method '${methodName}' must not declare a return type: public methods are spending entry points and return void (spec/grammar.md:161)`;
}

/**
 * N-023 (R49): on the .runar.java surface a bare name that no local or
 * parameter shadows refers to the field, so `count = ...` (or `count += ...`,
 * `count++`, `--count`) is a state write in Java. Rúnar requires the explicit
 * `this.count = ...` form; every tier's Java parser refuses the bare form with
 * this diagnostic. `name` is the property name.
 */
export function bareJavaPropertyAssignmentMessage(name: string): string {
  return `bare assignment to property '${name}' is not allowed; write \`this.${name} = ...\``;
}

/**
 * F-203: a .runar.py string or bytes literal escape that CPython does not
 * define for that literal kind (`\q`; `\N`, `\u`, `\U` in bytes), a `\x` not
 * followed by two hex digits, an octal escape above 0o377, or (in a plain
 * string) a `\N{..}` / `\u` / `\U` escape the surface does not support.
 * CPython keeps an unknown escape as a literal backslash with a warning; every
 * tier refuses it instead. `escape` is the backslash plus the escape letter
 * (`\q`, `\x`), or the whole octal escape (`\400`).
 */
export function invalidEscapeSequenceMessage(escape: string): string {
  return `invalid escape sequence '${escape}'`;
}

/** F-203: CPython's refusal of a non-ASCII character inside b'..' / b"..". */
export const PY_BYTES_NON_ASCII = 'bytes can only contain ASCII literal characters';

/**
 * F-1450: the refusal of an unsigned integer type name on the .runar.rs and
 * .runar.zig surfaces, or null for any other name. Every Script integer is
 * signed and nothing checks its range, so a `u64` would accept -1.
 */
export function unsignedTypeMessage(name: string): string | null {
  if (!/^u(8|16|32|64|128|256|size)$/.test(name)) return null;
  return `unsigned integer type '${name}' is not supported: Script integers are signed, so a negative value would pass; use i64 or Bigint and assert the range`;
}

/** F-026: prefix of a TypeScript syntactic diagnostic surfaced on .runar.ts. */
export const TS_SYNTAX_ERROR_PREFIX = 'TypeScript syntax error: ';

/**
 * Helper: create a diagnostic object without throwing.
 */
export function makeDiagnostic(
  message: string,
  severity: Severity,
  loc?: SourceLocation,
): CompilerDiagnostic {
  return { message, severity, loc };
}
