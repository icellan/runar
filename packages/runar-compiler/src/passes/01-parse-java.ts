/**
 * Java parser for Rúnar contracts.
 *
 * Parses `.runar.java` files into the same Rúnar AST that the TypeScript
 * parser produces. Uses a hand-written recursive-descent parser over a
 * small Java subset — we do not require javac at build time for the
 * TypeScript compiler, so this parser re-implements only the syntax
 * the Rúnar Java surface exposes.
 *
 * Mirrors `compilers/java/src/main/java/runar/compiler/frontend/JavaParser.java`
 * (the authoritative surface spec) and stays byte-compatible with the
 * other six compilers' parsers on the shared AST boundary.
 *
 * Supported subset:
 *   - package + imports (consumed; not represented in the AST)
 *   - class extending `SmartContract` or `StatefulSmartContract`
 *   - `@Readonly` fields with optional literal initializer
 *   - constructor (class-named method) with `super(...)` first
 *   - `@Public` methods (void return), `@Readonly` ignored on methods
 *   - statements: var decl, `this.x = ...` assignment, if/else, for,
 *     return, expression statement
 *   - expressions: identifiers, int + boolean literals, `X.fromHex("...")`
 *     → ByteStringLiteral, `BigInteger.valueOf(N)` / `BigInteger.{ZERO,
 *     ONE, TWO, TEN}` → BigIntLiteral, all binary + unary ops, ternary,
 *     method calls, member access (`this.foo` → PropertyAccessExpr),
 *     array access, `new T[]{...}` array literal
 *   - types: `boolean`/`Boolean`, `BigInteger`/`Bigint`, every Rúnar
 *     domain type, `FixedArray<T, N>` (N literal)
 */

import { invalidIntegerLiteral, isNumberContinue, parseIntLiteral, scanNumberEnd } from './int-literal.js';
import type {
  ContractNode,
  PropertyNode,
  MethodNode,
  ParamNode,
  TypeNode,
  PrimitiveTypeName,
  Statement,
  Expression,
  SourceLocation,
  BinaryOp,
} from '../ir/index.js';
import type { CompilerDiagnostic } from '../errors.js';
import {
  bareJavaPropertyAssignmentMessage,
  checkReturnType,
  declaredReturnType,
  makeDiagnostic,
  staticFieldMessage,
  JAVA_METHOD_NAMED_CONSTRUCTOR,
  JAVA_EXTRA_TOP_LEVEL_DECLARATION,
  JAVA_ASSERT_STATEMENT,
  javaMethodWithoutBody,
  JAVA_BARE_STRING,
  JAVA_FROM_HEX_RECEIVER,
  JAVA_GENERIC_NEW,
  staticMethodMessage,
  UNTERMINATED_BLOCK_COMMENT,
  UNTERMINATED_STRING_LITERAL,
} from '../errors.js';
import type { ParseResult } from './01-parse.js';
import { assertSourceWithinLimits, loneCarriageReturnResult, NestingCounter, withNestingLimit } from './source-limits.js';
import { lostDirectiveMessage, resolveNativeSighash } from './sighash-directive.js';

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

type TokenType =
  | 'package' | 'import' | 'static'
  | 'class' | 'extends' | 'implements' | 'interface' | 'enum'
  | 'public' | 'private' | 'protected' | 'final' | 'abstract' | 'native'
  | 'void' | 'boolean'
  | 'if' | 'else' | 'for' | 'while' | 'do' | 'return'
  | 'true' | 'false' | 'null' | 'new' | 'this' | 'super'
  | 'ident' | 'number' | 'string'
  | '@'
  | '(' | ')' | '{' | '}' | '[' | ']' | ';' | ',' | '.' | ':' | '?'
  | '+' | '-' | '*' | '/' | '%'
  | '==' | '!=' | '<' | '<=' | '>' | '>=' | '&&' | '||'
  | '<<' | '>>' | '>>>'
  | '&' | '|' | '^' | '~' | '!'
  | '=' | '+=' | '-=' | '*=' | '/=' | '%='
  | '&=' | '|=' | '^=' | '<<=' | '>>=' | '>>>='
  | '++' | '--'
  | 'eof';

interface Token {
  type: TokenType;
  value: string;
  line: number;
  column: number;
  /** F-026: a number token's text as written. */
  raw?: string;
  /** F-026: valid only as the direct operand of a unary minus (`2147483648`). */
  negOnly?: boolean;
}

const KEYWORDS = new Map<string, TokenType>([
  ['package', 'package'], ['import', 'import'], ['static', 'static'],
  ['class', 'class'], ['extends', 'extends'], ['implements', 'implements'],
  ['interface', 'interface'], ['enum', 'enum'],
  ['public', 'public'], ['private', 'private'], ['protected', 'protected'],
  ['final', 'final'], ['abstract', 'abstract'], ['native', 'native'],
  ['void', 'void'], ['boolean', 'boolean'],
  ['if', 'if'], ['else', 'else'], ['for', 'for'],
  ['while', 'while'], ['do', 'do'], ['return', 'return'],
  ['true', 'true'], ['false', 'false'], ['null', 'null'],
  ['new', 'new'], ['this', 'this'], ['super', 'super'],
]);

function tokenize(source: string, file: string, errors: CompilerDiagnostic[]): Token[] {
  const tokens: Token[] = [];
  let pos = 0;
  let line = 1;
  let column = 0;

  function advance(): string {
    const ch = source[pos++]!;
    if (ch === '\n') { line++; column = 0; } else { column++; }
    return ch;
  }
  function peek(): string { return source[pos] ?? ''; }
  function peekN(n: number): string { return source[pos + n] ?? ''; }
  function add(type: TokenType, value: string, l: number, c: number) {
    tokens.push({ type, value, line: l, column: c });
  }

  while (pos < source.length) {
    const ch = peek();
    const l = line;
    const c = column;

    // Whitespace
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      advance();
      continue;
    }

    // Line comments
    if (ch === '/' && peekN(1) === '/') {
      while (pos < source.length && peek() !== '\n') advance();
      continue;
    }

    // Block comments (includes Javadoc /** ... */)
    if (ch === '/' && peekN(1) === '*') {
      advance(); advance();
      let closed = false;
      while (pos < source.length) {
        if (peek() === '*' && peekN(1) === '/') { advance(); advance(); closed = true; break; }
        advance();
      }
      // F-0386: an unclosed comment is reported at its opening `/*` (it used
      // to swallow the rest of the file silently).
      if (!closed) errors.push(makeDiagnostic(UNTERMINATED_BLOCK_COMMENT, 'error', { file, line: l, column: c }));
      continue;
    }

    // String literal
    if (ch === '"') {
      let val = '';
      advance(); // opening quote
      // F-011: a Java string literal cannot span lines; one that reaches a
      // line break (escaped or not) or end of file is unterminated.
      while (pos < source.length && peek() !== '"' && peek() !== '\n') {
        if (peek() === '\\') {
          advance();
          const esc = peek();
          if (esc === '\n' || esc === '') break;
          if (esc === 'n') { val += '\n'; advance(); }
          else if (esc === 't') { val += '\t'; advance(); }
          else if (esc === 'r') { val += '\r'; advance(); }
          else if (esc === '0') { val += '\0'; advance(); }
          else if (esc === '"') { val += '"'; advance(); }
          else if (esc === '\\') { val += '\\'; advance(); }
          else if (esc === '\'') { val += '\''; advance(); }
          // F-0458: an escape this lexer does not decode keeps its backslash,
          // so no reader takes its letters for digits.
          else { val += '\\' + advance(); }
        } else {
          val += advance();
        }
      }
      if (peek() === '"') advance(); // closing quote
      else errors.push(makeDiagnostic(UNTERMINATED_STRING_LITERAL, 'error', { file, line: l, column: c }));
      add('string', val, l, c);
      continue;
    }

    // Char literal (rejected but tokenized to preserve position)
    if (ch === '\'') {
      let val = '';
      advance();
      while (pos < source.length && peek() !== '\'') {
        if (peek() === '\\') { advance(); if (pos < source.length) val += advance(); }
        else val += advance();
      }
      if (pos < source.length) advance();
      errors.push(makeDiagnostic(
        'char literals are unsupported in Rúnar Java contracts',
        'error',
        { file, line: l, column: c },
      ));
      add('string', val, l, c);
      continue;
    }

    // Four-char operator: >>>=
    if (ch === '>' && peekN(1) === '>' && peekN(2) === '>' && peekN(3) === '=') {
      advance(); advance(); advance(); advance();
      add('>>>=', '>>>=', l, c);
      continue;
    }

    // Three-char operators: <<=, >>=, >>>
    if (ch === '<' && peekN(1) === '<' && peekN(2) === '=') {
      advance(); advance(); advance(); add('<<=', '<<=', l, c); continue;
    }
    if (ch === '>' && peekN(1) === '>' && peekN(2) === '=') {
      advance(); advance(); advance(); add('>>=', '>>=', l, c); continue;
    }
    if (ch === '>' && peekN(1) === '>' && peekN(2) === '>') {
      advance(); advance(); advance(); add('>>>', '>>>', l, c); continue;
    }

    // Two-char operators
    if (ch === '=' && peekN(1) === '=') { advance(); advance(); add('==', '==', l, c); continue; }
    if (ch === '!' && peekN(1) === '=') { advance(); advance(); add('!=', '!=', l, c); continue; }
    if (ch === '<' && peekN(1) === '=') { advance(); advance(); add('<=', '<=', l, c); continue; }
    if (ch === '>' && peekN(1) === '=') { advance(); advance(); add('>=', '>=', l, c); continue; }
    if (ch === '<' && peekN(1) === '<') { advance(); advance(); add('<<', '<<', l, c); continue; }
    if (ch === '>' && peekN(1) === '>') { advance(); advance(); add('>>', '>>', l, c); continue; }
    if (ch === '&' && peekN(1) === '&') { advance(); advance(); add('&&', '&&', l, c); continue; }
    if (ch === '|' && peekN(1) === '|') { advance(); advance(); add('||', '||', l, c); continue; }
    if (ch === '+' && peekN(1) === '+') { advance(); advance(); add('++', '++', l, c); continue; }
    if (ch === '-' && peekN(1) === '-') { advance(); advance(); add('--', '--', l, c); continue; }
    if (ch === '+' && peekN(1) === '=') { advance(); advance(); add('+=', '+=', l, c); continue; }
    if (ch === '-' && peekN(1) === '=') { advance(); advance(); add('-=', '-=', l, c); continue; }
    if (ch === '*' && peekN(1) === '=') { advance(); advance(); add('*=', '*=', l, c); continue; }
    if (ch === '/' && peekN(1) === '=') { advance(); advance(); add('/=', '/=', l, c); continue; }
    if (ch === '%' && peekN(1) === '=') { advance(); advance(); add('%=', '%=', l, c); continue; }
    if (ch === '&' && peekN(1) === '=') { advance(); advance(); add('&=', '&=', l, c); continue; }
    if (ch === '|' && peekN(1) === '=') { advance(); advance(); add('|=', '|=', l, c); continue; }
    if (ch === '^' && peekN(1) === '=') { advance(); advance(); add('^=', '^=', l, c); continue; }

    // Single-char operators & punctuation
    const singles = '(){}[];,.:?+-*/%<>=&|^~!@';
    if (singles.includes(ch as string)) {
      advance();
      add(ch as TokenType, ch, l, c);
      continue;
    }

    // Number (F-026): the whole glued [0-9A-Za-z_] run is one Java integer
    // literal (JLS 3.10.1), with Java's value: hex / octal / binary int and
    // long literals wrap to two's complement (`0xFFFFFFFF` is -1).
    if (/[0-9]/.test(ch)) {
      const text = source.slice(pos, scanNumberEnd(source, pos));
      while (pos < source.length && isNumberContinue(peek())) advance();
      // A fraction (`1.5`) keeps its own wording; glued forms such as `1e3`
      // or `10f` are not integer literals and take the shared refusal below.
      if (peek() === '.' && /[0-9]/.test(peekN(1))) {
        errors.push(makeDiagnostic(
          'floating-point literals are unsupported in Rúnar Java contracts',
          'error',
          { file, line: l, column: c },
        ));
        advance();
        while (pos < source.length && /[0-9_eE+\-fFdD]/.test(peek())) advance();
        add('number', '0', l, c);
        continue;
      }
      const lit = parseIntLiteral('java', text);
      if (!lit) errors.push(makeDiagnostic(invalidIntegerLiteral('java', text), 'error', { file, line: l, column: c }));
      tokens.push({ type: 'number', value: lit ? lit.value.toString() : '0', line: l, column: c, raw: text, negOnly: lit?.negOnly ?? false });
      continue;
    }

    // Identifier / keyword
    if (/[a-zA-Z_$]/.test(ch)) {
      let val = '';
      while (pos < source.length && /[a-zA-Z0-9_$]/.test(peek())) {
        val += advance();
      }
      const kw = KEYWORDS.get(val);
      add(kw ?? 'ident', val, l, c);
      continue;
    }

    // Unrecognized character — reject it rather than dropping it silently.
    errors.push(makeDiagnostic(
      `Unexpected character '${ch}'`,
      'error',
      { file, line: l, column: c },
    ));
    advance();
  }

  tokens.push({ type: 'eof', value: '', line, column });
  return tokens;
}

// ---------------------------------------------------------------------------
// Type mapping
// ---------------------------------------------------------------------------

const PRIMITIVE_TYPES = new Set<PrimitiveTypeName>([
  'bigint', 'boolean', 'ByteString', 'PubKey', 'Sig', 'Sha256',
  'Ripemd160', 'Addr', 'SigHashPreimage', 'RabinSig', 'RabinPubKey',
  'Point', 'P256Point', 'P384Point', 'void',
]);

function resolveNamedType(name: string): TypeNode {
  if (name === 'BigInteger' || name === 'Bigint') {
    return { kind: 'primitive_type', name: 'bigint' };
  }
  if (name === 'Boolean') {
    return { kind: 'primitive_type', name: 'boolean' };
  }
  if (name === 'Sha256Digest') {
    return { kind: 'primitive_type', name: 'Sha256' };
  }
  if (name === 'Hash160') {
    return { kind: 'primitive_type', name: 'Ripemd160' };
  }
  if (PRIMITIVE_TYPES.has(name as PrimitiveTypeName)) {
    return { kind: 'primitive_type', name: name as PrimitiveTypeName };
  }
  return { kind: 'custom_type', name };
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

class JavaParser {
  private tokens: Token[];
  private pos = 0;
  private file: string;
  private errors: CompilerDiagnostic[];
  /** F-213 measure (A): parse nesting. */
  private readonly nest = new NestingCounter();

  constructor(tokens: Token[], file: string, errors: CompilerDiagnostic[]) {
    this.tokens = tokens;
    this.file = file;
    this.errors = errors;
  }

  // ----- token helpers -----
  private current(): Token { return this.tokens[this.pos] ?? this.tokens[this.tokens.length - 1]!; }
  private lookahead(n: number): Token {
    return this.tokens[this.pos + n] ?? this.tokens[this.tokens.length - 1]!;
  }
  private advance(): Token { const t = this.current(); this.pos++; return t; }
  private match(type: TokenType): boolean {
    if (this.current().type === type) { this.advance(); return true; }
    return false;
  }
  private expect(type: TokenType): Token {
    const t = this.current();
    if (t.type !== type) {
      this.errors.push(makeDiagnostic(
        `expected '${type}', got '${t.value || t.type}'`,
        'error',
        { file: this.file, line: t.line, column: t.column },
      ));
    }
    return this.advance();
  }
  private loc(): SourceLocation {
    const t = this.current();
    return { file: this.file, line: t.line, column: t.column };
  }
  /**
   * F-0360: consume a declaration-header type list (`implements` / `throws`):
   * one or more comma-separated, optionally dot-qualified type names, with a
   * type-argument list when `generics` is set. Anything else is reported at
   * the offending token; the caller then expects the body.
   */
  private skipTypeNameList(generics: boolean): void {
    this.pendingTypeArgClosers = 0;
    for (;;) {
      if (!this.skipHeaderType(generics, false)) return;
      if (this.pendingTypeArgClosers > 0) {
        // `Foo<Bar>>`: a closer with no type-argument list left to close.
        this.pendingTypeArgClosers = 0;
        this.errorAt(this.current(), `unexpected '>' after a type-argument list`);
        return;
      }
      if (!this.match(',')) return;
    }
  }

  /**
   * F-0360 (round 2): `>` tokens still owed by a `>>` / `>>>` that closed
   * more than one type-argument list.
   */
  private pendingTypeArgClosers = 0;

  /**
   * F-0363 (round 3): whether the callee of the call `buildCallExpr` is
   * building was written with identifiers and dots alone. Set by
   * `parsePostfix` immediately before each call it builds.
   */
  private calleeIsNameChain = false;
  /** F-0426: position of the string token the current call reads as hex, or -1. */
  private hexStringPos = -1;

  /**
   * F-0360 (round 2): one header type, `Name(.Name)*` with an optional
   * type-argument list and, inside type arguments, `[]` suffixes. Returns
   * false after reporting when the type is malformed.
   */
  private skipHeaderType(generics: boolean, inArgs: boolean): boolean {
    const t = this.current();
    if (t.type !== 'ident') {
      this.errorAt(t, `expected a type name, got '${t.value || t.type}'`);
      return false;
    }
    this.advance();
    while (this.current().type === '.' && this.lookahead(1).type === 'ident') {
      this.advance();
      this.advance();
    }
    if (generics && this.current().type === '<') {
      // F-213: one counted nesting level per type-argument list (security
      // review: `implements A<A<A<...` used to recurse unbounded).
      if (!this.nest.nested(this.loc(), () => this.skipTypeArgs())) return false;
    }
    while (inArgs && this.pendingTypeArgClosers === 0
        && this.current().type === '[' && this.lookahead(1).type === ']') {
      this.advance();
      this.advance();
    }
    return true;
  }

  /**
   * F-0360 (round 2): a type-argument list `<A, ? extends B, C<D>[]>`. The
   * first-round version counted angle brackets and stepped over every other
   * token (braces included); now each argument must be a type or a wildcard.
   */
  private skipTypeArgs(): boolean {
    this.advance(); // '<'
    for (;;) {
      if (this.current().type === '?') {
        this.advance();
        if (this.current().type === 'extends' || this.current().type === 'super') {
          this.advance();
          if (!this.skipHeaderType(true, true)) return false;
        }
      } else if (!this.skipHeaderType(true, true)) {
        return false;
      }
      if (this.pendingTypeArgClosers > 0 || !this.match(',')) break;
    }
    if (this.pendingTypeArgClosers > 0) {
      this.pendingTypeArgClosers--;
      return true;
    }
    const k = this.current().type;
    if (k === '>' || k === '>>' || k === '>>>') {
      this.advance();
      this.pendingTypeArgClosers = k === '>' ? 0 : k === '>>' ? 1 : 2;
      return true;
    }
    this.errorAt(this.current(), `expected '>' to close a type-argument list, got '${this.current().value || this.current().type}'`);
    return false;
  }

  private errorAt(tok: Token, msg: string): void {
    this.errors.push(makeDiagnostic(msg, 'error', { file: this.file, line: tok.line, column: tok.column }));
  }

  // ----- top-level -----
  parse(): ParseResult {
    // package declaration (optional, ignored)
    if (this.current().type === 'package') {
      while (this.current().type !== ';' && this.current().type !== 'eof') this.advance();
      this.match(';');
    }

    // imports (optional, ignored)
    while (this.current().type === 'import') {
      while (this.current().type !== ';' && this.current().type !== 'eof') this.advance();
      this.match(';');
    }

    // Skip class-level annotations (e.g., @Stateful) and optional modifiers
    while (this.current().type === '@') {
      this.skipAnnotation();
    }
    while (isClassModifier(this.current().type)) this.advance();

    if (this.current().type !== 'class') {
      this.errorAt(this.current(), 'expected class declaration');
      return { contract: null, errors: this.errors };
    }

    const classTok = this.advance(); // 'class'
    const nameTok = this.expect('ident');
    const className = nameTok.value;
    const classLoc: SourceLocation = { file: this.file, line: classTok.line, column: classTok.column };

    // Require `extends SmartContract | StatefulSmartContract | UnsafeSmartContract`
    if (this.current().type !== 'extends') {
      this.errorAt(this.current(),
        `contract class must extend SmartContract, StatefulSmartContract, or UnsafeSmartContract`);
      return { contract: null, errors: this.errors };
    }
    this.advance();
    const parentName = this.parseQualifiedNameSimple();
    let parentClass: 'SmartContract' | 'StatefulSmartContract' | 'UnsafeSmartContract';
    if (parentName === 'SmartContract') {
      parentClass = 'SmartContract';
    } else if (parentName === 'StatefulSmartContract') {
      parentClass = 'StatefulSmartContract';
    } else if (parentName === 'UnsafeSmartContract') {
      parentClass = 'UnsafeSmartContract';
    } else {
      this.errorAt(nameTok,
        `unknown parent class: '${parentName}', expected SmartContract, StatefulSmartContract, or UnsafeSmartContract`);
      return { contract: null, errors: this.errors };
    }

    // Optional `implements T, U` (consume, ignore). F-0360: the list is
    // parsed, not skipped to the next `{`, so stray tokens are refused.
    if (this.current().type === 'implements') {
      this.advance();
      this.skipTypeNameList(true);
    }

    this.expect('{');

    const properties: PropertyNode[] = [];
    const methods: MethodNode[] = [];
    let constructor: MethodNode | null = null;

    while (this.current().type !== '}' && this.current().type !== 'eof') {
      const member = this.parseMember(className);
      if (!member) continue;
      if (member.kind === 'property') {
        properties.push(member);
      } else if (member.isConstructor) {
        if (constructor) {
          this.errorAt(this.current(), `${className} has more than one constructor`);
        } else {
          constructor = member.method;
        }
      } else {
        methods.push(member.method);
      }
    }
    this.expect('}');

    // F-0758: one class per file. A stray `;` declares nothing (as in javac).
    while (this.current().type === ';') this.advance();
    if (this.current().type !== 'eof') {
      this.errorAt(this.current(), JAVA_EXTRA_TOP_LEVEL_DECLARATION);
    }

    if (!constructor) {
      constructor = syntheticConstructor(properties, this.file);
    }

    const contract: ContractNode = {
      kind: 'contract',
      name: className,
      parentClass,
      properties,
      constructor,
      methods,
      sourceFile: this.file,
    };
    // Note: classLoc is captured but ContractNode doesn't carry a sourceLocation.
    void classLoc;

    checkBarePropertyAssignments(contract, this.errors);

    return { contract, errors: this.errors };
  }

  // Qualified name (`runar.lang.SmartContract`) → last segment.
  private parseQualifiedNameSimple(): string {
    let t = this.expect('ident');
    let last = t.value;
    while (this.current().type === '.') {
      this.advance();
      t = this.expect('ident');
      last = t.value;
    }
    return last;
  }

  // Skip an annotation: `@Name` with optional `(...)` argument list.
  private skipAnnotation(): void {
    const at = this.expect('@');
    // annotation name may be qualified: @runar.lang.Public
    let name = '';
    if (this.current().type === 'ident') name = this.advance().value;
    while (this.current().type === '.' && this.lookahead(1).type === 'ident') {
      this.advance(); name = this.advance().value;
    }
    // F-0763: this skips class-level and parameter annotations, which carry
    // no sighash metadata; a `@Sighash` there annotates no method.
    if (name === 'Sighash') {
      this.errors.push(makeDiagnostic(lostDirectiveMessage('@sighash'), 'error',
        { file: this.file, line: at.line, column: at.column }));
    }
    if (this.current().type === '(') {
      // consume balanced parentheses
      let depth = 0;
      while (this.current().type !== 'eof') {
        if (this.current().type === '(') { depth++; this.advance(); }
        else if (this.current().type === ')') { depth--; this.advance(); if (depth === 0) break; }
        else this.advance();
      }
    }
  }

  // ----- members -----

  private parseMember(className: string):
    | PropertyNode
    | { kind: 'method'; method: MethodNode; isConstructor: boolean }
    | null
  {
    const loc = this.loc();

    // Annotations precede modifiers.
    let readonly = false;
    let publicAnn = false;
    // N-093: `@EmbedAlways` / `@Sighash("FLAGS")`, the native spellings of
    // the `@embedAlways` / `@sighash` directives.
    let embedAlways: SourceLocation | null = null;
    const sighashSpecs: Array<string | null> = [];
    let sighashLoc: SourceLocation | null = null;
    while (this.current().type === '@') {
      const start = this.pos;
      this.expect('@');
      if (this.current().type !== 'ident') {
        // malformed
        continue;
      }
      // allow qualified annotation names (@runar.lang.annotations.Public)
      let name = this.expect('ident').value;
      while (this.current().type === '.' && this.lookahead(1).type === 'ident') {
        this.advance();
        name = this.expect('ident').value;
      }
      // optional (...)
      const argStart = this.pos;
      if (this.current().type === '(') {
        let depth = 0;
        while (this.current().type !== 'eof') {
          if (this.current().type === '(') { depth++; this.advance(); }
          else if (this.current().type === ')') { depth--; this.advance(); if (depth === 0) break; }
          else this.advance();
        }
      }
      const args = this.tokens.slice(argStart, this.pos); // `(` ... `)`, or empty
      const annLoc = { file: this.file, line: this.tokens[start]!.line, column: this.tokens[start]!.column };
      if (name === 'Readonly') readonly = true;
      else if (name === 'Public') publicAnn = true;
      else if (name === 'EmbedAlways') embedAlways = annLoc;
      else if (name === 'Sighash') {
        sighashLoc ??= annLoc;
        // An escape, decoded or not, and a tab are refused: the tiers decode different ones.
        sighashSpecs.push(args.length === 3 && args[1]!.type === 'string' && !/[\\\t\n\r]/.test(args[1]!.value) ? args[1]!.value : null);
      }
      else if (name === 'Stateful' || name === 'Override' || name === 'SuppressWarnings') {
        // accepted but ignored
      } else {
        this.errors.push(makeDiagnostic(
          `unsupported annotation @${name}`,
          'error',
          { file: this.file, line: this.tokens[start]!.line, column: this.tokens[start]!.column },
        ));
      }
    }

    // modifiers
    let isStatic = false;
    while (isMemberModifier(this.current().type)) {
      if (this.current().type === 'static') isStatic = true;
      this.advance();
    }

    // A member is either:
    //   (1) constructor:  ClassName ( params ) { ... }
    //   (2) method:       ReturnType name ( params ) { ... }
    //   (3) field:        Type name ( = init )? ;
    // Constructor test: current ident matches className and next is '('
    if (this.current().type === 'ident'
        && this.current().value === className
        && this.lookahead(1).type === '(') {
      const method = this.parseConstructor(className, loc);
      // N-093: the constructor is neither a spending entry point nor a field.
      if (sighashLoc) this.errors.push(makeDiagnostic(lostDirectiveMessage('@sighash'), 'error', sighashLoc));
      if (embedAlways) this.errors.push(makeDiagnostic(lostDirectiveMessage('@embedAlways'), 'error', embedAlways));
      return { kind: 'method', method, isConstructor: true };
    }

    // Parse a type. This is always a type name for fields/methods.
    // Distinguish by looking at what follows `Type identifier`.
    const type = this.parseType();

    if (this.current().type !== 'ident') {
      this.errorAt(this.current(), `expected member name`);
      // attempt to skip to next ';' or '}' to recover
      while (this.current().type !== ';' && this.current().type !== '}' && this.current().type !== 'eof') {
        this.advance();
      }
      this.match(';');
      return null;
    }
    const memberNameTok = this.advance();
    const memberName = memberNameTok.value;

    if (this.current().type === '(') {
      // method
      // N-050: a static method is not a contract method (it used to become a
      // spending entry point when annotated @Public).
      if (isStatic) {
        this.errors.push(makeDiagnostic(staticMethodMessage(memberName), 'error', loc));
      }
      // F-0358: `constructor` is the AST name of the real constructor.
      if (memberName === 'constructor') {
        this.errors.push(makeDiagnostic(JAVA_METHOD_NAMED_CONSTRUCTOR, 'error', loc));
      }
      const method = this.parseMethodBody(memberName, type, publicAnn, loc);
      if (embedAlways) this.errors.push(makeDiagnostic(lostDirectiveMessage('@embedAlways'), 'error', embedAlways));
      const sighash = resolveNativeSighash(memberName, publicAnn, sighashSpecs);
      if (sighash && 'error' in sighash) {
        this.errors.push(makeDiagnostic(sighash.error, 'error', loc));
      } else if (sighash) {
        method.sighashType = sighash.value;
      }
      return { kind: 'method', method, isConstructor: false };
    }
    if (sighashLoc) this.errors.push(makeDiagnostic(lostDirectiveMessage('@sighash'), 'error', sighashLoc));

    // F-0359: a static field is not a contract property.
    if (isStatic) {
      this.errors.push(makeDiagnostic(staticFieldMessage(memberName), 'error', loc));
    }

    // Field declaration
    let initializer: Expression | undefined;
    if (this.current().type === '=') {
      this.advance();
      initializer = this.parseExpression();
    }
    // Allow comma-separated field declarations? The reference parser rejects
    // them implicitly (javac would parse them as multiple VariableTree). We
    // support a single field per declaration.
    this.expect(';');

    const prop: PropertyNode = {
      kind: 'property',
      name: memberName,
      type,
      readonly,
      initializer,
      ...(embedAlways ? { embedAlways: true } : {}),
      sourceLocation: loc,
    };
    return prop;
  }

  private parseConstructor(className: string, loc: SourceLocation): MethodNode {
    this.expect('ident'); // class name as constructor
    const params = this.parseParamList();
    // optional `throws X, Y` clause (consume). F-0360: parsed as a type-name
    // list, not skipped to the next `{`.
    if (this.current().type === 'ident' && this.current().value === 'throws') {
      this.advance();
      this.skipTypeNameList(false);
    }
    this.expect('{');
    const body: Statement[] = [];
    while (this.current().type !== '}' && this.current().type !== 'eof') {
      const s = this.parseStatement();
      if (s) body.push(s);
    }
    this.expect('}');
    void className;
    return {
      kind: 'method',
      name: 'constructor',
      params,
      body,
      visibility: 'public',
      sourceLocation: loc,
    };
  }

  private parseMethodBody(
    name: string,
    returnType: TypeNode,
    isPublic: boolean,
    loc: SourceLocation,
  ): MethodNode {
    // N-331 refuses an unknown name here; D12 FE-F4 keeps the declared type.
    checkReturnType(returnType, name, loc, this.errors, isPublic);
    const declared = declaredReturnType(returnType);
    const params = this.parseParamList();
    // optional `throws X, Y` clause. F-0360: parsed as a type-name list, not
    // skipped to the next `{`.
    if (this.current().type === 'ident' && this.current().value === 'throws') {
      this.advance();
      this.skipTypeNameList(false);
    }
    const body: Statement[] = [];
    if (this.current().type === ';') {
      // F-0760: a method must have a body.
      this.errorAt(this.current(), javaMethodWithoutBody(name));
      this.advance();
    } else {
      this.expect('{');
      while (this.current().type !== '}' && this.current().type !== 'eof') {
        const s = this.parseStatement();
        if (s) body.push(s);
      }
      this.expect('}');
    }
    return {
      kind: 'method',
      name,
      params,
      body,
      visibility: isPublic ? 'public' : 'private',
      ...(declared !== undefined ? { returnType: declared } : {}),
      sourceLocation: loc,
    };
  }

  private parseParamList(): ParamNode[] {
    this.expect('(');
    const params: ParamNode[] = [];
    while (this.current().type !== ')' && this.current().type !== 'eof') {
      // Consume parameter-level modifiers ('final', annotations)
      while (this.current().type === '@') this.skipAnnotation();
      while (this.current().type === 'final') this.advance();

      const t = this.parseType();
      const nameTok = this.expect('ident');
      params.push({ kind: 'param', name: nameTok.value, type: t });
      if (this.current().type === ',') this.advance();
      else break;
    }
    this.expect(')');
    return params;
  }

  // ----- types -----

  private parseType(): TypeNode {
    const t = this.current();

    // void
    if (t.type === 'void') {
      this.advance();
      return { kind: 'primitive_type', name: 'void' };
    }
    // boolean (primitive)
    if (t.type === 'boolean') {
      this.advance();
      return { kind: 'primitive_type', name: 'boolean' };
    }

    if (t.type !== 'ident') {
      this.errorAt(t, `expected type, got '${t.value || t.type}'`);
      this.advance();
      return { kind: 'custom_type', name: 'unknown' };
    }

    // Qualified name: take last segment
    const firstTok = this.advance();
    let last = firstTok.value;
    while (this.current().type === '.' && this.lookahead(1).type === 'ident') {
      this.advance();
      last = this.expect('ident').value;
    }

    let result: TypeNode;

    // Generic parameters: `FixedArray<T, N>` or ignored generics.
    if (this.current().type === '<') {
      // Only `FixedArray<element, length>` is a supported generic type.
      if (last === 'FixedArray') {
        this.advance(); // consume '<'
        const element = this.nest.nested(this.loc(), () => this.parseType());
        this.expect(',');
        // length literal
        const lenTok = this.current();
        let length = 0;
        if (lenTok.type === 'number') {
          length = parseInt(this.advance().value, 10);
        } else {
          this.errorAt(lenTok, 'FixedArray length must be an integer literal');
          this.advance();
        }
        this.expect('>');
        result = { kind: 'fixed_array_type', element, length };
      } else {
        // Unsupported generic — consume and fall back to custom type.
        this.errorAt(firstTok, `unsupported generic type ${last}`);
        this.skipBalanced('<', '>');
        result = { kind: 'custom_type', name: last };
      }
    } else {
      result = resolveNamedType(last);
    }

    // `T[]` array suffix not supported; reject it.
    if (this.current().type === '[' && this.lookahead(1).type === ']') {
      this.errorAt(this.current(), `bare array types (T[]) are not supported; use FixedArray<T, N>`);
      this.advance(); this.advance();
    }

    return result;
  }

  private skipBalanced(open: TokenType, close: TokenType): void {
    if (this.current().type !== open) return;
    let depth = 0;
    while (this.current().type !== 'eof') {
      if (this.current().type === open) { depth++; this.advance(); }
      else if (this.current().type === close) { depth--; this.advance(); if (depth === 0) break; }
      else this.advance();
    }
  }

  // ----- statements -----

  private parseStatement(): Statement | null {
    return this.nest.nested(this.loc(), () => this.parseStatementInner());
  }

  private parseStatementInner(): Statement | null {
    const loc = this.loc();
    const t = this.current();

    switch (t.type) {
      case '{': {
        // Bare blocks are unsupported (match the reference Java parser).
        this.errorAt(t, 'nested blocks are unsupported');
        // Recover: skip the block.
        this.skipBalanced('{', '}');
        return null;
      }
      case 'if':
        return this.parseIfStatement(loc);
      case 'for':
        return this.parseForStatement(loc);
      case 'while':
      case 'do': {
        this.errorAt(t, `'${t.type}' loops are unsupported; use a bounded for-loop`);
        // skip to next ';' or '}'
        while (this.current().type !== ';' && this.current().type !== '}' && this.current().type !== 'eof') {
          this.advance();
        }
        this.match(';');
        return null;
      }
      case 'return':
        return this.parseReturnStatement(loc);
      case ';':
        this.advance();
        return null;
      default:
        // F-0789: the Java `assert` keyword statement is not Rúnar's assertion
        // (it used to parse as a call to the builtin `assert`). Refuse it and
        // skip to the `;`.
        if (t.type === 'ident' && t.value === 'assert') {
          this.errorAt(t, JAVA_ASSERT_STATEMENT);
          while (this.current().type !== ';' && this.current().type !== '}' && this.current().type !== 'eof') {
            this.advance();
          }
          this.match(';');
          return null;
        }
        return this.parseExpressionOrDeclStatement(loc);
    }
  }

  private parseIfStatement(loc: SourceLocation): Statement {
    this.expect('if');
    this.expect('(');
    const condition = this.parseExpression();
    this.expect(')');
    const thenBranch = this.parseBlockOrSingle();

    let elseBranch: Statement[] | undefined;
    if (this.match('else')) {
      elseBranch = this.parseBlockOrSingle();
    }
    return { kind: 'if_statement', condition, then: thenBranch, else: elseBranch, sourceLocation: loc };
  }

  private parseBlockOrSingle(): Statement[] {
    if (this.current().type === '{') {
      this.advance();
      const body: Statement[] = [];
      while (this.current().type !== '}' && this.current().type !== 'eof') {
        const s = this.parseStatement();
        if (s) body.push(s);
      }
      this.expect('}');
      return body;
    }
    const s = this.parseStatement();
    return s ? [s] : [];
  }

  private parseForStatement(loc: SourceLocation): Statement {
    this.expect('for');
    this.expect('(');
    // Initializer must be a variable decl.
    const initLoc = this.loc();
    const initType = this.parseType();
    const initNameTok = this.expect('ident');
    this.expect('=');
    const initValue = this.parseExpression();
    this.expect(';');

    const condition = this.parseExpression();
    this.expect(';');

    // Update: single expression (supports assignment, ++/--).
    const updateLoc = this.loc();
    const update = this.parseSimpleStatementNoSemicolon(updateLoc);
    this.expect(')');

    const body = this.parseBlockOrSingle();
    return {
      kind: 'for_statement',
      init: {
        kind: 'variable_decl',
        name: initNameTok.value,
        type: initType,
        mutable: true,
        init: initValue,
        sourceLocation: initLoc,
      },
      condition,
      update,
      body,
      sourceLocation: loc,
    };
  }

  private parseReturnStatement(loc: SourceLocation): Statement {
    this.expect('return');
    let value: Expression | undefined;
    if (this.current().type !== ';') {
      value = this.parseExpression();
    }
    this.expect(';');
    return { kind: 'return_statement', value, sourceLocation: loc };
  }

  /**
   * A statement that isn't `if`/`for`/`return`: either a variable declaration
   * (`Type name = expr;`) or an expression statement (possibly an assignment,
   * `++`/`--`, or a compound assignment).
   */
  private parseExpressionOrDeclStatement(loc: SourceLocation): Statement | null {
    // Detect `Type name = ...;` variable declaration. Heuristic mirrors the
    // sol/zig/go parsers: consume type-token(s) then check for `ident '='` or
    // `ident ';'`.
    if (looksLikeLocalVarDecl(this)) {
      return this.parseLocalVarDecl(loc);
    }

    const expr = this.parseExpression();
    const stmt = this.finishExpressionStatement(expr, loc, true);
    return stmt;
  }

  /**
   * Similar to parseExpressionOrDeclStatement but for the for-loop update
   * slot: no terminating `;` is consumed by the caller; we build and return
   * the statement directly.
   */
  private parseSimpleStatementNoSemicolon(loc: SourceLocation): Statement {
    const expr = this.parseExpression();
    const s = this.finishExpressionStatement(expr, loc, false);
    return s ?? { kind: 'expression_statement', expression: expr, sourceLocation: loc };
  }

  private parseLocalVarDecl(loc: SourceLocation): Statement {
    const type = this.parseType();
    const nameTok = this.expect('ident');
    this.expect('=');
    const init = this.parseExpression();
    this.expect(';');
    return {
      kind: 'variable_decl',
      name: nameTok.value,
      type,
      mutable: true,
      init,
      sourceLocation: loc,
    };
  }

  /** Finish an expression that might be an assignment, post-inc, or plain expr. */
  private finishExpressionStatement(
    target: Expression,
    loc: SourceLocation,
    consumeSemi: boolean,
  ): Statement | null {
    const tok = this.current();

    if (tok.type === '=') {
      this.advance();
      const value = this.parseExpression();
      if (consumeSemi) this.expect(';');
      return { kind: 'assignment', target, value, sourceLocation: loc };
    }

    // Compound assignments
    const compoundOps: Partial<Record<TokenType, BinaryOp>> = {
      '+=': '+', '-=': '-', '*=': '*', '/=': '/', '%=': '%',
      '&=': '&', '|=': '|', '^=': '^', '<<=': '<<', '>>=': '>>',
    };
    if (tok.type in compoundOps) {
      const op = compoundOps[tok.type]!;
      this.advance();
      const rhs = this.parseExpression();
      if (consumeSemi) this.expect(';');
      return {
        kind: 'assignment',
        target,
        value: { kind: 'binary_expr', op, left: target, right: rhs },
        sourceLocation: loc,
      };
    }

    // Post-increment / post-decrement statement-level
    if (tok.type === '++') {
      this.advance();
      if (consumeSemi) this.expect(';');
      return {
        kind: 'expression_statement',
        expression: { kind: 'increment_expr', operand: target, prefix: false },
        sourceLocation: loc,
      };
    }
    if (tok.type === '--') {
      this.advance();
      if (consumeSemi) this.expect(';');
      return {
        kind: 'expression_statement',
        expression: { kind: 'decrement_expr', operand: target, prefix: false },
        sourceLocation: loc,
      };
    }

    if (consumeSemi) this.expect(';');
    return { kind: 'expression_statement', expression: target, sourceLocation: loc };
  }

  // ----- expressions -----

  private parseExpression(): Expression {
    return this.nest.nested(this.loc(), () => this.parseTernary());
  }

  private parseTernary(): Expression {
    const cond = this.parseLogicalOr();
    if (this.current().type === '?') {
      this.advance();
      const consequent = this.parseExpression();
      this.expect(':');
      const alternate = this.parseExpression();
      return { kind: 'ternary_expr', condition: cond, consequent, alternate };
    }
    return cond;
  }

  private parseLogicalOr(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseLogicalAnd();
    while (this.current().type === '||') {
      this.advance();
      left = { kind: 'binary_expr', op: '||', left, right: this.parseLogicalAnd(), sourceLocation: start };
    }
    return left;
  }

  private parseLogicalAnd(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseBitOr();
    while (this.current().type === '&&') {
      this.advance();
      left = { kind: 'binary_expr', op: '&&', left, right: this.parseBitOr(), sourceLocation: start };
    }
    return left;
  }

  private parseBitOr(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseBitXor();
    while (this.current().type === '|') {
      this.advance();
      left = { kind: 'binary_expr', op: '|', left, right: this.parseBitXor(), sourceLocation: start };
    }
    return left;
  }

  private parseBitXor(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseBitAnd();
    while (this.current().type === '^') {
      this.advance();
      left = { kind: 'binary_expr', op: '^', left, right: this.parseBitAnd(), sourceLocation: start };
    }
    return left;
  }

  private parseBitAnd(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseEquality();
    while (this.current().type === '&') {
      this.advance();
      left = { kind: 'binary_expr', op: '&', left, right: this.parseEquality(), sourceLocation: start };
    }
    return left;
  }

  private parseEquality(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseComparison();
    while (this.current().type === '==' || this.current().type === '!=') {
      const op: BinaryOp = this.advance().type === '==' ? '===' : '!==';
      left = { ...foldCompareToZero(op, left, this.parseComparison()), sourceLocation: start };
    }
    return left;
  }

  private parseComparison(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseShift();
    while (['<', '<=', '>', '>='].includes(this.current().type)) {
      const op = this.advance().value as BinaryOp;
      left = { ...foldCompareToZero(op, left, this.parseShift()), sourceLocation: start };
    }
    return left;
  }

  private parseShift(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseAddSub();
    while (this.current().type === '<<' || this.current().type === '>>') {
      const op = this.advance().value as BinaryOp;
      left = { kind: 'binary_expr', op, left, right: this.parseAddSub(), sourceLocation: start };
    }
    return left;
  }

  private parseAddSub(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseMulDiv();
    while (this.current().type === '+' || this.current().type === '-') {
      const op = this.advance().value as BinaryOp;
      left = { kind: 'binary_expr', op, left, right: this.parseMulDiv(), sourceLocation: start };
    }
    return left;
  }

  private parseMulDiv(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseUnary();
    while (this.current().type === '*' || this.current().type === '/' || this.current().type === '%') {
      const op = this.advance().value as BinaryOp;
      left = { kind: 'binary_expr', op, left, right: this.parseUnary(), sourceLocation: start };
    }
    return left;
  }

  private parseUnary(): Expression {
    // N-491: a unary node is located at its operator, as `.runar.ts` locates it.
    const at = this.loc();
    const t = this.current().type;
    if (t === '!') {
      this.advance();
      return { kind: 'unary_expr', op: '!', operand: this.nest.nested(this.loc(), () => this.parseUnary()), sourceLocation: at };
    }
    if (t === '-') {
      this.advance();
      // F-026 / JLS 3.10.1: `2147483648` and `9223372036854775808L` are
      // legal only as the direct operand of this minus.
      const next = this.current();
      if (next.type === 'number' && next.negOnly) next.negOnly = false;
      return { kind: 'unary_expr', op: '-', operand: this.nest.nested(this.loc(), () => this.parseUnary()), sourceLocation: at };
    }
    if (t === '+') {
      // unary plus: just the operand
      this.advance();
      return this.nest.nested(this.loc(), () => this.parseUnary());
    }
    if (t === '~') {
      this.advance();
      return { kind: 'unary_expr', op: '~', operand: this.nest.nested(this.loc(), () => this.parseUnary()), sourceLocation: at };
    }
    if (t === '++') {
      this.advance();
      return { kind: 'increment_expr', operand: this.nest.nested(this.loc(), () => this.parseUnary()), prefix: true };
    }
    if (t === '--') {
      this.advance();
      return { kind: 'decrement_expr', operand: this.nest.nested(this.loc(), () => this.parseUnary()), prefix: true };
    }
    return this.parsePostfix();
  }

  private parsePostfix(): Expression {
    // F-0363 (round 3): true while the expression so far is written with
    // identifiers and dots alone (no parentheses, call or index anywhere).
    // The `fromHex` literal fold is decided on this, with the parsed receiver.
    let nameChain = this.current().type === 'ident';
    let expr = this.parsePrimary();
    while (true) {
      const t = this.current().type;
      if (t === '(') {
        // function/method call
        this.advance();
        this.markIntrinsicString(expr, nameChain);
        const args: Expression[] = [];
        while (this.current().type !== ')' && this.current().type !== 'eof') {
          args.push(this.parseExpression());
          if (this.current().type === ',') this.advance();
          else break;
        }
        this.expect(')');
        this.calleeIsNameChain = nameChain;
        nameChain = false;
        expr = this.buildCallExpr(expr, args);
      } else if (t === '.') {
        this.advance();
        const propTok = this.expect('ident');
        const propName = propTok.value;
        if (expr.kind === 'identifier' && expr.name === 'this') {
          expr = { kind: 'property_access', property: propName };
        } else if (expr.kind === 'identifier'
            && (expr.name === 'BigInteger' || expr.name === 'Bigint')) {
          // BigInteger.{ZERO,ONE,TWO,TEN} or Bigint.{ZERO,ONE,TWO,TEN}
          // → BigIntLiteral. The Bigint wrapper re-exports the same
          // constants, so both spellings are accepted (matches
          // JavaParser.convertExpression).
          const folded = foldBigIntegerConstant(propName);
          if (folded) {
            expr = folded;
          } else {
            expr = { kind: 'member_expr', object: expr, property: propName };
          }
        } else {
          expr = { kind: 'member_expr', object: expr, property: propName };
        }
      } else if (t === '[') {
        nameChain = false;
        this.advance();
        const index = this.parseExpression();
        this.expect(']');
        expr = { kind: 'index_access', object: expr, index };
      } else if (t === '++') {
        nameChain = false;
        this.advance();
        expr = { kind: 'increment_expr', operand: expr, prefix: false };
      } else if (t === '--') {
        nameChain = false;
        this.advance();
        expr = { kind: 'decrement_expr', operand: expr, prefix: false };
      } else {
        break;
      }
    }
    return expr;
  }

  /**
   * F-0426: note the string at the current token as hex when the call of
   * `callee` consumes it: the first argument of a bare `asm(`, or the only
   * argument of `X.fromHex(`, which `buildCallExpr` folds or refuses. Decided on
   * the parsed callee: `this.asm` and `(this).fromHex` are the contract's own
   * methods.
   */
  private markIntrinsicString(callee: Expression, nameChain: boolean): void {
    const isAsm = callee.kind === 'identifier' && callee.name === 'asm' && nameChain;
    const isFromHex = callee.kind === 'member_expr' && callee.property === 'fromHex';
    const next = this.lookahead(1).type;
    this.hexStringPos = (next === ')' && (isAsm || isFromHex)) || (next === ',' && isAsm) ? this.pos : -1;
  }

  /**
   * Build a call expression, special-casing the "call as literal" forms and
   * the Bigint wrapper identity transforms:
   *   `X.fromHex("deadbeef")`       → ByteStringLiteral("deadbeef")
   *   `BigInteger.valueOf(7)`       → BigIntLiteral(7n)  (literal arg)
   *   `Bigint.of(7)`                → BigIntLiteral(7n)  (literal arg)
   *   `Bigint.of(<expr>)`           → <expr>             (identity wrap)
   *   `BigInteger.valueOf(<expr>)`  → <expr>             (identity wrap)
   *   `<expr>.value()`              → <expr>             (identity unwrap)
   *   `a.plus(b)`                   → BinaryExpr(+, a, b)  (Bigint arithmetic)
   *   `a.neg()`                     → UnaryExpr(-, a)
   *   `a.abs()`                     → CallExpr(abs, a)     (builtin)
   *   `assertThat(c)`               → CallExpr(assert, c)  (builtin alias)
   */
  private buildCallExpr(callee: Expression, args: Expression[]): Expression {
    // X.fromHex("deadbeef") → ByteStringLiteral
    if (callee.kind === 'member_expr'
        && callee.property === 'fromHex'
        && args.length === 1
        && args[0]!.kind === 'bytestring_literal') {
      // F-0363: only a Rúnar byte-string type may be the receiver; the fold
      // used to erase any receiver (`pk.fromHex`, `Foo.fromHex`). Round 3: the
      // receiver must also be written with identifiers and dots alone, so a
      // parenthesis anywhere in it (`(runar.lang.types).ByteString`) is not
      // dropped.
      if (!this.calleeIsNameChain || !isByteStringFactoryReceiver(callee.object)) {
        this.errors.push(makeDiagnostic(JAVA_FROM_HEX_RECEIVER, 'error', args[0]!.sourceLocation));
        return { kind: 'call_expr', callee, args };
      }
      // Already mapped below: we treat string literals as bytestring_literal
      // when they appear as the sole argument to fromHex. See parsePrimary
      // below — string literals produce a bytestring_literal whose value is
      // the raw string content.
      return args[0]!;
    }
    // BigInteger.valueOf(<int literal>) / Bigint.of(<int literal>) → BigIntLiteral.
    // Both the bare `BigInteger.valueOf` and the fully-qualified
    // `java.math.BigInteger.valueOf` spellings are accepted.
    if (callee.kind === 'member_expr'
        && args.length === 1
        && args[0]!.kind === 'bigint_literal'
        && (isBigIntegerValueOfCallee(callee) || isBigintOfCallee(callee))) {
      return args[0]!;
    }
    // Bigint.of(<arbitrary expression>) / BigInteger.valueOf(<arbitrary expression>)
    // — identity at the Rúnar AST level. Bigint and BigInteger collapse to the
    // same BIGINT primitive, so the wrap is a no-op: lower to the inner
    // expression. Mirrors JavaParser.java's `Bigint.of`/`BigInteger.valueOf`
    // identity branch. Both bare and `java.math.BigInteger.valueOf` are
    // accepted.
    if (callee.kind === 'member_expr'
        && args.length === 1
        && (isBigIntegerValueOfCallee(callee) || isBigintOfCallee(callee))) {
      return args[0]!;
    }
    // <expr>.value() — unwrapping a Bigint back to its underlying BigInteger.
    // Symmetric no-op to Bigint.of(...) above.
    if (callee.kind === 'member_expr'
        && callee.property === 'value'
        && args.length === 0) {
      return callee.object;
    }
    // <expr>.toByteString() — Java-side coercion of Point / Bigint / Sig /
    // PubKey wrappers to their raw byte form. Rúnar Point is structurally a
    // ByteString so the TS canonical sources pass Points directly to
    // builtins like `cat`. Lower to a no-op (drop the call, keep the
    // receiver) so the Java IR matches the canonical IR byte-for-byte.
    if (callee.kind === 'member_expr'
        && callee.property === 'toByteString'
        && args.length === 0) {
      return callee.object;
    }
    // Bigint-wrapper arithmetic methods: `a.plus(b)` → BinaryExpr(+, a, b),
    // `a.neg()` → UnaryExpr(-, a), `a.abs()` → CallExpr(abs, a). Matched by
    // method name + arity; receiver type is not consulted (typechecker
    // catches misuse). Mirrors JavaParser.tryLowerBigintMethod. The same
    // table also accepts the JDK `BigInteger` spellings (`add`, `subtract`,
    // `multiply`, `divide`, `shiftLeft`, `shiftRight`).
    if (callee.kind === 'member_expr') {
      const binOp = BIGINT_BINARY_METHODS.get(callee.property);
      if (binOp !== undefined && args.length === 1) {
        return { kind: 'binary_expr', op: binOp, left: callee.object, right: args[0]! };
      }
      if ((callee.property === 'neg' || callee.property === 'negate') && args.length === 0) {
        return { kind: 'unary_expr', op: '-', operand: callee.object };
      }
      // `a.not()` → UnaryExpr(~, a). Mirrors java.math.BigInteger#not(); the
      // Bigint wrapper exposes the same method so Rúnar Java sources can use
      // it natively.
      if (callee.property === 'not' && args.length === 0) {
        return { kind: 'unary_expr', op: '~', operand: callee.object };
      }
      if (callee.property === 'abs' && args.length === 0) {
        return {
          kind: 'call_expr',
          callee: { kind: 'identifier', name: 'abs' },
          args: [callee.object],
        };
      }
      // <expr>.equals(<expr>) — Java's value-equality method. Lower to the
      // canonical BinaryExpr(===, a, b). Receiver type is not consulted; the
      // typechecker rejects misuse (e.g. equality on incompatible types).
      if (callee.property === 'equals' && args.length === 1) {
        return { kind: 'binary_expr', op: '===', left: callee.object, right: args[0]! };
      }
    }
    // Static-imported `assertThat(cond)` is registered as a builtin alias
    // for `assert` in the canonical Java BuiltinRegistry. Peer typecheckers
    // only know `assert`, so rewrite the callee here.
    if (callee.kind === 'identifier' && callee.name === 'assertThat') {
      return { kind: 'call_expr', callee: { kind: 'identifier', name: 'assert' }, args };
    }
    // Also accept `valueOf` on a PropertyAccessExpr (e.g., writing
    // `this.BigInteger.valueOf(...)`) — won't occur in practice, so no-op.
    return { kind: 'call_expr', callee, args };
  }

  private parsePrimary(): Expression {
    const t = this.current();

    switch (t.type) {
      case 'number':
        if (t.negOnly) this.errorAt(t, invalidIntegerLiteral('java', t.raw ?? t.value));
        this.advance();
        return { kind: 'bigint_literal', value: BigInt(t.value) };
      case 'true':
        this.advance();
        return { kind: 'bool_literal', value: true };
      case 'false':
        this.advance();
        return { kind: 'bool_literal', value: false };
      case 'null':
        this.errorAt(t, 'null literals are unsupported in Rúnar Java contracts');
        this.advance();
        return { kind: 'bigint_literal', value: 0n };
      case 'string':
        // A string literal is the argument of X.fromHex("...") or the body of
        // asm("...", ...); the buildCallExpr helper above unwraps fromHex.
        // F-0426: anywhere else it is refused. Java reads it as text, and
        // `b.equals("0000")` used to compile as a comparison with two bytes.
        if (this.pos !== this.hexStringPos) {
          this.errorAt(t, JAVA_BARE_STRING);
        }
        this.advance();
        return { kind: 'bytestring_literal', value: t.value, sourceLocation: { file: this.file, line: t.line, column: t.column } };
      case 'this':
        this.advance();
        return { kind: 'identifier', name: 'this' };
      case 'super':
        this.advance();
        return { kind: 'identifier', name: 'super' };
      case '(': {
        this.advance();
        const expr = this.parseExpression();
        this.expect(')');
        return expr;
      }
      case 'new':
        return this.parseNewExpression();
      case 'ident': {
        this.advance();
        return { kind: 'identifier', name: t.value, sourceLocation: { file: this.file, line: t.line, column: t.column } };
      }
      default:
        this.errorAt(t, `unexpected token '${t.value || t.type}' in expression`);
        this.advance();
        return { kind: 'bigint_literal', value: 0n };
    }
  }

  private parseNewExpression(): Expression {
    this.expect('new');
    // Only `new T[]{...}` (array literals) and `new BigInteger("decimal")`
    // (oversize-bigint literal escape hatch) are supported.
    const typeTok = this.current();
    if (typeTok.type !== 'ident' && typeTok.type !== 'boolean') {
      this.errorAt(typeTok, `expected type after 'new'`);
      return { kind: 'array_literal', elements: [] };
    }
    // Consume type name (possibly qualified) plus optional generic args.
    const baseType = typeTok.value;
    this.advance();
    let finalType = baseType;
    while (this.current().type === '.' && this.lookahead(1).type === 'ident') {
      this.advance();
      finalType = this.advance().value;
    }
    if (this.current().type === '<') {
      // F-0362 (round 2): `new T<...>` is generic array creation (javac
      // refuses it); the arguments used to be skipped, so the verdict
      // depended on whether `>>` was spelled adjacent or spaced.
      this.errorAt(this.current(), JAVA_GENERIC_NEW);
      this.skipBalanced('<', '>');
    }

    if (this.current().type === '[' && this.lookahead(1).type === ']') {
      this.advance(); this.advance();
      this.expect('{');
      const elements: Expression[] = [];
      while (this.current().type !== '}' && this.current().type !== 'eof') {
        elements.push(this.parseExpression());
        if (this.current().type === ',') this.advance();
        else break;
      }
      this.expect('}');
      return { kind: 'array_literal', elements };
    }

    // `new BigInteger("decimal")` / `new BigInteger("hex", 16)` — escape hatch
    // for bigint constants whose magnitude exceeds Long.MAX_VALUE (a Java
    // decimal literal of that magnitude is not a valid `long`, so Rúnar Java
    // sources cannot express the secp256k1 group order any other way and
    // still compile under `javac`). The TS-side `Bigint.of(...)` /
    // `BigInteger.valueOf(...)` paths only handle small literals because
    // they delegate to a (long) factory. This branch parses the radix-aware
    // string-arg ctor and folds it into a `bigint_literal` at parse time.
    if (finalType === 'BigInteger' && this.current().type === '(') {
      this.advance(); // '('
      const arg0Tok = this.current();
      if (arg0Tok.type === 'string') {
        this.advance();
        let radix = 10;
        if (this.current().type === ',') {
          this.advance();
          // F-0757: the radix is an integer literal from 2 to 36
          // (java.math.BigInteger's Character.MIN_RADIX..MAX_RADIX). A radix
          // past 36 used to fold with a digit alphabet Java does not have, and
          // a bare comma kept radix 10.
          const radixTok = this.current();
          const r = radixTok.type === 'number' ? Number(radixTok.value) : NaN;
          if (!Number.isInteger(r) || r < 2 || r > 36) {
            this.errorAt(radixTok, `cannot parse 'new BigInteger("${arg0Tok.value}", ${radixTok.value || radixTok.type})': the radix must be an integer literal from 2 to 36`);
            if (radixTok.type === 'number') this.advance();
            this.expect(')');
            return { kind: 'bigint_literal', value: 0n };
          }
          this.advance();
          radix = r;
        }
        // F-0757: the argument list must close here.
        this.expect(')');
        try {
          // F-0458: one optional sign, then ASCII digits of the radix, as
          // java.math.BigInteger reads the string. BigInt() on its own also
          // takes a 0x/0o/0b prefix, white space and "".
          const m = /^([+-]?)([0-9a-z]+)$/i.exec(arg0Tok.value);
          if (!m) throw new Error('expected an optional sign and digits');
          const digits = m[2]!.toLowerCase();
          for (const ch of digits) {
            if (parseInt(ch, 36) >= radix) throw new Error(`invalid digit '${ch}'`);
          }
          let value: bigint;
          if (radix === 10) {
            value = BigInt(digits);
          } else if (radix === 16) {
            value = BigInt('0x' + digits);
          } else {
            // Fallback: manual radix decode.
            value = 0n;
            const r = BigInt(radix);
            for (const ch of digits) value = value * r + BigInt(parseInt(ch, 36));
          }
          return { kind: 'bigint_literal', value: m[1] === '-' ? -value : value };
        } catch (err) {
          this.errorAt(
            arg0Tok,
            `cannot parse 'new BigInteger("${arg0Tok.value}", ${radix})': ${(err as Error).message}`,
          );
          return { kind: 'bigint_literal', value: 0n };
        }
      }
      // Unknown shape — fall through to the generic error path below.
      if (this.current().type === '(') this.skipBalanced('(', ')');
    }

    // `new Foo(...)` — constructor call. Not part of the Rúnar subset.
    this.errorAt(typeTok, '`new` expressions other than array literals (new T[]{...}) and `new BigInteger("...")` literals are unsupported');
    // attempt to consume a balanced '(...)'
    if (this.current().type === '(') this.skipBalanced('(', ')');
    return { kind: 'bigint_literal', value: 0n };
  }
}

// ---------------------------------------------------------------------------
// Lookahead helpers (free functions to keep parser class compact)
// ---------------------------------------------------------------------------

/**
 * Return true if the tokens starting at the parser's current position look
 * like the beginning of a local variable declaration: `Type name = ...` or
 * `Type name;`. We do not fully resolve the type here (that is `parseType`'s
 * job); we only detect the shape from the lookahead.
 *
 * A valid variable-type token is one of:
 *   - 'boolean' / 'void' keyword
 *   - an `ident` (possibly followed by a qualified path `.ident`* and an
 *     optional `<…>` generic argument list)
 *
 * We also need the next non-type token after the type to be `ident`
 * followed by `=` or `;`.
 */
function looksLikeLocalVarDecl(p: JavaParser): boolean {
  // Scan forward on a *copy* of the position index.
  // Using a helper "read" closure isolated from parser state.
  // Access to private fields requires small friend-function helpers.
  return _looksLikeLocalVarDecl(p);
}

// Cast-friend helper: reaches into the parser's private token stream to do
// the lookahead. We intentionally treat this as an internal implementation
// detail co-located in this file.
function _looksLikeLocalVarDecl(p: JavaParser): boolean {
  const self = p as unknown as {
    tokens: Token[];
    pos: number;
    lookahead(n: number): Token;
  };
  let i = self.pos;
  const tok = (n: number): Token => self.tokens[n] ?? self.tokens[self.tokens.length - 1]!;

  // Accept `void` / `boolean` as primitives.
  if (tok(i).type === 'void' || tok(i).type === 'boolean') {
    i++;
  } else if (tok(i).type === 'ident') {
    i++;
    // Qualified name segments
    while (tok(i).type === '.' && tok(i + 1).type === 'ident') {
      i += 2;
    }
    // Generic args: <...>
    if (tok(i).type === '<') {
      let depth = 0;
      while (i < self.tokens.length) {
        if (tok(i).type === '<') { depth++; i++; }
        else if (tok(i).type === '>') { depth--; i++; if (depth === 0) break; }
        else if (tok(i).type === '>>') { depth -= 2; i++; if (depth <= 0) break; }
        else i++;
      }
    }
  } else {
    return false;
  }

  // Now the name
  if (tok(i).type !== 'ident') return false;
  i++;
  // Then = or ;
  return tok(i).type === '=' || tok(i).type === ';';
}

// ---------------------------------------------------------------------------
// Modifier predicates
// ---------------------------------------------------------------------------

function isClassModifier(t: TokenType): boolean {
  return t === 'public' || t === 'private' || t === 'protected'
      || t === 'final' || t === 'abstract' || t === 'static';
}

function isMemberModifier(t: TokenType): boolean {
  return t === 'public' || t === 'private' || t === 'protected'
      || t === 'final' || t === 'static' || t === 'abstract' || t === 'native';
}

// ---------------------------------------------------------------------------
// Bigint-wrapper method-name → canonical BinaryOp table.
// Mirrors JavaParser.BIGINT_BINARY_METHODS; unary `neg`/`abs` are handled
// separately at the call site. Receiver type is not consulted; the typechecker
// rejects misuse (e.g. `someBoolean.plus(other)`).
// ---------------------------------------------------------------------------

const BIGINT_BINARY_METHODS = new Map<string, BinaryOp>([
  // Bigint-wrapper spellings.
  ['plus',  '+'],
  ['minus', '-'],
  ['times', '*'],
  ['div',   '/'],
  ['mod',   '%'],
  ['shl',   '<<'],
  ['shr',   '>>'],
  ['and',   '&'],
  ['or',    '|'],
  ['xor',   '^'],
  ['gt',    '>'],
  ['lt',    '<'],
  ['ge',    '>='],
  ['le',    '<='],
  ['eq',    '==='],
  ['neq',   '!=='],
  // JDK BigInteger spellings.
  ['add',        '+'],
  ['subtract',   '-'],
  ['multiply',   '*'],
  ['divide',     '/'],
  ['shiftLeft',  '<<'],
  ['shiftRight', '>>'],
]);

// ---------------------------------------------------------------------------
// compareTo folding: `a.compareTo(b) <cmp> 0` → `a <cmp> b`.
// Java's BigInteger.compareTo returns -1/0/1, so the comparison-against-zero
// idiom is the standard JDK spelling for ordered comparison on BigInteger.
// We rewrite at parse time so the canonical Rúnar AST sees a single
// BinaryExpr — avoiding a redundant SUB and matching the IR produced by
// `a <cmp> b` in other formats. The fold only triggers when one side is the
// literal 0 and the operator is one of the six comparison ops; any other
// shape leaves compareTo as an unknown call (which the typechecker rejects
// loudly).
// ---------------------------------------------------------------------------

function foldCompareToZero(op: BinaryOp, left: Expression, right: Expression): Expression {
  if (!isComparisonOp(op)) {
    return { kind: 'binary_expr', op, left, right };
  }
  const leftPair = compareToReceiverArg(left);
  if (leftPair && right.kind === 'bigint_literal' && right.value === 0n) {
    return { kind: 'binary_expr', op, left: leftPair[0], right: leftPair[1] };
  }
  const rightPair = compareToReceiverArg(right);
  if (rightPair && left.kind === 'bigint_literal' && left.value === 0n) {
    // 0 <cmp> a.compareTo(b)  ⇔  b <cmp> a
    return { kind: 'binary_expr', op, left: rightPair[1], right: rightPair[0] };
  }
  return { kind: 'binary_expr', op, left, right };
}

function compareToReceiverArg(e: Expression): [Expression, Expression] | null {
  if (e.kind !== 'call_expr') return null;
  if (e.callee.kind !== 'member_expr') return null;
  if (e.callee.property !== 'compareTo') return null;
  if (e.args.length !== 1) return null;
  return [e.callee.object, e.args[0]!];
}

function isComparisonOp(op: BinaryOp): boolean {
  return op === '<' || op === '<=' || op === '>' || op === '>='
      || op === '===' || op === '!==';
}

// ---------------------------------------------------------------------------
// BigInteger / Bigint callee shape recognisers
// ---------------------------------------------------------------------------

/**
 * True if `callee` is a `member_expr` whose property is `valueOf` and whose
 * object is either the bare `BigInteger` identifier or the fully-qualified
 * `java.math.BigInteger` member chain.
 */
function isBigIntegerValueOfCallee(callee: Expression): boolean {
  if (callee.kind !== 'member_expr') return false;
  if (callee.property !== 'valueOf') return false;
  const obj = callee.object;
  if (obj.kind === 'identifier' && obj.name === 'BigInteger') return true;
  // java.math.BigInteger
  if (obj.kind === 'member_expr'
      && obj.property === 'BigInteger'
      && obj.object.kind === 'member_expr'
      && obj.object.property === 'math'
      && obj.object.object.kind === 'identifier'
      && obj.object.object.name === 'java') {
    return true;
  }
  return false;
}

/**
 * F-0363: the Rúnar byte-string types that carry a static `fromHex` in the
 * Java surface (runar.lang.types.*).
 */
const JAVA_BYTESTRING_FACTORY_TYPES = new Set([
  'ByteString', 'PubKey', 'Sig', 'Addr', 'Sha256', 'Sha256Digest', 'Ripemd160',
  'Point', 'P256Point', 'P384Point', 'SigHashPreimage', 'RabinSig', 'RabinPubKey', 'OpCodeType',
]);

/** F-0363: `T` or `runar.lang.types.T` with `T` a byte-string type. */
function isByteStringFactoryReceiver(obj: Expression): boolean {
  if (obj.kind === 'identifier') return JAVA_BYTESTRING_FACTORY_TYPES.has(obj.name);
  return obj.kind === 'member_expr'
    && JAVA_BYTESTRING_FACTORY_TYPES.has(obj.property)
    && obj.object.kind === 'member_expr'
    && obj.object.property === 'types'
    && obj.object.object.kind === 'member_expr'
    && obj.object.object.property === 'lang'
    && obj.object.object.object.kind === 'identifier'
    && obj.object.object.object.name === 'runar';
}

/** True if `callee` is `Bigint.of(...)`. */
function isBigintOfCallee(callee: Expression): boolean {
  return callee.kind === 'member_expr'
    && callee.property === 'of'
    && callee.object.kind === 'identifier'
    && callee.object.name === 'Bigint';
}

// ---------------------------------------------------------------------------
// BigInteger constant folding
// ---------------------------------------------------------------------------

function foldBigIntegerConstant(name: string): Expression | null {
  switch (name) {
    case 'ZERO': return { kind: 'bigint_literal', value: 0n };
    case 'ONE':  return { kind: 'bigint_literal', value: 1n };
    case 'TWO':  return { kind: 'bigint_literal', value: 2n };
    case 'TEN':  return { kind: 'bigint_literal', value: 10n };
    default: return null;
  }
}

// ---------------------------------------------------------------------------
// Synthetic constructor (when the contract omits one)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// N-023 (R49): bare property assignment
// ---------------------------------------------------------------------------

/**
 * In Java a bare name inside a method that no local or parameter shadows IS
 * the field, so `count = ...`, `count += ...`, `count++` and `--count` write
 * contract state. Lowering them as a local rebind (the old behaviour) dropped
 * the state write silently, so the bare form is refused; the author writes
 * `this.count = ...`. Shadowing follows Java block scope: parameters, a local
 * from its declaration to the end of its block, a for-loop variable inside
 * the loop. Bare READS are not touched.
 */
function checkBarePropertyAssignments(contract: ContractNode, errors: CompilerDiagnostic[]): void {
  const props = new Set(contract.properties.map(p => p.name));
  if (props.size === 0) return;

  const report = (name: string, loc: SourceLocation | undefined) => {
    errors.push(makeDiagnostic(bareJavaPropertyAssignmentMessage(name), 'error', loc));
  };
  // F-1388: `count[0] = ...` writes through its root, so follow the index chain.
  const checkTarget = (target: Expression, scope: Set<string>[], loc: SourceLocation | undefined): void => {
    let e = target;
    while (e.kind === 'index_access') e = e.object;
    if (e.kind !== 'identifier') return;
    const name = e.name;
    if (props.has(name) && !scope.some(s => s.has(name))) report(name, loc);
  };

  const walkExpr = (e: Expression, scope: Set<string>[], loc: SourceLocation | undefined): void => {
    switch (e.kind) {
      case 'increment_expr':
      case 'decrement_expr':
        checkTarget(e.operand, scope, e.sourceLocation ?? loc);
        walkExpr(e.operand, scope, loc);
        return;
      case 'binary_expr': walkExpr(e.left, scope, loc); walkExpr(e.right, scope, loc); return;
      case 'unary_expr': walkExpr(e.operand, scope, loc); return;
      case 'call_expr': walkExpr(e.callee, scope, loc); e.args.forEach(a => walkExpr(a, scope, loc)); return;
      case 'member_expr': walkExpr(e.object, scope, loc); return;
      case 'ternary_expr':
        walkExpr(e.condition, scope, loc); walkExpr(e.consequent, scope, loc); walkExpr(e.alternate, scope, loc);
        return;
      case 'index_access': walkExpr(e.object, scope, loc); walkExpr(e.index, scope, loc); return;
      case 'array_literal': e.elements.forEach(x => walkExpr(x, scope, loc)); return;
      default: return;
    }
  };

  const walkStmt = (s: Statement, scope: Set<string>[]): void => {
    const loc = s.sourceLocation;
    switch (s.kind) {
      case 'variable_decl':
        if (s.init) walkExpr(s.init, scope, loc);
        scope[scope.length - 1]!.add(s.name);
        return;
      case 'assignment':
        checkTarget(s.target, scope, loc);
        walkExpr(s.target, scope, loc);
        walkExpr(s.value, scope, loc);
        return;
      case 'if_statement':
        walkExpr(s.condition, scope, loc);
        walkBlock(s.then, scope);
        if (s.else) walkBlock(s.else, scope);
        return;
      case 'for_statement': {
        const loopScope = [...scope, new Set<string>()];
        walkStmt(s.init, loopScope);
        walkExpr(s.condition, loopScope, loc);
        walkStmt(s.update, loopScope);
        walkBlock(s.body, loopScope);
        return;
      }
      case 'return_statement':
        if (s.value) walkExpr(s.value, scope, loc);
        return;
      case 'expression_statement':
        walkExpr(s.expression, scope, loc);
        return;
    }
  };

  const walkBlock = (body: Statement[], outer: Set<string>[]): void => {
    const scope = [...outer, new Set<string>()];
    for (const s of body) walkStmt(s, scope);
  };

  for (const m of [contract.constructor, ...contract.methods]) {
    walkBlock(m.body, [new Set(m.params.map(p => p.name))]);
  }
}

function syntheticConstructor(properties: PropertyNode[], file: string): MethodNode {
  const loc: SourceLocation = { file, line: 1, column: 0 };
  const params: ParamNode[] = [];
  const body: Statement[] = [];

  const uninit = properties.filter(p => !p.initializer);
  for (const p of uninit) {
    params.push({ kind: 'param', name: p.name, type: p.type });
  }
  body.push({
    kind: 'expression_statement',
    expression: {
      kind: 'call_expr',
      callee: { kind: 'identifier', name: 'super' },
      args: uninit.map(p => ({ kind: 'identifier' as const, name: p.name })),
    },
    sourceLocation: loc,
  });
  for (const p of uninit) {
    body.push({
      kind: 'assignment',
      target: { kind: 'property_access', property: p.name },
      value: { kind: 'identifier', name: p.name },
      sourceLocation: loc,
    });
  }

  return {
    kind: 'method',
    name: 'constructor',
    params,
    body,
    visibility: 'public',
    sourceLocation: loc,
  };
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * javac turns `\uXXXX` into its character before it looks for comments, strings
 * or tokens, and no hand-written `.runar.java` lexer does. An escaped line feed
 * after `//` was code in the Java tier and a comment in the other six. Every tier
 * refuses such an escape anywhere in the source, on the raw text. A backslash
 * starts one only if an even number of backslashes stands directly before it.
 * Line is 1 + the number of `\n` before it; column is 1 + the UTF-8 bytes between
 * the last `\n` and it.
 */
function unicodeEscapeError(source: string, file: string): CompilerDiagnostic | null {
  for (let i = source.indexOf('\\'); i >= 0; i = source.indexOf('\\', i + 1)) {
    if (source[i + 1] === '\\') { i++; continue; }
    if (source[i + 1] !== 'u') continue;
    const before = source.slice(0, i);
    const line = before.split('\n').length;
    const column = Buffer.byteLength(before.slice(before.lastIndexOf('\n') + 1), 'utf8');
    return makeDiagnostic(
      `unicode escape (\\u) at line ${line}, column ${column + 1} is not allowed in a .runar.java source file; write the character itself`,
      'error',
      { file, line, column },
    );
  }
  return null;
}

export function parseJavaSource(source: string, fileName?: string): ParseResult {
  // R-146: this function is exported from the package index, so the
  // dispatcher's size guard has to be here too — see ./source-limits.ts.
  assertSourceWithinLimits(source, 'parseJavaSource');
  const file = fileName ?? 'contract.runar.java';
  // X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
  const loneCr = loneCarriageReturnResult(source, file);
  if (loneCr) return loneCr;
  const escape = unicodeEscapeError(source, file);
  if (escape) return { contract: null, errors: [escape] };
  const errors: CompilerDiagnostic[] = [];
  const tokens = tokenize(source, file, errors);
  const parser = new JavaParser(tokens, file, errors);
  return withNestingLimit(file, () => parser.parse());
}
