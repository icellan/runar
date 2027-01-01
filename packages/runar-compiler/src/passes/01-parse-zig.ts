/**
 * Zig contract parser for Rúnar contracts.
 *
 * Parses `.runar.zig` files into the standard Rúnar AST using a hand-written
 * tokenizer and recursive descent parser. The supported contract shape follows
 * the Zig examples in this repository:
 *   - `const runar = @import("runar");`
 *   - `pub const Name = struct { ... };`
 *   - `pub const Contract = runar.SmartContract;`
 *   - `pub const Contract = runar.StatefulSmartContract;`
 *   - Zig struct fields and `pub fn init(...)`
 *   - `pub fn method(self, ...)` and private `fn helper(self, ...)`
 *   - `runar.foo(...)` builtin calls lowered to bare builtin identifiers
 */

import type {
  ContractNode,
  PropertyNode,
  MethodNode,
  ParamNode,
  TypeNode,
  PrimitiveTypeName,
  Statement,
  ForStatement,
  Expression,
  SourceLocation,
  BinaryOp,
} from '../ir/index.js';
import type { ParseResult } from './01-parse.js';
import { ParserCore } from './parser-core.js';
import type { Token } from './parser-core.js';
import type { CompilerDiagnostic } from '../errors.js';
import { checkReturnType, declaredReturnType, hostPrecedenceMessage, makeDiagnostic, staticMethodMessage, unexpectedStructBodyTokenMessage, OUTSIDE_CONTRACT, UNTERMINATED_STRING_LITERAL, ZIG_BLOCK_COMMENT, ZIG_LIST_COMMA, ZIG_MISSING_CONTRACT_MARKER, ZIG_STRUCT_INIT_DOT, unsignedTypeMessage } from '../errors.js';
import { assertSourceWithinLimits, loneCarriageReturnResult, withNestingLimit } from './source-limits.js';
import { invalidIntegerLiteral, isNumberContinue, parseIntLiteral, scanNumberEnd } from './int-literal.js';
import { lostDirectiveMessage, resolveNativeSighash } from './sighash-directive.js';

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

type TokenType =
  | 'pub' | 'const' | 'var' | 'fn' | 'struct'
  | 'if' | 'else' | 'for' | 'while' | 'return'
  | 'true' | 'false' | 'void'
  | 'ident' | 'number' | 'string'
  | '(' | ')' | '{' | '}' | '[' | ']'
  | ';' | ',' | '.' | ':' | '@'
  | '+' | '-' | '*' | '/' | '%'
  | '==' | '!=' | '<' | '<=' | '>' | '>=' | '&&' | '||'
  | '<<' | '>>'
  | '&' | '|' | '^' | '~' | '!'
  | '=' | '+=' | '-=' | '*=' | '/=' | '%='
  | 'eof';

interface ZigToken extends Token {
  type: string;
  value: string;
  line: number;
  column: number;
}

const KEYWORDS = new Map<string, TokenType>([
  ['pub', 'pub'],
  ['const', 'const'],
  ['var', 'var'],
  ['fn', 'fn'],
  ['struct', 'struct'],
  ['if', 'if'],
  ['else', 'else'],
  ['for', 'for'],
  ['while', 'while'],
  ['return', 'return'],
  ['true', 'true'],
  ['false', 'false'],
  ['void', 'void'],
  ['and', '&&'],
  ['or', '||'],
]);

function tokenize(source: string, file: string, errors: CompilerDiagnostic[]): ZigToken[] {
  const tokens: ZigToken[] = [];
  let pos = 0;
  let line = 1;
  let column = 0;

  function advance(): string {
    const ch = source[pos++]!;
    if (ch === '\n') {
      line++;
      column = 0;
    } else {
      column++;
    }
    return ch;
  }

  function peek(): string {
    return source[pos] || '';
  }

  function peekN(n: number): string {
    return source[pos + n] || '';
  }

  function add(type: TokenType, value: string, tokenLine: number, tokenColumn: number): void {
    tokens.push({ type, value, line: tokenLine, column: tokenColumn });
  }

  while (pos < source.length) {
    const ch = peek();
    const tokenLine = line;
    const tokenColumn = column;

    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      advance();
      continue;
    }

    if (ch === '/' && peekN(1) === '/') {
      while (pos < source.length && peek() !== '\n') advance();
      continue;
    }

    if (ch === '/' && peekN(1) === '*') {
      errors.push(makeDiagnostic(ZIG_BLOCK_COMMENT, 'error', { file, line: tokenLine, column: tokenColumn }));
      advance();
      advance();
      while (pos < source.length - 1) {
        if (peek() === '*' && peekN(1) === '/') {
          advance();
          advance();
          break;
        }
        advance();
      }
      continue;
    }

    if (ch === '=' && peekN(1) === '=') { advance(); advance(); add('==', '==', tokenLine, tokenColumn); continue; }
    if (ch === '!' && peekN(1) === '=') { advance(); advance(); add('!=', '!=', tokenLine, tokenColumn); continue; }
    if (ch === '<' && peekN(1) === '=') { advance(); advance(); add('<=', '<=', tokenLine, tokenColumn); continue; }
    if (ch === '>' && peekN(1) === '=') { advance(); advance(); add('>=', '>=', tokenLine, tokenColumn); continue; }
    if (ch === '<' && peekN(1) === '<') { advance(); advance(); add('<<', '<<', tokenLine, tokenColumn); continue; }
    if (ch === '>' && peekN(1) === '>') { advance(); advance(); add('>>', '>>', tokenLine, tokenColumn); continue; }
    if (ch === '&' && peekN(1) === '&') { advance(); advance(); add('&&', '&&', tokenLine, tokenColumn); continue; }
    if (ch === '|' && peekN(1) === '|') { advance(); advance(); add('||', '||', tokenLine, tokenColumn); continue; }
    if (ch === '+' && peekN(1) === '=') { advance(); advance(); add('+=', '+=', tokenLine, tokenColumn); continue; }
    if (ch === '-' && peekN(1) === '=') { advance(); advance(); add('-=', '-=', tokenLine, tokenColumn); continue; }
    if (ch === '*' && peekN(1) === '=') { advance(); advance(); add('*=', '*=', tokenLine, tokenColumn); continue; }
    if (ch === '/' && peekN(1) === '=') { advance(); advance(); add('/=', '/=', tokenLine, tokenColumn); continue; }
    if (ch === '%' && peekN(1) === '=') { advance(); advance(); add('%=', '%=', tokenLine, tokenColumn); continue; }

    const singles = '(){}[];,.:@+-*/%<>=&|^~!';
    if (singles.includes(ch)) {
      advance();
      add(ch as TokenType, ch, tokenLine, tokenColumn);
      continue;
    }

    if (ch === '"') {
      let value = '';
      advance();
      // F-011: a Zig string literal cannot span lines; one that reaches a
      // line break (escaped or not) or end of file is unterminated.
      while (pos < source.length && peek() !== '"' && peek() !== '\n') {
        if (peek() === '\\') {
          value += advance(); // F-0426: an escape keeps its backslash (never read as a hex digit)
          if (peek() === '\n' || peek() === '') break;
          value += advance();
        } else {
          value += advance();
        }
      }
      if (peek() === '"') advance();
      else errors.push(makeDiagnostic(UNTERMINATED_STRING_LITERAL, 'error', { file, line: tokenLine, column: tokenColumn }));
      add('string', value, tokenLine, tokenColumn);
      continue;
    }

    // Number (F-026): the whole glued [0-9A-Za-z_] run is one Zig integer
    // literal. Stopping at the first non-digit read `0b1010` as `0` + `b1010`.
    if (/[0-9]/.test(ch)) {
      const text = source.slice(pos, scanNumberEnd(source, pos));
      while (pos < source.length && isNumberContinue(peek())) advance();
      const lit = parseIntLiteral('zig', text);
      if (!lit) errors.push(makeDiagnostic(invalidIntegerLiteral('zig', text), 'error', { file, line: tokenLine, column: tokenColumn }));
      add('number', lit ? lit.value.toString() : '0', tokenLine, tokenColumn);
      continue;
    }

    if (/[A-Za-z_]/.test(ch)) {
      let value = '';
      while (pos < source.length && /[A-Za-z0-9_]/.test(peek())) {
        value += advance();
      }
      add(KEYWORDS.get(value) || 'ident', value, tokenLine, tokenColumn);
      continue;
    }

    // Unrecognized character — reject it rather than dropping it silently.
    errors.push(makeDiagnostic(
      `Unexpected character '${ch}'`,
      'error',
      { file, line: tokenLine, column: tokenColumn },
    ));
    advance();
  }

  tokens.push({ type: 'eof', value: '', line, column });
  return tokens;
}

// ---------------------------------------------------------------------------
// Type mapping
// ---------------------------------------------------------------------------

const ZIG_TYPE_MAP: Record<string, string> = {
  i8: 'bigint',
  i16: 'bigint',
  i32: 'bigint',
  i64: 'bigint',
  i128: 'bigint',
  isize: 'bigint',
  comptime_int: 'bigint',
  bool: 'boolean',
  void: 'void',
  Bigint: 'bigint',
  BigintBig: 'bigint',
  ByteString: 'ByteString',
  PubKey: 'PubKey',
  Sig: 'Sig',
  Sha256: 'Sha256',
  Sha256Digest: 'Sha256',
  Ripemd160: 'Ripemd160',
  Addr: 'Addr',
  SigHashPreimage: 'SigHashPreimage',
  RabinSig: 'RabinSig',
  RabinPubKey: 'RabinPubKey',
  Point: 'Point',
  P256Point: 'P256Point',
  P384Point: 'P384Point',
};

const PRIMITIVE_TYPES = new Set<PrimitiveTypeName>([
  'bigint',
  'boolean',
  'ByteString',
  'PubKey',
  'Sig',
  'Sha256',
  'Ripemd160',
  'Addr',
  'SigHashPreimage',
  'RabinSig',
  'RabinPubKey',
  'Point',
  'P256Point',
  'P384Point',
  'void',
]);

/**
 * N-009: the `while (cond) : (upd) { ... }` desugaring's merge placeholder.
 * `parseWhileStatement` always synthesizes this name as the for-statement's
 * init; `parseBlockStatements` replaces it with the real preceding
 * declaration when one matches the update target. A LEADING SPACE makes the
 * name unspellable in `.runar.zig` source (no surface's identifier lexer
 * produces a token containing whitespace), so a developer local can never
 * collide with it — if it were a plain identifier, a local literally named
 * `__while_no_init` that is NOT adjacent to its `while` would alias the
 * placeholder by string equality, and `04-anf-lower.ts`'s condition-iterator
 * check (`condition.left.name !== stmt.init.name`) would then compare equal
 * and silently unroll from this placeholder's start of 0 instead of the
 * developer's real start.
 */
const WHILE_NO_INIT_PLACEHOLDER = ' __while_no_init';

/** Map Zig-style builtin names to canonical Rúnar camelCase names. */
/** N-448 — every tier's .runar.zig parser emits this verbatim. */
export function zigBareStringLiteralMessage(lit: string): string {
  return `bare string literal "${lit}" is ambiguous in .runar.zig source: natively it is ASCII text but the compiler reads it as hex — ` +
    `write runar.hexToBytes("${lit}") for hex bytes`;
}

const ZIG_BUILTIN_MAP: Record<string, string> = {
  verifyECDSAP256: 'verifyECDSA_P256',
  verifyECDSAP384: 'verifyECDSA_P384',
};

function mapZigType(name: string): string {
  return ZIG_TYPE_MAP[name] || name;
}

function makePrimitiveOrCustom(name: string): TypeNode {
  if (PRIMITIVE_TYPES.has(name as PrimitiveTypeName)) {
    return { kind: 'primitive_type', name: name as PrimitiveTypeName };
  }
  return { kind: 'custom_type', name };
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

interface ParsedType {
  type: TypeNode;
  rawName: string;
  readonly?: boolean;
  /** N-093: `runar.EmbedAlways(T)`, the native spelling of `@embedAlways`. */
  embedAlways?: boolean;
}

/** The `ctx.<member>` intrinsics a StatefulContext handle exposes. */
const STATEFUL_CONTEXT_MEMBERS = new Set(['txPreimage', 'getStateScript', 'addOutput', 'addRawOutput', 'addDataOutput']);

const ZIG_MOD_DIVISOR = 'the divisor of @mod must not contain a call or another @mod: assign it to a const first';

class ZigParser extends ParserCore<ZigToken> {
  /** N-448: string tokens whose bare use is legal (hexToBytes / asm bodies). */
  private bareLiteralOk = new WeakSet<ZigToken>();
  /** F-0548: calls and `@mod`s parsed so far; `@mod` copies its divisor, which must hold neither. */
  private callCount = 0;

  private contractName = 'UnnamedContract';
  private parentClass: 'SmartContract' | 'StatefulSmartContract' | 'UnsafeSmartContract' = 'SmartContract';
  private properties: PropertyNode[] = [];
  private methods: MethodNode[] = [];
  private constructorNode: MethodNode | null = null;
  /**
   * N-490: where the constructor statements the source does not write (the
   * implied super() call and property assignments) are anchored: the contract
   * struct's `struct` keyword once it is parsed. 1:0 only before that, on the
   * no-contract error path.
   */
  private ctorLoc: SourceLocation = { file: '', line: 1, column: 0 };
  private selfNames = new Set<string>();
  private statefulContextNames = new Set<string>();

  parse(): ParseResult {
    this.skipRunarImport();

    // F-0424: the import, one contract struct, and nothing else.
    let outside: SourceLocation | null = null;
    while (this.current().type !== 'eof') {
      if (this.current().type === 'pub' &&
          this.tokens[this.pos + 1]?.type === 'const' &&
          this.tokens[this.pos + 3]?.type === '=') {
        const maybeContract = this.tryParseContractDecl();
        if (maybeContract) {
          if (this.current().type !== 'eof') outside ??= this.loc();
          if (outside) this.errors.push(makeDiagnostic(OUTSIDE_CONTRACT, 'error', outside));
          return { contract: maybeContract, errors: this.errors };
        }
      }
      outside ??= this.loc();
      this.advance();
    }

    this.errors.push(makeDiagnostic(
      'Expected Zig contract declaration `pub const Name = struct { ... };`',
      'error',
      { file: this.file, line: 1, column: 0 },
    ));

    return {
      contract: {
        kind: 'contract',
        name: this.contractName,
        parentClass: this.parentClass,
        properties: this.properties,
        constructor: this.createFallbackConstructor(),
        methods: this.methods,
        sourceFile: this.file,
      },
      errors: this.errors,
    };
  }

  private skipRunarImport(): void {
    const start = this.pos;
    if (this.current().type === 'const') {
      this.advance();
      if (this.current().type === 'ident' && this.current().value === 'runar') {
        this.advance();
        if (this.match('=')) {
          if (this.match('@') &&
              this.current().type === 'ident' &&
              this.current().value === 'import') {
            this.advance();
            this.expect('(');
            if (this.current().type === 'string') this.advance();
            this.expect(')');
            if (this.current().type === ';') this.advance();
            return;
          }
        }
      }
    }

    this.pos = start;
    this.errors.push(makeDiagnostic(
      'Expected `const runar = @import("runar");` at the top of the file',
      'error',
      { file: this.file, line: 1, column: 0 },
    ));
  }

  private tryParseContractDecl(): ContractNode | null {
    const start = this.pos;

    this.expect('pub');
    this.expect('const');
    const nameToken = this.expect('ident');
    if (this.current().type !== '=') {
      this.pos = start;
      return null;
    }

    this.expect('=');
    if (this.current().type !== 'struct') {
      this.pos = start;
      return null;
    }

    this.contractName = nameToken.value;
    this.parentClass = 'SmartContract';
    this.properties = [];
    this.methods = [];
    this.constructorNode = null;

    const structToken = this.expect('struct');
    this.ctorLoc = { file: this.file, line: structToken.line, column: structToken.column };
    this.expect('{');
    let sawMarker = false;

    while (this.current().type !== '}' && this.current().type !== 'eof') {
      if (this.current().type === 'pub' &&
          this.tokens[this.pos + 1]?.type === 'const' &&
          this.tokens[this.pos + 2]?.type === 'ident' &&
          this.tokens[this.pos + 2]?.value === 'Contract') {
        this.parseContractMarker();
        sawMarker = true;
        continue;
      }

      if (this.current().type === 'pub' && this.tokens[this.pos + 1]?.type === 'fn') {
        const method = this.parseMethod(true);
        if (method) this.methods.push(method);
        continue;
      }

      if (this.current().type === 'fn') {
        const method = this.parseMethod(false);
        if (method) this.methods.push(method);
        continue;
      }

      if (this.current().type === 'ident') {
        this.properties.push(this.parseField());
        continue;
      }

      // N-410: any other token is refused, never skipped (a skipped stray
      // token is how a line of the struct body vanished without a word).
      const stray = this.advance();
      this.errors.push(makeDiagnostic(
        unexpectedStructBodyTokenMessage(stray.value || stray.type),
        'error',
        { file: this.file, line: stray.line, column: stray.column },
      ));
    }

    this.expect('}');
    if (this.current().type === ';') this.advance();
    if (!sawMarker) this.errors.push(makeDiagnostic(ZIG_MISSING_CONTRACT_MARKER, 'error', this.ctorLoc));

    // The initializer of a property the constructor assigns is no longer
    // stripped here. `04-anf-lower.ts` now applies that rule to EVERY surface
    // (see `constructorAssignedProperties`), keyed on the constructor
    // assignment rather than on a name match, so the Zig surface no longer
    // needs — and must not keep — a private copy that only fired when the
    // struct field and the `init` parameter happened to share a name.
    // `readonly` inference still reads the ORIGINAL initializer, exactly as it
    // did when the strip ran in the same expression.
    this.properties = this.properties.map((property) => ({
      ...property,
      readonly: this.parentClass === 'SmartContract' || this.parentClass === 'UnsafeSmartContract' || property.readonly || (this.parentClass === 'StatefulSmartContract' && !property.readonly && property.initializer === undefined && !this.methodsMutateProperty(property.name)),
    }));

    const methodNames = new Set(this.methods.map(method => method.name));
    this.methods = this.methods.map(method => this.rewriteBareMethodCalls(method, methodNames));
    if (this.constructorNode) {
      this.constructorNode = this.rewriteBareMethodCalls(this.constructorNode, methodNames);
    }

    const contract: ContractNode = {
      kind: 'contract',
      name: this.contractName,
      parentClass: this.parentClass,
      properties: this.properties,
      constructor: this.constructorNode ?? this.createFallbackConstructor(),
      methods: this.methods,
      sourceFile: this.file,
    };

    return contract;
  }

  private parseContractMarker(): void {
    this.expect('pub');
    this.expect('const');
    this.expect('ident');
    this.expect('=');

    if (this.current().type === 'ident' && this.current().value === 'runar') {
      this.advance();
      this.expect('.');
      const parentToken = this.expect('ident');
      const parent = parentToken.value;
      if (parent === 'StatefulSmartContract') {
        this.parentClass = 'StatefulSmartContract';
      } else if (parent === 'UnsafeSmartContract') {
        this.parentClass = 'UnsafeSmartContract';
      } else {
        this.parentClass = 'SmartContract';
        if (parent !== 'SmartContract') {
          // N-014: an unknown base is refused, never folded to SmartContract.
          this.errors.push(makeDiagnostic(
            `unknown parent class: '${parent}', expected SmartContract, StatefulSmartContract, or UnsafeSmartContract`,
            'error',
            { file: this.file, line: parentToken.line, column: parentToken.column },
          ));
        }
      }
    }

    if (this.current().type === ';') this.advance();
  }

  private parseField(): PropertyNode {
    const sourceLocation = this.loc();
    const name = this.expect('ident').value;
    this.expect(':');
    const parsedType = this.parseType();
    let initializer: Expression | undefined;

    if (this.current().type === '=') {
      this.advance();
      initializer = this.parseExpression();
    }

    // N-033: Zig separates fields with `,`; only the last field before `}`
    // may omit it.
    this.expectListSeparator('}');

    return {
      kind: 'property',
      name,
      type: parsedType.type,
      readonly: parsedType.readonly ?? false,
      initializer,
      ...(parsedType.embedAlways ? { embedAlways: true } : {}),
      sourceLocation,
    };
  }

  private parseMethod(isPublic: boolean): MethodNode | null {
    const sourceLocation = this.loc();
    if (isPublic) this.expect('pub');
    this.expect('fn');
    const name = this.expect('ident').value;
    const { params, receiverName, statefulContextNames } = this.parseParamList();

    // Return type. N-093: `runar.Sighash("FLAGS")` in its place is the
    // native spelling of the `@sighash` directive (natively it is `void`).
    const sighashSpecs: Array<string | null> = [];
    let declaredReturn: TypeNode | undefined;
    if (this.current().type === 'ident' && this.current().value === 'runar' &&
        this.tokens[this.pos + 1]?.type === '.' &&
        this.tokens[this.pos + 2]?.type === 'ident' && this.tokens[this.pos + 2]?.value === 'Sighash') {
      this.advance(); this.advance(); this.advance();
      this.expect('(');
      const arg = this.current();
      let count = 0;
      let depth = 0;
      while (this.current().type !== 'eof') {
        const t = this.current().type;
        if (t === ')' && depth === 0) break;
        if (t === '(') depth++;
        if (t === ')') depth--;
        this.advance();
        count++;
      }
      this.expect(')');
      sighashSpecs.push(count === 1 && arg.type === 'string' ? arg.value : null);
    } else if (this.current().type !== '{') {
      // N-331 refuses an unknown name. `init` returns the contract struct
      // itself, which is not a type to check. D12 FE-F4: the declared type is
      // kept on the method for the type checker.
      const returnType = this.parseType();
      if (name !== 'init') {
        checkReturnType(returnType.type, name, sourceLocation, this.errors, isPublic);
        declaredReturn = declaredReturnType(returnType.type);
      }
    }

    const previousSelfNames = this.selfNames;
    const previousStatefulContextNames = this.statefulContextNames;
    this.selfNames = receiverName ? new Set([receiverName]) : new Set();
    this.statefulContextNames = new Set(statefulContextNames);

    // N-050: a `pub fn` without a receiver of the contract type is a
    // namespace (static) function, not a contract method; it used to become
    // an entry point. A private receiver-less `fn` stays a helper (the
    // multi-method golden's `computeThreshold`), like a Go free function (R9).
    if (isPublic && receiverName === null && name !== 'init') {
      this.errors.push(makeDiagnostic(staticMethodMessage(name), 'error', sourceLocation));
    }

    if (name === 'init') {
      // N-093: the constructor is not a spending entry point.
      if (sighashSpecs.length > 0) {
        this.errors.push(makeDiagnostic(lostDirectiveMessage('@sighash'), 'error', sourceLocation));
      }
      if (this.constructorNode) this.errors.push(makeDiagnostic('duplicate constructor', 'error', sourceLocation));
      this.constructorNode = this.parseConstructor(sourceLocation, params);
      this.selfNames = previousSelfNames;
      this.statefulContextNames = previousStatefulContextNames;
      return null;
    }

    const body = this.parseBlockStatements();
    this.selfNames = previousSelfNames;
    this.statefulContextNames = previousStatefulContextNames;

    const sighash = resolveNativeSighash(name, isPublic, sighashSpecs);
    if (sighash && 'error' in sighash) {
      this.errors.push(makeDiagnostic(sighash.error, 'error', sourceLocation));
    }

    return {
      kind: 'method',
      name,
      params,
      body,
      visibility: isPublic ? 'public' : 'private',
      ...(sighash && 'value' in sighash ? { sighashType: sighash.value } : {}),
      ...(declaredReturn !== undefined ? { returnType: declaredReturn } : {}),
      sourceLocation,
    };
  }

  private parseConstructor(sourceLocation: SourceLocation, params: ParamNode[]): MethodNode {
    const body = this.parseConstructorBody(params);
    return {
      kind: 'method',
      name: 'constructor',
      params,
      body,
      visibility: 'public',
      sourceLocation,
    };
  }

  private parseParamList(): {
    params: ParamNode[];
    receiverName: string | null;
    statefulContextNames: Set<string>;
  } {
    this.expect('(');
    const params: ParamNode[] = [];
    let receiverName: string | null = null;
    const statefulContextNames = new Set<string>();
    let index = 0;

    while (this.current().type !== ')' && this.current().type !== 'eof') {
      const paramName = this.expect('ident').value;
      this.expect(':');
      const parsedType = this.parseParamType();
      const isReceiver = index === 0 && parsedType.rawName === this.contractName;

      if (isReceiver) {
        receiverName = paramName;
      } else {
        if (parsedType.rawName === 'StatefulContext') {
          // N-304: the context is a surface artifact the compiler re-injects,
          // not a spending parameter. Dropping it here (as the Go, Rust,
          // Python, Ruby and Java Zig parsers do; the Zig tier keeps it in its
          // AST and elides it in ANF lowering) keeps it out of the artifact
          // ABI, which is built from the AST param list. `ctx.txPreimage` /
          // `ctx.addOutput` are rewritten to `this.*` via
          // statefulContextNames, and N-453: a bare `ctx` passed to
          // `self.method(...)` is dropped from the call (parsePostfixChain).
          statefulContextNames.add(paramName);
        } else {
          params.push({
            kind: 'param',
            name: paramName,
            type: parsedType.type,
          });
        }
      }

      index++;
      // N-033: parameters are separated by `,` (a trailing one is allowed).
      if (!this.expectListSeparator(')')) break;
    }

    this.expect(')');
    return { params, receiverName, statefulContextNames };
  }

  private parseParamType(): ParsedType {
    while (this.current().type === '*' || this.current().type === '&') {
      this.advance();
    }
    if (this.current().type === 'const') this.advance();
    return this.parseType();
  }

  private parseType(): ParsedType {
    if (this.current().type === '[') {
      this.advance();
      const lengthToken = this.expect('number');
      const length = Number.parseInt(lengthToken.value, 10);
      this.expect(']');
      const element = this.nest.nested(this.loc(), () => this.parseType());
      return {
        type: { kind: 'fixed_array_type', element: element.type, length: Number.isFinite(length) ? length : 0 },
        rawName: element.rawName,
      };
    }

    if (this.current().type === 'ident' && this.current().value === 'runar' &&
        this.tokens[this.pos + 1]?.type === '.') {
      this.advance();
      this.expect('.');
      const name = this.expect('ident').value;
      if (name === 'Readonly' && this.current().type === '(') {
        this.expect('(');
        const inner = this.nest.nested(this.loc(), () => this.parseType());
        this.expect(')');
        return { ...inner, readonly: true };
      }
      if (name === 'EmbedAlways' && this.current().type === '(') {
        this.expect('(');
        const inner = this.nest.nested(this.loc(), () => this.parseType());
        this.expect(')');
        return { ...inner, embedAlways: true };
      }
      const mapped = mapZigType(name);
      return { type: makePrimitiveOrCustom(mapped), rawName: name };
    }

    if (this.current().type === 'void') {
      this.advance();
      return { type: { kind: 'primitive_type', name: 'void' }, rawName: 'void' };
    }

    if (this.current().type === 'ident') {
      const loc = this.loc();
      const name = this.advance().value;
      const unsigned = unsignedTypeMessage(name);
      if (unsigned) {
        this.errors.push(makeDiagnostic(unsigned, 'error', loc));
        return { type: { kind: 'primitive_type', name: 'bigint' }, rawName: name };
      }
      const mapped = mapZigType(name);
      return { type: makePrimitiveOrCustom(mapped), rawName: name };
    }

    const fallback = this.advance();
    return { type: { kind: 'custom_type', name: 'unknown' }, rawName: fallback.value || 'unknown' };
  }

  private parseBlockStatements(): Statement[] {
    this.expect('{');
    const body: Statement[] = [];
    while (this.current().type !== '}' && this.current().type !== 'eof') {
      const statement = this.parseStatement();
      if (statement) {
        // Merge `var i = 0; while (i < N) : (i += 1) { ... }` into a single ForStatement
        const lastStmt = body.length > 0 ? body[body.length - 1] : undefined;
        const loopInitName = statement.kind === 'for_statement'
          ? this.getLoopUpdateTargetName(statement)
          : null;
        if (statement.kind === 'for_statement' &&
            (statement as ForStatement).init.name === WHILE_NO_INIT_PLACEHOLDER &&
            lastStmt?.kind === 'variable_decl' &&
            loopInitName === lastStmt.name) {
          body.pop();
          (statement as ForStatement).init = lastStmt as any;
        }
        body.push(statement);
      }
    }
    this.expect('}');
    return body;
  }

  private getLoopUpdateTargetName(stmt: ForStatement): string | null {
    if (stmt.update.kind === 'assignment' && stmt.update.target.kind === 'identifier') {
      return stmt.update.target.name;
    }
    if (stmt.update.kind === 'expression_statement' && stmt.update.expression.kind === 'identifier') {
      return stmt.update.expression.name;
    }
    return null;
  }

  private parseConstructorBody(params: ParamNode[]): Statement[] {
    this.expect('{');
    const body: Statement[] = [this.createSuperCall(params)];
    let foundReturnStruct = false;

    while (this.current().type !== '}' && this.current().type !== 'eof') {
      if (this.current().type === 'return' &&
          this.tokens[this.pos + 1]?.type === '.' &&
          this.tokens[this.pos + 2]?.type === '{') {
        this.advance();
        body.push(...this.parseStructReturnAssignments());
        foundReturnStruct = true;
        if (this.current().type === ';') this.advance();
        continue;
      }

      const statement = this.parseStatement();
      if (statement) body.push(statement);
    }

    this.expect('}');

    if (!foundReturnStruct) {
      for (const property of this.properties) {
        if (params.some(param => param.name === property.name)) {
          body.push(this.createPropertyAssignment(property.name, { kind: 'identifier', name: property.name }));
        }
      }
    }

    return body;
  }

  private parseStructReturnAssignments(): Statement[] {
    const assignments: Statement[] = [];
    this.expect('.');
    this.expect('{');

    while (this.current().type !== '}' && this.current().type !== 'eof') {
      // N-410: Zig requires the leading `.` of a struct-init field.
      if (this.current().type === '.') {
        this.advance();
      } else {
        const t = this.current();
        this.errors.push(makeDiagnostic(ZIG_STRUCT_INIT_DOT, 'error', { file: this.file, line: t.line, column: t.column }));
      }
      const field = this.expect('ident').value;
      this.expect('=');
      const value = this.parseExpression();
      assignments.push(this.createPropertyAssignment(field, value));
      // N-033: struct-init fields are separated by `,` (a trailing one is allowed).
      if (!this.expectListSeparator('}')) break;
    }

    this.expect('}');
    return assignments;
  }

  private parseStatement(): Statement | null {
    return this.nest.nested(this.loc(), () => this.parseStatementInner());
  }

  private parseStatementInner(): Statement | null {
    const sourceLocation = this.loc();

    if (this.current().type === 'return') {
      this.advance();
      let value: Expression | undefined;
      if (this.current().type !== ';') {
        value = this.parseExpression();
      }
      this.expect(';');
      return { kind: 'return_statement', value, sourceLocation };
    }

    if (this.current().type === 'if') {
      return this.parseIfStatement();
    }

    if (this.current().type === 'const' || this.current().type === 'var') {
      return this.parseVariableDecl();
    }

    // N-053: Zig's discard `_ = expr;` drops the VALUE, not the evaluation —
    // a helper called for its asserts must keep them, so lower `expr` as an
    // expression statement. Only a bare name (the unused-binding idiom
    // `_ = self;` / `_ = param;`) is dropped: reading a name has no effect.
    if (this.current().type === 'ident' &&
        this.current().value === '_' &&
        this.tokens[this.pos + 1]?.type === '=') {
      this.advance();
      this.advance();
      const expression = this.parseExpression();
      this.expect(';');
      if (expression.kind === 'identifier') return null;
      return { kind: 'expression_statement', expression, sourceLocation };
    }

    if (this.current().type === 'while') {
      return this.parseWhileStatement();
    }

    if (this.current().type === 'for') {
      this.errors.push(makeDiagnostic(
        `Unsupported Zig 'for' syntax — use 'while' loops instead`,
        'error',
        sourceLocation,
      ));
      this.skipUnsupportedBlock();
      return null;
    }

    const target = this.parseExpression();

    if (this.current().type === '=') {
      this.advance();
      const value = this.parseExpression();
      this.expect(';');
      return { kind: 'assignment', target, value, sourceLocation };
    }

    const compoundOp = this.parseCompoundAssignmentOperator();
    if (compoundOp) {
      const rhs = this.parseExpression();
      this.expect(';');
      return {
        kind: 'assignment',
        target,
        value: { kind: 'binary_expr', op: compoundOp, left: target, right: rhs },
        sourceLocation,
      };
    }

    this.expect(';');
    return { kind: 'expression_statement', expression: target, sourceLocation };
  }

  private parseVariableDecl(): Statement {
    const sourceLocation = this.loc();
    const mutable = this.current().type === 'var';
    this.advance();
    const name = this.expect('ident').value;
    let type: TypeNode | undefined;

    if (this.current().type === ':') {
      this.advance();
      type = this.parseType().type;
    }

    this.expect('=');
    const init = this.parseExpression();
    this.expect(';');

    return {
      kind: 'variable_decl',
      name,
      type,
      mutable,
      init,
      sourceLocation,
    };
  }

  private parseIfStatement(): Statement {
    const sourceLocation = this.loc();
    this.expect('if');
    if (this.current().type === '(') this.advance();
    const condition = this.parseExpression();
    if (this.current().type === ')') this.advance();
    const thenBranch = this.parseBlockStatements();

    let elseBranch: Statement[] | undefined;
    if (this.current().type === 'else') {
      this.advance();
      if (this.current().type === 'if') {
        elseBranch = [this.nest.nested(this.loc(), () => this.parseIfStatement())];
      } else {
        elseBranch = this.parseBlockStatements();
      }
    }

    return {
      kind: 'if_statement',
      condition,
      then: thenBranch,
      else: elseBranch,
      sourceLocation,
    };
  }

  /**
   * Parse Zig while loop: `while (condition) : (continue_expr) { body }`
   *
   * Emits a ForStatement. The init is synthesized as `var _while_dummy: i64 = 0`
   * unless `parseBlockStatements` merges the preceding variable decl (see below).
   * The continue expression becomes the update.
   */
  private parseWhileStatement(): Statement {
    const sourceLocation = this.loc();
    this.expect('while');

    // Condition: while (i < 5)
    if (this.current().type === '(') this.advance();
    const condition = this.parseExpression();
    if (this.current().type === ')') this.advance();

    // Continue expression: : (i += 1)
    let update: Statement;
    if (this.current().type === ':') {
      this.advance();
      if (this.current().type === '(') this.advance();
      const updateTarget = this.parseExpression();
      const compoundOp = this.parseCompoundAssignmentOperator();
      if (compoundOp) {
        const rhs = this.parseExpression();
        update = {
          kind: 'assignment',
          target: updateTarget,
          value: { kind: 'binary_expr', op: compoundOp, left: updateTarget, right: rhs },
          sourceLocation,
        };
      } else {
        update = { kind: 'expression_statement', expression: updateTarget, sourceLocation };
      }
      if (this.current().type === ')') this.advance();
    } else {
      // No continue expression — synthesize a no-op
      update = {
        kind: 'expression_statement',
        expression: { kind: 'bigint_literal', value: 0n },
        sourceLocation,
      };
    }

    const body = this.parseBlockStatements();

    // Emit a for_statement. The init will be patched by parseBlockStatements
    // if the preceding statement was a variable_decl for the loop variable.
    return {
      kind: 'for_statement',
      init: {
        kind: 'variable_decl',
        name: WHILE_NO_INIT_PLACEHOLDER,
        mutable: true,
        init: { kind: 'bigint_literal', value: 0n },
        sourceLocation,
      },
      condition,
      update,
      body,
      sourceLocation,
    } as ForStatement;
  }

  private parseCompoundAssignmentOperator(): BinaryOp | null {
    if (this.current().type === '+=') { this.advance(); return '+'; }
    if (this.current().type === '-=') { this.advance(); return '-'; }
    if (this.current().type === '*=') { this.advance(); return '*'; }
    if (this.current().type === '/=') { this.advance(); return '/'; }
    if (this.current().type === '%=') { this.advance(); return '%'; }
    return null;
  }

  private createSuperCall(params: ParamNode[]): Statement {
    return {
      kind: 'expression_statement',
      expression: {
        kind: 'call_expr',
        callee: { kind: 'identifier', name: 'super' },
        args: params.map(param => ({ kind: 'identifier', name: param.name })),
      },
      sourceLocation: { ...this.ctorLoc, file: this.file },
    };
  }

  private createPropertyAssignment(name: string, value: Expression): Statement {
    return {
      kind: 'assignment',
      target: { kind: 'property_access', property: name },
      value,
      sourceLocation: { ...this.ctorLoc, file: this.file },
    };
  }

  private createFallbackConstructor(): MethodNode {
    const params = this.properties
      .filter(property => property.initializer === undefined)
      .map<ParamNode>(property => ({
        kind: 'param',
        name: property.name,
        type: property.type,
      }));

    return {
      kind: 'method',
      name: 'constructor',
      params,
      body: [
        this.createSuperCall(params),
        ...params.map(param => this.createPropertyAssignment(param.name, { kind: 'identifier', name: param.name })),
      ],
      visibility: 'public',
      sourceLocation: { ...this.ctorLoc, file: this.file },
    };
  }

  private skipUnsupportedBlock(): void {
    while (this.current().type !== '{' && this.current().type !== ';' && this.current().type !== 'eof') {
      this.advance();
    }

    if (this.current().type === ';') {
      this.advance();
      return;
    }

    if (this.current().type !== '{') return;

    let depth = 0;
    while (this.current().type !== 'eof') {
      if (this.current().type === '{') depth++;
      if (this.current().type === '}') {
        depth--;
        this.advance();
        if (depth <= 0) break;
        continue;
      }
      this.advance();
    }
  }

  /**
   * F-0296: Zig gives `&`, `^` and `|` one left-associative level, so an operator
   * that binds tighter here groups differently after one that binds looser.
   */
  protected override checkBitwiseMix(start: number): void {
    const before = this.tokens[start - 1]?.type;
    const op = this.current().type;
    if ((op === '^' && before === '|') || (op === '&' && (before === '|' || before === '^'))) {
      this.errors.push(makeDiagnostic(
        hostPrecedenceMessage('.runar.zig', 'Zig', `a ${before} b ${op} c`), 'error', this.loc()));
    }
  }

  protected parseUnary(): Expression {
    // N-491: a unary node is located at its operator, as `.runar.ts` locates it.
    const at = this.loc();
    if (this.current().type === '!') {
      this.advance();
      return { kind: 'unary_expr', op: '!', operand: this.nest.nested(this.loc(), () => this.parseUnary()), sourceLocation: at };
    }
    if (this.current().type === '-') {
      this.advance();
      return { kind: 'unary_expr', op: '-', operand: this.nest.nested(this.loc(), () => this.parseUnary()), sourceLocation: at };
    }
    if (this.current().type === '~') {
      this.advance();
      return { kind: 'unary_expr', op: '~', operand: this.nest.nested(this.loc(), () => this.parseUnary()), sourceLocation: at };
    }
    // Zig's `&` is the address-of operator used for slice coercion at call
    // sites like `&.{sig1, sig2}` (an anonymous-struct literal coerced to a
    // slice). Slices have no Rúnar IR analogue — the inner array literal IS
    // the IR node — so we simply skip the `&` and parse the operand. Recurse
    // into parsePrimary directly: `&.foo()` is not legal Zig and `&` never
    // pairs with a postfix chain in practice.
    if (this.current().type === '&') {
      this.advance();
      return this.parsePrimary();
    }

    let expr = this.parsePrimary();
    expr = this.parsePostfixChain(expr, this.selfNames);
    return expr;
  }

  protected parsePrimary(): Expression {
    const token = this.current();

    // `&.{ ... }` — Zig slice-literal syntax used to coerce an anonymous
    // tuple to a `[]const T` slice (e.g. `&.{ sig1, sig2 }` for
    // `runar.checkMultiSig`). Treat as an array literal; the leading `&`
    // carries no Rúnar semantics. `&` is otherwise a binary bitwise-and
    // consumed by ParserCore and cannot appear at primary position.
    if (
      token.type === '&' &&
      this.tokens[this.pos + 1]?.type === '.' &&
      this.tokens[this.pos + 2]?.type === '{'
    ) {
      this.advance();
      this.advance();
      this.advance();
      const elements = this.parseListElements('}');
      this.expect('}');
      return { kind: 'array_literal', elements };
    }

    if (token.type === '.' && this.tokens[this.pos + 1]?.type === '{') {
      this.advance();
      this.advance();
      const elements = this.parseListElements('}');
      this.expect('}');
      return { kind: 'array_literal', elements };
    }

    if (token.type === 'number') {
      this.advance();
      return { kind: 'bigint_literal', value: BigInt(token.value) };
    }

    if (token.type === 'string') {
      this.advance();
      // N-448: a bare non-empty literal is REFUSED — natively it is ASCII text
      // while the compiler reads hex. The hex spelling is
      // runar.hexToBytes("..."); the empty string is exempt, and so is the
      // opcode body of runar.asm(...) (see bareLiteralOk).
      if (token.value !== '' && !this.bareLiteralOk.has(token)) {
        this.errors.push(makeDiagnostic(zigBareStringLiteralMessage(token.value), 'error', { file: this.file, line: token.line, column: token.column }));
      }
      return { kind: 'bytestring_literal', value: token.value, sourceLocation: { file: this.file, line: token.line, column: token.column } };
    }

    if (token.type === 'true') {
      this.advance();
      return { kind: 'bool_literal', value: true };
    }

    if (token.type === 'false') {
      this.advance();
      return { kind: 'bool_literal', value: false };
    }

    if (token.type === '(') {
      this.advance();
      const expr = this.parseExpression();
      this.expect(')');
      return expr;
    }

    if (token.type === '[') {
      // `[_]T{...}` — typed array literal with inferred length. The element
      // type is parsed and discarded; Rúnar infers element types from the
      // literal contents. The element list is the same `{...}` form used by
      // `.{...}` anon-struct literals.
      const next = this.tokens[this.pos + 1];
      const after = this.tokens[this.pos + 2];
      if (next?.type === 'ident' && next.value === '_' && after?.type === ']') {
        this.advance(); // '['
        this.advance(); // '_'
        this.advance(); // ']'
        this.parseType(); // discard element type
        this.expect('{');
        const elements = this.parseListElements('}');
        this.expect('}');
        return { kind: 'array_literal', elements };
      }
      this.advance();
      const elements = this.parseListElements(']');
      this.expect(']');
      return { kind: 'array_literal', elements };
    }

    // Zig @builtins: @divTrunc(a, b), @mod(a, b), @intCast(expr), @as(T, expr).
    // F-0548: every other one is refused. @truncate drops high bits and
    // @shlExact / @shrExact trap on lost bits; the script would do neither.
    if (token.type === '@') {
      this.advance();
      const builtinName = this.expect('ident').value;

      if (builtinName === 'divTrunc' || builtinName === 'mod') {
        this.expect('(');
        const left = this.parseExpression();
        this.expect(',');
        const callsBefore = this.callCount;
        const right = this.parseExpression();
        this.expect(')');
        if (builtinName === 'divTrunc') return { kind: 'binary_expr', op: '/', left, right };

        // F-0548: Zig's @mod takes the sign of the divisor, OP_MOD that of the
        // dividend. ((a % b) + b) % b is @mod(a, b) for either sign of b.
        if (this.callCount++ !== callsBefore) {
          this.errors.push(makeDiagnostic(ZIG_MOD_DIVISOR, 'error', { file: this.file, line: token.line, column: token.column }));
          // The divisor is not repeated: refused @mods nested in it would grow the tree exponentially.
          return { kind: 'binary_expr', op: '%', left, right };
        }
        const rem = (l: Expression): Expression => ({ kind: 'binary_expr', op: '%', left: l, right: structuredClone(right) });
        return rem({ kind: 'binary_expr', op: '+', left: rem(left), right });
      }

      // @intCast, @as — parse and return the inner expression
      if (builtinName === 'intCast' || builtinName === 'as') {
        this.expect('(');
        // @as has a type argument first: @as(i64, expr)
        if (builtinName === 'as') {
          this.parseType(); // skip type
          this.expect(',');
        }
        const inner = this.parseExpression();
        this.expect(')');
        return inner;
      }

      // @import — skip (already handled at top-level)
      if (builtinName === 'import') {
        this.expect('(');
        this.parseExpression();
        this.expect(')');
        return { kind: 'identifier', name: '__import' };
      }

      // Unknown @builtin — preserve call shape but reject it explicitly.
      if (this.current().type === '(') {
        this.advance();
        const args: Expression[] = [];
        args.push(this.parseExpression());
        while (this.current().type === ',') {
          this.advance();
          args.push(this.parseExpression());
        }
        this.expect(')');
        this.errors.push(makeDiagnostic(
          `Unsupported Zig builtin '@${builtinName}'`,
          'error',
          { file: this.file, line: token.line, column: token.column },
        ));
        return {
          kind: 'call_expr',
          callee: { kind: 'identifier', name: builtinName },
          args,
        };
      }

      this.errors.push(makeDiagnostic(
        `Unsupported Zig builtin '@${builtinName}'`,
        'error',
        { file: this.file, line: token.line, column: token.column },
      ));
      return { kind: 'identifier', name: builtinName };
    }

    if (token.type === 'ident') {
      this.advance();

      if (token.value === 'runar' && this.current().type === '.') {
        this.advance();
        const builtin = this.expect('ident').value;
        if (builtin === 'bytesEq' && this.current().type === '(') {
          this.advance();
          const left = this.parseExpression();
          this.expect(',');
          const right = this.parseExpression();
          this.expect(')');
          return { kind: 'binary_expr', op: '===', left, right };
        }
        // runar.hexToBytes("deadbeef") → bytestring literal "deadbeef".
        // The native Zig runtime exposes this as a comptime helper that
        // returns a fixed-byte array, so the same source compiles natively.
        // Mirrors parse_zig.zig and parse_python.zig's bytes.fromhex(...).
        if (builtin === 'hexToBytes' && this.current().type === '(') {
          this.advance();
          // N-448: the argument is the explicit hex spelling, so a literal
          // here is legal (it is the only place one is, besides asm bodies).
          if (this.current().type === 'string') this.bareLiteralOk.add(this.current());
          const arg = this.parseExpression();
          this.expect(')');
          if (arg.kind === 'bytestring_literal') {
            return { kind: 'bytestring_literal', value: arg.value, sourceLocation: arg.sourceLocation };
          }
          this.errors.push(makeDiagnostic(
            "runar.hexToBytes expects a string literal argument",
            'error',
            { file: this.file, line: token.line, column: token.column },
          ));
          return { kind: 'bytestring_literal', value: '' };
        }
        // N-448: the first argument of runar.asm(...) is an opcode body, not a
        // ByteString value, so a bare literal there stays legal.
        if (builtin === 'asm' && this.current().type === '(' && this.tokens[this.pos + 1]?.type === 'string') {
          this.bareLiteralOk.add(this.tokens[this.pos + 1]!);
        }
        return { kind: 'identifier', name: ZIG_BUILTIN_MAP[builtin] ?? builtin };
      }

      return { kind: 'identifier', name: token.value, sourceLocation: { file: this.file, line: token.line, column: token.column } };
    }

    // Nothing in the Zig surface syntax can start an expression with this
    // token. Report it instead of inventing an identifier named after it —
    // a fabricated identifier turns a syntax error into a wrong program.
    this.errors.push(makeDiagnostic(
      `Unexpected token in expression: '${token.value || token.type}'`,
      'error',
      this.loc(),
    ));
    this.advance();
    return { kind: 'bigint_literal', value: 0n };
  }

  /** Check if any method body contains an assignment to self.<propName>. */
  private methodsMutateProperty(propName: string): boolean {
    const camelName = propName.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase());
    const walk = (node: unknown): boolean => {
      if (!node || typeof node !== 'object') return false;
      const obj = node as Record<string, unknown>;
      if (obj.kind === 'assignment') {
        let target = obj.target as Record<string, unknown> | undefined;
        // F-0132: an indexed write `self.p[i] = v` (or `self.p[i][j]`) writes
        // `p`. Follow the indexed object, never the index: a property read
        // inside an index expression is not a write.
        while (target && target.kind === 'index_access') {
          target = target.object as Record<string, unknown> | undefined;
        }
        if (target) {
          // Check member_access: this.<propName>
          if (target.kind === 'member_access') {
            const prop = target.property as string;
            if (prop === propName || prop === camelName) return true;
          }
          // Check property_access: self.<propName>
          if (target.kind === 'property_access') {
            const prop = (target.property ?? target.name) as string;
            if (prop === propName || prop === camelName) return true;
          }
          // Check string target like "this.propName"
          if (typeof obj.target === 'string') {
            const t = obj.target as string;
            if (t === `this.${propName}` || t === `this.${camelName}`) return true;
          }
        }
      }
      return Object.values(obj).some(v =>
        Array.isArray(v) ? v.some(walk) : walk(v),
      );
    };
    return this.methods.some(m => m.body.some(walk));
  }

  private rewriteBareMethodCalls(method: MethodNode, methodNames: Set<string>): MethodNode {
    const scope = new Set(method.params.map(param => param.name));
    return {
      ...method,
      body: this.rewriteStatements(method.body, methodNames, scope),
    };
  }

  private rewriteStatements(
    statements: Statement[],
    methodNames: Set<string>,
    scope: Set<string>,
  ): Statement[] {
    const rewritten: Statement[] = [];
    const currentScope = new Set(scope);

    for (const statement of statements) {
      const next = this.rewriteStatement(statement, methodNames, currentScope);
      rewritten.push(next);
      if (next.kind === 'variable_decl') {
        currentScope.add(next.name);
      }
    }

    return rewritten;
  }

  private rewriteStatement(
    statement: Statement,
    methodNames: Set<string>,
    scope: Set<string>,
  ): Statement {
    switch (statement.kind) {
      case 'variable_decl':
        return {
          ...statement,
          init: this.rewriteExpression(statement.init, methodNames, scope),
        };
      case 'assignment':
        return {
          ...statement,
          target: this.rewriteExpression(statement.target, methodNames, scope),
          value: this.rewriteExpression(statement.value, methodNames, scope),
        };
      case 'if_statement':
        return {
          ...statement,
          condition: this.rewriteExpression(statement.condition, methodNames, scope),
          then: this.rewriteStatements(statement.then, methodNames, new Set(scope)),
          else: statement.else
            ? this.rewriteStatements(statement.else, methodNames, new Set(scope))
            : undefined,
        };
      case 'for_statement': {
        const loopScope = new Set(scope);
        const init = this.rewriteStatement(statement.init, methodNames, loopScope) as Extract<Statement, { kind: 'variable_decl' }>;
        loopScope.add(init.name);
        return {
          ...statement,
          init,
          condition: this.rewriteExpression(statement.condition, methodNames, loopScope),
          update: this.rewriteStatement(statement.update, methodNames, loopScope),
          body: this.rewriteStatements(statement.body, methodNames, loopScope),
        };
      }
      case 'return_statement':
        return {
          ...statement,
          value: statement.value
            ? this.rewriteExpression(statement.value, methodNames, scope)
            : undefined,
        };
      case 'expression_statement':
        return {
          ...statement,
          expression: this.rewriteExpression(statement.expression, methodNames, scope),
        };
    }
  }

  private rewriteExpression(
    expression: Expression,
    methodNames: Set<string>,
    scope: Set<string>,
  ): Expression {
    switch (expression.kind) {
      case 'call_expr': {
        const callee = expression.callee.kind === 'identifier' &&
            methodNames.has(expression.callee.name) &&
            !scope.has(expression.callee.name)
          ? { kind: 'property_access', property: expression.callee.name } as const
          : this.rewriteExpression(expression.callee, methodNames, scope);
        return {
          ...expression,
          callee,
          args: expression.args.map(arg => this.rewriteExpression(arg, methodNames, scope)),
        };
      }
      case 'binary_expr':
        return {
          ...expression,
          left: this.rewriteExpression(expression.left, methodNames, scope),
          right: this.rewriteExpression(expression.right, methodNames, scope),
        };
      case 'unary_expr':
        return {
          ...expression,
          operand: this.rewriteExpression(expression.operand, methodNames, scope),
        };
      case 'ternary_expr':
        return {
          ...expression,
          condition: this.rewriteExpression(expression.condition, methodNames, scope),
          consequent: this.rewriteExpression(expression.consequent, methodNames, scope),
          alternate: this.rewriteExpression(expression.alternate, methodNames, scope),
        };
      case 'member_expr':
        return {
          ...expression,
          object: this.rewriteExpression(expression.object, methodNames, scope),
        };
      case 'index_access':
        return {
          ...expression,
          object: this.rewriteExpression(expression.object, methodNames, scope),
          index: this.rewriteExpression(expression.index, methodNames, scope),
        };
      case 'increment_expr':
      case 'decrement_expr':
        return {
          ...expression,
          operand: this.rewriteExpression(expression.operand, methodNames, scope),
        };
      case 'array_literal':
        return {
          ...expression,
          elements: expression.elements.map(element => this.rewriteExpression(element, methodNames, scope)),
        };
      case 'identifier':
      case 'property_access':
      case 'bigint_literal':
      case 'bool_literal':
      case 'bytestring_literal':
        return expression;
    }
  }

  /**
   * F-026: the elements of a call argument list or array literal, up to (not
   * including) `close`. Zig requires `,` between elements; a trailing one is
   * allowed. Without the comma a stray token after a literal (`0b1010` read as
   * `0` + `b1010`) used to become an extra argument.
   */
  private parseListElements(close: string): Expression[] {
    const elements: Expression[] = [];
    while (this.current().type !== close && this.current().type !== 'eof') {
      elements.push(this.parseExpression());
      if (this.current().type === ',') {
        this.advance();
        continue;
      }
      if (this.current().type !== close) {
        const t = this.current();
        this.errors.push(makeDiagnostic(ZIG_LIST_COMMA, 'error', { file: this.file, line: t.line, column: t.column }));
      }
      break;
    }
    return elements;
  }

  /**
   * N-033: after a field, parameter or struct-init entry, consume the `,`
   * that separates it from the next one. Returns false (after reporting
   * ZIG_LIST_COMMA at the current token) when the next token is neither `,`
   * nor `close`; returns true otherwise, without consuming `close`.
   */
  private expectListSeparator(close: string): boolean {
    if (this.current().type === ',') {
      this.advance();
      return true;
    }
    if (this.current().type === close) return true;
    const t = this.current();
    this.errors.push(makeDiagnostic(ZIG_LIST_COMMA, 'error', { file: this.file, line: t.line, column: t.column }));
    return false;
  }

  protected parsePostfixChain(expr: Expression, selfNames: Set<string>): Expression {
    while (true) {
      if (this.current().type === '(') {
        this.advance();
        let args = this.parseListElements(')');
        this.expect(')');
        // N-453: the StatefulContext parameter is elided from every method's
        // parameter list, so a `self.helper(ctx, ...)` call drops the bare
        // handle too and the arities agree. Anywhere else (including the
        // output intrinsics) a bare `ctx` stays an identifier and is refused
        // as an undefined variable.
        if (expr.kind === 'property_access' && !STATEFUL_CONTEXT_MEMBERS.has(expr.property)) {
          args = args.filter((a) => !(a.kind === 'identifier' && this.statefulContextNames.has(a.name)));
        }
        this.callCount++;
        expr = { kind: 'call_expr', callee: expr, args };
      } else if (this.current().type === '.') {
        this.advance();
        const prop = this.current().value;
        this.advance();
        if (expr.kind === 'identifier' && selfNames.has(expr.name)) {
          expr = { kind: 'property_access', property: prop };
        } else if (
          expr.kind === 'identifier' &&
          this.statefulContextNames.has(expr.name) &&
          (prop === 'txPreimage' || prop === 'getStateScript' || prop === 'addOutput' || prop === 'addRawOutput' || prop === 'addDataOutput')
        ) {
          expr = { kind: 'property_access', property: prop };
        } else {
          expr = { kind: 'member_expr', object: expr, property: prop };
        }
      } else if (this.current().type === '[') {
        this.advance();
        const index = this.parseExpression();
        this.expect(']');
        expr = { kind: 'index_access', object: expr, index };
      } else {
        break;
      }
    }
    return expr;
  }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

export function parseZigSource(source: string, fileName?: string): ParseResult {
  // R-146: this function is exported from the package index, so the
  // dispatcher's size guard has to be here too — see ./source-limits.ts.
  assertSourceWithinLimits(source, 'parseZigSource');
  const file = fileName ?? 'contract.runar.zig';
  // X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
  const loneCr = loneCarriageReturnResult(source, file);
  if (loneCr) return loneCr;
  const errors: CompilerDiagnostic[] = [];
  const tokens = tokenize(source, file, errors);
  const parser = new ZigParser(tokens, file, errors);
  return withNestingLimit(file, () => parser.parse());
}
