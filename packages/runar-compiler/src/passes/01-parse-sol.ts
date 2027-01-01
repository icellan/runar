/**
 * Solidity-like parser for Rúnar contracts.
 *
 * Parses `.runar.sol` files into the same Rúnar AST that the TypeScript
 * parser produces. Uses hand-written recursive descent.
 */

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
import { checkReturnType, declaredReturnType, makeDiagnostic, OUTSIDE_CONTRACT, SOL_FOR_TYPE, SOL_REQUIRE_ARGS, SOL_SECOND_VISIBILITY, SOL_TRAILING_COMMA, UNTERMINATED_BLOCK_COMMENT, UNTERMINATED_STRING_LITERAL } from '../errors.js';
import type { ParseResult } from './01-parse.js';
import { assertSourceWithinLimits, loneCarriageReturnResult, NestingCounter, withNestingLimit } from './source-limits.js';
import { invalidIntegerLiteral, isNumberContinue, parseIntLiteral, scanNumberEnd } from './int-literal.js';
import { resolveNativeSighash } from './sighash-directive.js';

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

type TokenType =
  | 'pragma' | 'contract' | 'is' | 'function' | 'constructor'
  | 'public' | 'private' | 'immutable' | 'require' | 'if' | 'else'
  | 'for' | 'return' | 'true' | 'false' | 'let' | 'stateful'
  | 'ident' | 'number' | 'hexstring'
  | '(' | ')' | '{' | '}' | '[' | ']' | ';' | ',' | '.' | ':' | '?'
  | '+' | '-' | '*' | '/' | '%'
  | '==' | '!=' | '<' | '<=' | '>' | '>=' | '&&' | '||'
  | '<<' | '>>'
  | '&' | '|' | '^' | '~' | '!'
  | '=' | '+=' | '-=' | '*=' | '/=' | '%='
  | '++' | '--'
  | 'eof';

interface Token {
  type: TokenType;
  value: string;
  line: number;
  column: number;
}

const KEYWORDS = new Map<string, TokenType>([
  ['pragma', 'pragma'], ['contract', 'contract'], ['is', 'is'],
  ['function', 'function'], ['constructor', 'constructor'],
  ['public', 'public'], ['private', 'private'], ['immutable', 'immutable'],
  ['require', 'require'], ['if', 'if'], ['else', 'else'],
  ['for', 'for'], ['return', 'return'], ['true', 'true'], ['false', 'false'],
  ['let', 'let'], ['stateful', 'stateful'],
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

  function peek(): string { return source[pos] || ''; }
  function peekN(n: number): string { return source[pos + n] || ''; }

  function add(type: TokenType, value: string, l: number, c: number) {
    tokens.push({ type, value, line: l, column: c });
  }

  let closingQuoteAt = -1; // F-011, see the quoted-literal check below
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

    // Block comments
    if (ch === '/' && peekN(1) === '*') {
      advance(); advance();
      let closed = false;
      while (pos < source.length - 1) {
        if (peek() === '*' && peekN(1) === '/') { advance(); advance(); closed = true; break; }
        advance();
      }
      if (!closed) errors.push(makeDiagnostic(UNTERMINATED_BLOCK_COMMENT, 'error', { file, line: l, column: c }));
      continue;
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

    // Single-char operators & punctuation
    const singles = '(){}[];,.:?+-*/%<>=&|^~!';
    if (singles.includes(ch as string)) {
      advance();
      add(ch as TokenType, ch, l, c);
      continue;
    }

    // Hex string literal
    if (ch === '0' && peekN(1) === 'x') {
      let val = '';
      advance(); advance();
      while (pos < source.length && /[0-9a-fA-F]/.test(peek())) {
        val += advance();
      }
      add('hexstring', val, l, c);
      continue;
    }

    // Number (F-026): the whole glued [0-9A-Za-z_] run is one literal.
    if (/[0-9]/.test(ch)) {
      const text = source.slice(pos, scanNumberEnd(source, pos));
      while (pos < source.length && isNumberContinue(peek())) advance();
      const lit = parseIntLiteral('sol', text);
      if (!lit) errors.push(makeDiagnostic(invalidIntegerLiteral('sol', text), 'error', { file, line: l, column: c }));
      add('number', lit ? lit.value.toString() : '0', l, c);
      continue;
    }

    // Identifier or keyword
    if (/[a-zA-Z_]/.test(ch)) {
      let val = '';
      while (pos < source.length && /[a-zA-Z0-9_]/.test(peek())) {
        val += advance();
      }
      const kwType = KEYWORDS.get(val);
      add(kwType || 'ident', val, l, c);
      continue;
    }

    // F-011: this surface accepts no quoted literal (a terminated one is
    // refused as an unexpected character below), but an unterminated one --
    // reaching a line break or end of file -- gets the diagnostic every tier
    // emits for it.
    if ((ch === '"' || ch === "'") && pos !== closingQuoteAt) {
      let k = pos + 1;
      while (k < source.length && source[k] !== ch && source[k] !== '\n') {
        if (source[k] === '\\') {
          if (k + 1 >= source.length || source[k + 1] === '\n') break;
          k++;
        }
        k++;
      }
      if (source[k] !== ch) {
        errors.push(makeDiagnostic(UNTERMINATED_STRING_LITERAL, 'error', { file, line: l, column: c }));
        advance();
        continue;
      }
      // Terminated: both quotes stay unexpected characters, as before; the
      // closing one must not be re-read as an opening quote.
      closingQuoteAt = k;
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
// Parser
// ---------------------------------------------------------------------------

// Solidity type → Rúnar type mapping
function mapSolType(name: string): string {
  const typeMap: Record<string, string> = {
    int: 'bigint', uint: 'bigint',
    int256: 'bigint', uint256: 'bigint',
    // Capitalised aliases — `Int` is used in cross-format fixtures that
    // mirror Go DSL `runar.BigintBig` / Move `u256` where lowercase `int`
    // would be ambiguous with the Solidity native modulo type. Both lower
    // to the same `bigint` Rúnar primitive.
    Int: 'bigint', Uint: 'bigint',
    address: 'Addr', bytes: 'ByteString', bool: 'boolean',
  };
  return typeMap[name] || name;
}

class SolParser {
  private tokens: Token[];
  private pos = 0;
  private file: string;
  private errors: CompilerDiagnostic[];
  /** F-213 measure (A): parse nesting. */
  private readonly nest = new NestingCounter();

  constructor(tokens: Token[], file: string, errors: CompilerDiagnostic[] = []) {
    this.tokens = tokens;
    this.file = file;
    this.errors = errors;
  }

  private current(): Token { return this.tokens[this.pos] ?? this.tokens[this.tokens.length - 1]!; }
  private peek(): Token { return this.current(); }
  private peekAt(n: number): Token { return this.tokens[this.pos + n] ?? this.tokens[this.tokens.length - 1]!; }
  private advance(): Token { const t = this.current(); this.pos++; return t; }

  private expect(type: TokenType): Token {
    const t = this.current();
    if (t.type !== type) {
      this.errors.push(makeDiagnostic(
        `Expected '${type}', got '${t.value || t.type}'`,
        'error',
        { file: this.file, line: t.line, column: t.column }));
    }
    return this.advance();
  }

  private match(type: TokenType): boolean {
    if (this.current().type === type) { this.advance(); return true; }
    return false;
  }

  private loc(): SourceLocation {
    const t = this.current();
    return { file: this.file, line: t.line, column: t.column };
  }

  /** F-0717, F-0793: refuse a trailing comma and a `for` header without a type. */
  private checkTokens(): void {
    this.tokens.forEach((t, i) => {
      const prev = this.tokens[i - 1]?.type;
      const refused = prev === ',' && (t.type === ')' || t.type === ']') ? SOL_TRAILING_COMMA
        : prev === '(' && this.tokens[i - 2]?.type === 'for' && (t.type === 'let' || t.value === 'const') ? SOL_FOR_TYPE
        : undefined;
      if (refused !== undefined) {
        this.errors.push(makeDiagnostic(refused, 'error', { file: this.file, line: t.line, column: t.column }));
      }
    });
  }

  parse(): ParseResult {
    this.checkTokens();
    // Skip pragma
    if (this.peek().type === 'pragma') {
      while (this.current().type !== ';' && this.current().type !== 'eof') this.advance();
      if (this.current().type === ';') this.advance();
    }

    // F-0424: an import is refused. The compilers do not read the file it names.
    while (this.current().value === 'import') {
      this.errors.push(makeDiagnostic(OUTSIDE_CONTRACT, 'error', this.loc()));
      while (this.current().type !== ';' && this.current().type !== 'eof') this.advance();
      this.match(';');
    }

    // Parse contract
    const contractToken = this.expect('contract');
    const nameToken = this.expect('ident');
    const contractName = nameToken.value;

    // Optional: is SmartContract / StatefulSmartContract / UnsafeSmartContract
    let parentClass: 'SmartContract' | 'StatefulSmartContract' | 'UnsafeSmartContract' = 'SmartContract';
    if (this.match('is')) {
      const parentToken = this.expect('ident');
      const parent = parentToken.value;
      if (parent === 'StatefulSmartContract') parentClass = 'StatefulSmartContract';
      else if (parent === 'UnsafeSmartContract') parentClass = 'UnsafeSmartContract';
      else if (parent !== 'SmartContract') {
        // N-014: an unknown base is refused, never folded to SmartContract.
        this.errors.push(makeDiagnostic(
          `unknown parent class: '${parent}', expected SmartContract, StatefulSmartContract, or UnsafeSmartContract`,
          'error',
          { file: this.file, line: parentToken.line, column: parentToken.column },
        ));
      }
    }

    this.expect('{');

    const properties: PropertyNode[] = [];
    const methods: MethodNode[] = [];
    let constructorNode: MethodNode | null = null;

    while (this.current().type !== '}' && this.current().type !== 'eof') {
      if (this.current().type === 'constructor') {
        if (constructorNode) this.errors.push(makeDiagnostic('duplicate constructor', 'error', this.loc()));
        constructorNode = this.parseConstructor(properties);
      } else if (this.current().type === 'function') {
        methods.push(this.parseFunction());
      } else {
        // Property declaration: Type [immutable] name;
        properties.push(this.parseProperty());
      }
    }
    this.expect('}');
    if (this.current().type !== 'eof') this.errors.push(makeDiagnostic(OUTSIDE_CONTRACT, 'error', this.loc()));

    // Build constructor if not explicitly defined
    if (!constructorNode) {
      // N-490: anchored at the `contract` keyword, not a fake 1:0.
      const loc = { file: this.file, line: contractToken.line, column: contractToken.column };
      // Only non-initialized properties become constructor params
      const uninitProps = properties.filter(p => !p.initializer);
      constructorNode = {
        kind: 'method',
        name: 'constructor',
        params: uninitProps.map(p => ({ kind: 'param' as const, name: p.name, type: p.type })),
        body: [
          // super(...) as first statement
          {
            kind: 'expression_statement' as const,
            expression: {
              kind: 'call_expr' as const,
              callee: { kind: 'identifier' as const, name: 'super' },
              args: uninitProps.map(p => ({ kind: 'identifier' as const, name: p.name })),
            },
            sourceLocation: loc,
          },
          ...uninitProps.map(p => ({
            kind: 'assignment' as const,
            target: { kind: 'property_access' as const, property: p.name },
            value: { kind: 'identifier' as const, name: p.name },
            sourceLocation: loc,
          })),
        ],
        visibility: 'public',
        sourceLocation: loc,
      };
    }

    // Resolve bare property references in method bodies (Solidity allows
    // referencing state variables without `this.` prefix)
    const propNames = new Set(properties.map(p => p.name));
    const resolvedMethods = methods.map(m => {
      const paramNameSet = new Set(m.params.map(p => p.name));
      return { ...m, body: m.body.map(s => resolvePropertyAccess(s, propNames, paramNameSet)) };
    });

    const contract: ContractNode = {
      kind: 'contract',
      name: contractName,
      parentClass,
      properties,
      constructor: constructorNode,
      methods: resolvedMethods,
      sourceFile: this.file,
    };

    return { contract, errors: this.errors };
  }

  private parseProperty(): PropertyNode {
    const location = this.loc();
    // Type [immutable] name [= value];
    const typeName = this.parseType();
    // Modifiers, any order: `immutable` (readonly) and N-093's `embedAlways`
    // (the native spelling of the `@embedAlways` directive). An `embedAlways`
    // directly followed by `;` or `=` is the property NAME, not a modifier.
    let readonly = false;
    let embedAlways = false;
    for (;;) {
      if (this.current().type === 'immutable') {
        this.advance();
        readonly = true;
        continue;
      }
      if (this.current().type === 'ident' && this.current().value === 'embedAlways' &&
          this.peekAt(1).type !== ';' && this.peekAt(1).type !== '=') {
        this.advance();
        embedAlways = true;
        continue;
      }
      break;
    }
    const name = this.expect('ident').value;

    // Optional initializer: = value
    let initializer: Expression | undefined;
    if (this.current().type === '=') {
      this.advance();
      initializer = this.parseExpression();
    }

    this.expect(';');
    return {
      kind: 'property',
      name,
      type: typeName,
      readonly,
      initializer,
      ...(embedAlways ? { embedAlways: true } : {}),
      sourceLocation: location,
    };
  }

  private parseType(): TypeNode {
    const name = this.expect('ident').value;
    const mapped = mapSolType(name);
    let result: TypeNode = this.makePrimitiveOrCustom(mapped);
    // Solidity native fixed-array suffixes: T[N], T[N][M], ...
    // Per Solidity convention, `T[N][M]` is read left-to-right when
    // *declaring* but the outer dimension grows leftmost when *indexing*:
    // `T[N][M]` means "M arrays of (N of T)". So each successive `[L]`
    // wraps the type seen so far as `FixedArray<previous, L>`.
    while (this.current().type === '[') {
      this.advance();
      const length = parseInt(this.expect('number').value, 10);
      this.expect(']');
      result = {
        kind: 'fixed_array_type',
        element: result,
        length,
      };
    }
    return result;
  }

  private makePrimitiveOrCustom(name: string): TypeNode {
    const primitives = new Set([
      'bigint', 'boolean', 'ByteString', 'PubKey', 'Sig', 'Sha256',
      'Ripemd160', 'Addr', 'SigHashPreimage', 'RabinSig', 'RabinPubKey', 'Point',
      'P256Point', 'P384Point', 'void',
    ]);
    if (primitives.has(name)) {
      return { kind: 'primitive_type', name: name as PrimitiveTypeName };
    }
    return { kind: 'custom_type', name };
  }

  private parseConstructor(_properties: PropertyNode[]): MethodNode {
    const location = this.loc();
    this.expect('constructor');
    this.expect('(');
    const params: ParamNode[] = [];
    while (this.current().type !== ')' && this.current().type !== 'eof') {
      const pType = this.parseType();
      // Param names in Solidity can start with _
      const pName = this.expect('ident').value.replace(/^_/, '');
      params.push({ kind: 'param', name: pName, type: pType });
      if (this.current().type !== ')') this.expect(',');
    }
    this.expect(')');
    this.expect('{');
    const body: Statement[] = [];
    while (this.current().type !== '}' && this.current().type !== 'eof') {
      body.push(this.parseStatement());
    }
    this.expect('}');

    // Inject super(...) as first statement
    const superCall: Statement = {
      kind: 'expression_statement',
      expression: {
        kind: 'call_expr',
        callee: { kind: 'identifier', name: 'super' },
        args: params.map(p => ({ kind: 'identifier' as const, name: p.name })),
      },
      sourceLocation: location,
    };

    // Build a rename map for _-prefixed param names (e.g., _count → count)
    const renameMap = new Map<string, string>();
    for (const p of params) {
      const original = '_' + p.name;
      if (original !== p.name) renameMap.set(original, p.name);
    }

    // Convert bare identifier assignments (e.g., `pubKeyHash = _pk`) to
    // property access (this.pubKeyHash = pk) to match validator expectations,
    // and rename _-prefixed identifiers to their stripped versions
    const propNames = new Set(_properties.map(p => p.name));
    // A local hides the property of the same name from its declaration on.
    const locals = new Set<string>();
    const fixedBody = body.map(stmt => {
      if (stmt.kind === 'variable_decl') locals.add(stmt.name);
      const renamed = renameMap.size > 0 ? renameIdentifiers(stmt, renameMap) : stmt;
      if (renamed.kind === 'assignment' && renamed.target.kind === 'identifier' && propNames.has(renamed.target.name) && !locals.has(renamed.target.name)) {
        return { ...renamed, target: { kind: 'property_access' as const, property: renamed.target.name } };
      }
      return renamed;
    });

    return {
      kind: 'method',
      name: 'constructor',
      params,
      body: [superCall, ...fixedBody],
      visibility: 'public',
      sourceLocation: location,
    };
  }

  private parseFunction(): MethodNode {
    const location = this.loc();
    this.expect('function');
    const name = this.expect('ident').value;
    this.expect('(');
    const params: ParamNode[] = [];
    while (this.current().type !== ')' && this.current().type !== 'eof') {
      const pType = this.parseType();
      const pName = this.expect('ident').value;
      params.push({ kind: 'param', name: pName, type: pType });
      if (this.current().type !== ')') this.expect(',');
    }
    this.expect(')');

    // Modifiers, any order: visibility and N-093's `sighash(FLAGS)` (the
    // native spelling of the `@sighash` directive). FLAGS must be identifiers
    // separated by `|`; any other token makes the spelling malformed.
    let visibility: 'public' | 'private' = 'private';
    let sawVisibility = false;
    const sighashSpecs: Array<string | null> = [];
    for (;;) {
      const word = this.current().type;
      if (word === 'public' || word === 'private') {
        if (sawVisibility) this.errors.push(makeDiagnostic(SOL_SECOND_VISIBILITY, 'error', this.loc()));
        sawVisibility = true;
        this.advance();
        if (word === 'public') visibility = 'public';
        continue;
      }
      if (this.current().type === 'ident' && this.current().value === 'sighash' &&
          this.peekAt(1).type === '(') {
        this.advance();
        sighashSpecs.push(this.parseSighashFlagTokens());
        continue;
      }
      break;
    }

    // Return type: N-331 refuses an unknown name; D12 FE-F4 keeps the declared
    // type on the method for the type checker.
    let returnType: TypeNode | undefined;
    if (this.current().type === 'ident' && this.current().value === 'returns') {
      this.advance();
      this.expect('(');
      if (this.current().type === 'ident') {
        const rt = this.parseType();
        checkReturnType(rt, name, location, this.errors, visibility === 'public');
        returnType = declaredReturnType(rt);
      }
      while (this.current().type !== ')' && this.current().type !== 'eof') this.advance();
      this.expect(')');
    }

    this.expect('{');
    const body: Statement[] = [];
    while (this.current().type !== '}' && this.current().type !== 'eof') {
      body.push(this.parseStatement());
    }
    this.expect('}');

    const sighash = resolveNativeSighash(name, visibility === 'public', sighashSpecs);
    if (sighash && 'error' in sighash) {
      this.errors.push(makeDiagnostic(sighash.error, 'error', location));
    }
    return {
      kind: 'method', name, params, body, visibility,
      ...(sighash && 'value' in sighash ? { sighashType: sighash.value } : {}),
      ...(returnType !== undefined ? { returnType } : {}),
      sourceLocation: location,
    };
  }

  /**
   * N-093: `( IDENT ( '|' IDENT )* )` after `sighash` → the flag text, or
   * `null` when anything else appears inside the parentheses. Always consumes
   * through the matching `)` so a malformed spelling does not derail parsing.
   */
  private parseSighashFlagTokens(): string | null {
    this.expect('(');
    let text = '';
    let ok = true;
    let depth = 1;
    while (this.current().type !== 'eof') {
      const t = this.current();
      if (t.type === '(') depth++;
      if (t.type === ')' && --depth === 0) break;
      if (t.type === 'ident' || t.type === '|') text += t.value;
      else ok = false;
      this.advance();
    }
    this.expect(')');
    return ok ? text : null;
  }

  private parseStatement(): Statement {
    return this.nest.nested(this.loc(), () => this.parseStatementInner());
  }

  private parseStatementInner(): Statement {
    const location = this.loc();

    // require(expr); -> assert(expr)
    if (this.current().type === 'require') {
      this.advance();
      this.expect('(');
      const expr = this.parseExpression();
      if (this.current().type === ',') this.errors.push(makeDiagnostic(SOL_REQUIRE_ARGS, 'error', this.loc()));
      while (this.current().type === ',') {
        this.advance();
        this.parseExpression();
      }
      this.expect(')');
      this.expect(';');
      return {
        kind: 'expression_statement',
        expression: {
          kind: 'call_expr',
          callee: { kind: 'identifier', name: 'assert' },
          args: [expr],
        },
        sourceLocation: location,
      };
    }

    // Variable declaration: let Type name = expr;
    if (this.current().type === 'let') {
      this.advance();
      const varType = this.parseType();
      const varName = this.expect('ident').value;
      this.expect('=');
      const init = this.parseExpression();
      this.expect(';');
      return {
        kind: 'variable_decl',
        name: varName,
        type: varType,
        mutable: true,
        init,
        sourceLocation: location,
      };
    }

    // Type name = expr;
    if (this.current().type === 'ident' && this.tokens[this.pos + 1]?.type === 'ident'
        && this.tokens[this.pos + 2]?.type === '=') {
      const varType = this.parseType();
      const varName = this.expect('ident').value;
      this.expect('=');
      const init = this.parseExpression();
      this.expect(';');
      return {
        kind: 'variable_decl',
        name: varName,
        type: varType,
        mutable: true,
        init,
        sourceLocation: location,
      };
    }

    // if
    if (this.current().type === 'if') {
      return this.parseIfStatement();
    }

    // for
    if (this.current().type === 'for') {
      return this.parseForStatement();
    }

    // return
    if (this.current().type === 'return') {
      this.advance();
      const value = this.current().type !== ';' ? this.parseExpression() : undefined;
      this.expect(';');
      return { kind: 'return_statement', value, sourceLocation: location };
    }

    // Expression statement
    const expr = this.parseExpression();

    // Check for assignment
    if (this.current().type === '=') {
      this.advance();
      const value = this.parseExpression();
      this.expect(';');
      return { kind: 'assignment', target: expr, value, sourceLocation: location };
    }

    // Check for ++/--
    if (this.current().type === '++') {
      this.advance();
      this.expect(';');
      return {
        kind: 'expression_statement',
        expression: { kind: 'increment_expr', operand: expr, prefix: false },
        sourceLocation: location,
      };
    }
    if (this.current().type === '--') {
      this.advance();
      this.expect(';');
      return {
        kind: 'expression_statement',
        expression: { kind: 'decrement_expr', operand: expr, prefix: false },
        sourceLocation: location,
      };
    }

    // Compound assignments: the closed set in spec/grammar.md (`+= -= *= /= %=`)
    const compoundOps = new Map<TokenType, BinaryOp>([
      ['+=', '+'], ['-=', '-'], ['*=', '*'], ['/=', '/'], ['%=', '%'],
    ]);
    const compoundOp = compoundOps.get(this.current().type);
    if (compoundOp !== undefined) {
      this.advance();
      const rhs = this.parseExpression();
      this.expect(';');
      return {
        kind: 'assignment',
        target: expr,
        value: { kind: 'binary_expr', op: compoundOp, left: expr, right: rhs },
        sourceLocation: location,
      };
    }

    this.expect(';');
    return { kind: 'expression_statement', expression: expr, sourceLocation: location };
  }

  private parseIfStatement(): Statement {
    const location = this.loc();
    this.expect('if');
    this.expect('(');
    const condition = this.parseExpression();
    this.expect(')');
    this.expect('{');
    const thenBranch: Statement[] = [];
    while (this.current().type !== '}' && this.current().type !== 'eof') {
      thenBranch.push(this.parseStatement());
    }
    this.expect('}');

    let elseBranch: Statement[] | undefined;
    if (this.current().type === 'else') {
      this.advance();
      if (this.current().type === 'if') {
        // `else if (...)` is sugar for `else { if (...) }` -- same AST as the
        // nested form, which every other tier already produces.
        elseBranch = [this.parseIfStatement()];
      } else {
        this.expect('{');
        elseBranch = [];
        while (this.current().type !== '}' && this.current().type !== 'eof') {
          elseBranch.push(this.parseStatement());
        }
        this.expect('}');
      }
    }

    return { kind: 'if_statement', condition, then: thenBranch, else: elseBranch, sourceLocation: location };
  }

  private parseForStatement(): Statement {
    const location = this.loc();
    this.expect('for');
    this.expect('(');

    // Init: Type name = expr
    const initType = this.parseType();
    const initName = this.expect('ident').value;
    this.expect('=');
    const initValue = this.parseExpression();
    this.expect(';');

    const condition = this.parseExpression();
    this.expect(';');

    // Update
    const updateExpr = this.parseExpression();
    let update: Statement;
    if (this.current().type === '++') {
      this.advance();
      update = {
        kind: 'expression_statement',
        expression: { kind: 'increment_expr', operand: updateExpr, prefix: false },
        sourceLocation: location,
      };
    } else if (this.current().type === '--') {
      this.advance();
      update = {
        kind: 'expression_statement',
        expression: { kind: 'decrement_expr', operand: updateExpr, prefix: false },
        sourceLocation: location,
      };
    } else {
      update = { kind: 'expression_statement', expression: updateExpr, sourceLocation: location };
    }

    this.expect(')');
    this.expect('{');
    const body: Statement[] = [];
    while (this.current().type !== '}' && this.current().type !== 'eof') {
      body.push(this.parseStatement());
    }
    this.expect('}');

    return {
      kind: 'for_statement',
      init: {
        kind: 'variable_decl',
        name: initName,
        type: initType,
        mutable: true,
        init: initValue,
        sourceLocation: location,
      },
      condition,
      update,
      body,
      sourceLocation: location,
    };
  }

  // Expression parsing with precedence climbing
  private parseExpression(): Expression {
    return this.nest.nested(this.loc(), () => this.parseTernary());
  }

  /**
   * Conditional operator `cond ? a : b`.
   *
   * Binds looser than `||` and is right-associative, so `a ? b : c ? d : e`
   * nests as `a ? b : (c ? d : e)`. Mirrors Go's `parseSolTernary`
   * (compilers/go/frontend/parser_sol.go), which every other tier follows.
   */
  private parseTernary(): Expression {
    const condition = this.parseOr();
    if (this.current().type === '?') {
      this.advance();
      const consequent = this.parseExpression();
      this.expect(':');
      const alternate = this.parseExpression();
      return { kind: 'ternary_expr', condition, consequent, alternate };
    }
    return condition;
  }

  private parseOr(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseAnd();
    while (this.current().type === '||') {
      this.advance();
      left = { kind: 'binary_expr', op: '||', left, right: this.parseAnd(), sourceLocation: start };
    }
    return left;
  }

  private parseAnd(): Expression {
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
    while (this.current().type === '|' && this.tokens[this.pos + 1]?.type !== '|') {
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
    while (this.current().type === '&' && this.tokens[this.pos + 1]?.type !== '&') {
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
      const op = this.advance().type === '==' ? '===' : '!==';
      left = { kind: 'binary_expr', op: op as BinaryOp, left, right: this.parseComparison(), sourceLocation: start };
    }
    return left;
  }

  private parseComparison(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseShift();
    while (['<', '<=', '>', '>='].includes(this.current().type)) {
      const op = this.advance().value as BinaryOp;
      left = { kind: 'binary_expr', op, left, right: this.parseShift(), sourceLocation: start };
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
    if (this.current().type === '++') {
      this.advance();
      return { kind: 'increment_expr', operand: this.parsePostfix(), prefix: true };
    }
    if (this.current().type === '--') {
      this.advance();
      return { kind: 'decrement_expr', operand: this.parsePostfix(), prefix: true };
    }
    return this.parsePostfix();
  }

  private parsePostfix(): Expression {
    let expr = this.parsePrimary();
    while (true) {
      if (this.current().type === '(') {
        // Function call
        this.advance();
        const args: Expression[] = [];
        while (this.current().type !== ')' && this.current().type !== 'eof') {
          args.push(this.parseExpression());
          if (this.current().type !== ')') this.expect(',');
        }
        this.expect(')');
        expr = { kind: 'call_expr', callee: expr, args };
      } else if (this.current().type === '.') {
        this.advance();
        const prop = this.expect('ident').value;
        // this.property -> PropertyAccessExpr
        if (expr.kind === 'identifier' && expr.name === 'this') {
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

  private parsePrimary(): Expression {
    const t = this.current();

    if (t.type === 'number') {
      this.advance();
      return { kind: 'bigint_literal', value: BigInt(t.value) };
    }
    if (t.type === 'hexstring') {
      this.advance();
      return { kind: 'bytestring_literal', value: t.value, sourceLocation: { file: this.file, line: t.line, column: t.column } };
    }
    if (t.type === 'true') {
      this.advance();
      return { kind: 'bool_literal', value: true };
    }
    if (t.type === 'false') {
      this.advance();
      return { kind: 'bool_literal', value: false };
    }
    if (t.type === '(') {
      this.advance();
      const expr = this.parseExpression();
      this.expect(')');
      return expr;
    }
    if (t.type === '[') {
      this.advance();
      const elements: Expression[] = [];
      while (this.current().type !== ']' && this.current().type !== 'eof') {
        elements.push(this.parseExpression());
        if (this.current().type !== ']') this.expect(',');
      }
      this.expect(']');
      return { kind: 'array_literal', elements };
    }
    if (t.type === 'ident') {
      this.advance();
      return { kind: 'identifier', name: t.value, sourceLocation: { file: this.file, line: t.line, column: t.column } };
    }

    // Nothing in the Solidity-like surface syntax can start an expression with
    // this token. Report it instead of inventing an identifier named after it —
    // a fabricated identifier turns a syntax error into a wrong program.
    this.errors.push(makeDiagnostic(
      `Unexpected token in expression: '${t.value || t.type}'`,
      'error',
      { file: this.file, line: t.line, column: t.column },
    ));
    this.advance();
    return { kind: 'bigint_literal', value: 0n };
  }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Recursively rename identifiers in a statement tree.
 * Used to fix _-prefixed constructor params in the body.
 */
function renameIdentifiers(stmt: Statement, map: Map<string, string>): Statement {
  function renameExpr(expr: Expression): Expression {
    switch (expr.kind) {
      case 'identifier': {
        const renamed = map.get(expr.name);
        return renamed ? { ...expr, name: renamed } : expr;
      }
      case 'binary_expr':
        return { ...expr, left: renameExpr(expr.left), right: renameExpr(expr.right) };
      case 'unary_expr':
        return { ...expr, operand: renameExpr(expr.operand) };
      case 'call_expr':
        return { ...expr, callee: renameExpr(expr.callee), args: expr.args.map(renameExpr) };
      case 'member_expr':
        return { ...expr, object: renameExpr(expr.object) };
      case 'ternary_expr':
        return { ...expr, condition: renameExpr(expr.condition), consequent: renameExpr(expr.consequent), alternate: renameExpr(expr.alternate) };
      case 'index_access':
        return { ...expr, object: renameExpr(expr.object), index: renameExpr(expr.index) };
      case 'increment_expr':
      case 'decrement_expr':
        return { ...expr, operand: renameExpr(expr.operand) };
      default:
        return expr;
    }
  }

  switch (stmt.kind) {
    case 'variable_decl':
      return { ...stmt, init: renameExpr(stmt.init) };
    case 'assignment':
      return { ...stmt, target: renameExpr(stmt.target), value: renameExpr(stmt.value) };
    case 'expression_statement':
      return { ...stmt, expression: renameExpr(stmt.expression) };
    case 'if_statement':
      return {
        ...stmt,
        condition: renameExpr(stmt.condition),
        then: stmt.then.map(s => renameIdentifiers(s, map)),
        else: stmt.else?.map(s => renameIdentifiers(s, map)),
      };
    case 'for_statement':
      return {
        ...stmt,
        init: renameIdentifiers(stmt.init, map) as typeof stmt.init,
        condition: renameExpr(stmt.condition),
        update: renameIdentifiers(stmt.update, map),
        body: stmt.body.map(s => renameIdentifiers(s, map)),
      };
    case 'return_statement':
      return stmt.value ? { ...stmt, value: renameExpr(stmt.value) } : stmt;
    default:
      return stmt;
  }
}

/**
 * Convert bare identifiers that match property names to property_access nodes.
 * In Solidity, contract state variables can be referenced without `this.`.
 */
function resolvePropertyAccess(stmt: Statement, propNames: Set<string>, paramNames: Set<string>): Statement {
  function resolveExpr(expr: Expression): Expression {
    switch (expr.kind) {
      case 'identifier': {
        // Only convert if it's a property name and NOT a local variable/parameter
        if (propNames.has(expr.name) && !paramNames.has(expr.name)) {
          return { kind: 'property_access', property: expr.name };
        }
        return expr;
      }
      case 'binary_expr':
        return { ...expr, left: resolveExpr(expr.left), right: resolveExpr(expr.right) };
      case 'unary_expr':
        return { ...expr, operand: resolveExpr(expr.operand) };
      case 'call_expr':
        return { ...expr, callee: resolveExpr(expr.callee), args: expr.args.map(resolveExpr) };
      case 'member_expr':
        return { ...expr, object: resolveExpr(expr.object) };
      case 'ternary_expr':
        return { ...expr, condition: resolveExpr(expr.condition), consequent: resolveExpr(expr.consequent), alternate: resolveExpr(expr.alternate) };
      case 'index_access':
        return { ...expr, object: resolveExpr(expr.object), index: resolveExpr(expr.index) };
      case 'increment_expr':
      case 'decrement_expr':
        return { ...expr, operand: resolveExpr(expr.operand) };
      default:
        return expr;
    }
  }

  switch (stmt.kind) {
    case 'variable_decl': {
      const resolved = { ...stmt, init: resolveExpr(stmt.init) };
      // The declared variable shadows any property with the same name
      paramNames.add(stmt.name);
      return resolved;
    }
    case 'assignment':
      return { ...stmt, target: resolveExpr(stmt.target), value: resolveExpr(stmt.value) };
    case 'expression_statement':
      return { ...stmt, expression: resolveExpr(stmt.expression) };
    case 'if_statement':
      return {
        ...stmt,
        condition: resolveExpr(stmt.condition),
        then: stmt.then.map(s => resolvePropertyAccess(s, propNames, new Set(paramNames))),
        else: stmt.else?.map(s => resolvePropertyAccess(s, propNames, new Set(paramNames))),
      };
    case 'for_statement': {
      // The init variable is scoped to the loop: it shadows a same-named
      // property inside the init/condition/update/body only, never after it.
      const forParams = new Set(paramNames);
      const init = resolvePropertyAccess(stmt.init, propNames, forParams) as typeof stmt.init;
      const condition = (resolvePropertyAccess(
        { kind: 'expression_statement', expression: stmt.condition, sourceLocation: stmt.sourceLocation },
        propNames,
        forParams,
      ) as { expression: Expression }).expression;
      return {
        ...stmt,
        init,
        condition,
        update: resolvePropertyAccess(stmt.update, propNames, forParams),
        body: stmt.body.map(s => resolvePropertyAccess(s, propNames, new Set(forParams))),
      };
    }
    case 'return_statement':
      return stmt.value ? { ...stmt, value: resolveExpr(stmt.value) } : stmt;
    default:
      return stmt;
  }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

export function parseSolSource(source: string, fileName?: string): ParseResult {
  // R-146: this function is exported from the package index, so the
  // dispatcher's size guard has to be here too — see ./source-limits.ts.
  assertSourceWithinLimits(source, 'parseSolSource');
  const file = fileName ?? 'contract.runar.sol';
  // X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
  const loneCr = loneCarriageReturnResult(source, file);
  if (loneCr) return loneCr;
  const errors: CompilerDiagnostic[] = [];
  const tokens = tokenize(source, file, errors);
  const parser = new SolParser(tokens, file, errors);
  return withNestingLimit(file, () => parser.parse());
}
