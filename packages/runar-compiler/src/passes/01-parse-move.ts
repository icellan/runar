/**
 * Move-style parser for Rúnar contracts.
 *
 * Parses `.runar.move` files into the same Rúnar AST that the TypeScript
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
import { identifierCollisionMessage, snakeToCamelCore } from './snake-to-camel.js';
import { checkReturnType, declaredReturnType, makeDiagnostic, MOVE_ASSERT_CODE, MOVE_ASSERT_EQ_CODE, MOVE_MUT_PARAM, MOVE_NO_VECTOR, MOVE_SECOND_STRUCT, MOVE_UNKNOWN_ITEM, OUTSIDE_CONTRACT, UNTERMINATED_BLOCK_COMMENT, UNTERMINATED_STRING_LITERAL } from '../errors.js';
import type { ParseResult } from './01-parse.js';
import { promoteTailReturns } from './tail-return.js';
import { normalizeLoopCondition } from './loop-condition.js';
import { lostDirectiveMessage, resolveNativeSighash, unknownMoveAttributeMessage } from './sighash-directive.js';
import { assertSourceWithinLimits, loneCarriageReturnResult, NestingCounter, withNestingLimit } from './source-limits.js';
import { invalidIntegerLiteral, isNumberContinue, parseIntLiteral, scanNumberEnd } from './int-literal.js';

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

type TokenType =
  | 'module' | 'use' | 'resource' | 'struct' | 'public' | 'fun'
  | 'let' | 'mut' | 'if' | 'else' | 'loop' | 'while' | 'return'
  | 'assert!' | 'assert_eq!' | 'true' | 'false' | 'has'
  | 'ident' | 'number' | 'hexstring'
  | '(' | ')' | '{' | '}' | '[' | ']' | ';' | ',' | '.' | ':' | '::' | '->'
  | '+' | '-' | '*' | '/' | '%'
  | '==' | '!=' | '<' | '<=' | '>' | '>=' | '&&' | '||'
  | '<<' | '>>'
  | '&' | '|' | '^' | '~' | '!'
  | '=' | '+=' | '-='
  | '#'
  | 'eof';

/** N-093: one parsed `#[...]` attribute (see `parseAttributes`). */
interface MoveAttribute {
  kind: 'embed_always' | 'sighash';
  flags: string | null;
  loc: SourceLocation;
}

interface Token {
  type: TokenType;
  value: string;
  line: number;
  column: number;
}

const KEYWORDS: Record<string, TokenType> = {
  module: 'module', use: 'use', resource: 'resource', struct: 'struct',
  public: 'public', fun: 'fun', let: 'let', mut: 'mut',
  if: 'if', else: 'else', loop: 'loop', while: 'while', return: 'return',
  true: 'true', false: 'false', has: 'has',
};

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

    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') { advance(); continue; }

    // Comments
    if (ch === '/' && peekN(1) === '/') {
      while (pos < source.length && peek() !== '\n') advance();
      continue;
    }
    // F-0183: block comments nest, as in the Move compiler: each `/*` opens a level
    // and each `*/` closes one, so code commented out around an inner comment
    // stays commented out. A comment still open at end of file is refused.
    if (ch === '/' && peekN(1) === '*') {
      advance(); advance();
      let depth = 1;
      while (depth > 0 && pos < source.length) {
        if (peek() === '/' && peekN(1) === '*') { advance(); advance(); depth++; }
        else if (peek() === '*' && peekN(1) === '/') { advance(); advance(); depth--; }
        else advance();
      }
      if (depth > 0) errors.push(makeDiagnostic(UNTERMINATED_BLOCK_COMMENT, 'error', { file, line: l, column: c }));
      continue;
    }

    // N-093: `#[` opens an attribute (`#[embed_always]`, `#[sighash(...)]`).
    // A `#` not followed by `[` stays an unexpected character below.
    if (ch === '#' && peekN(1) === '[') { advance(); add('#', '#', l, c); continue; }

    // Two-char ops
    if (ch === ':' && peekN(1) === ':') { advance(); advance(); add('::', '::', l, c); continue; }
    if (ch === '-' && peekN(1) === '>') { advance(); advance(); add('->', '->', l, c); continue; }
    if (ch === '=' && peekN(1) === '=') { advance(); advance(); add('==', '==', l, c); continue; }
    if (ch === '!' && peekN(1) === '=') { advance(); advance(); add('!=', '!=', l, c); continue; }
    if (ch === '<' && peekN(1) === '=') { advance(); advance(); add('<=', '<=', l, c); continue; }
    if (ch === '>' && peekN(1) === '=') { advance(); advance(); add('>=', '>=', l, c); continue; }
    if (ch === '<' && peekN(1) === '<') { advance(); advance(); add('<<', '<<', l, c); continue; }
    if (ch === '>' && peekN(1) === '>') { advance(); advance(); add('>>', '>>', l, c); continue; }
    if (ch === '&' && peekN(1) === '&') { advance(); advance(); add('&&', '&&', l, c); continue; }
    if (ch === '|' && peekN(1) === '|') { advance(); advance(); add('||', '||', l, c); continue; }
    if (ch === '+' && peekN(1) === '=') { advance(); advance(); add('+=', '+=', l, c); continue; }
    if (ch === '-' && peekN(1) === '=') { advance(); advance(); add('-=', '-=', l, c); continue; }

    const singles = '(){}[];,.:+-*/%<>=&|^~!';
    if (singles.includes(ch as string)) { advance(); add(ch as TokenType, ch, l, c); continue; }

    // Hex literal: 0x...
    if (ch === '0' && peekN(1) === 'x') {
      let val = '';
      advance(); advance();
      while (pos < source.length && /[0-9a-fA-F]/.test(peek())) val += advance();
      add('hexstring', val, l, c);
      continue;
    }

    // Number (F-026): the whole glued [0-9A-Za-z_] run is one literal.
    if (/[0-9]/.test(ch)) {
      const text = source.slice(pos, scanNumberEnd(source, pos));
      while (pos < source.length && isNumberContinue(peek())) advance();
      const lit = parseIntLiteral('move', text);
      if (!lit) errors.push(makeDiagnostic(invalidIntegerLiteral('move', text), 'error', { file, line: l, column: c }));
      add('number', lit ? lit.value.toString() : '0', l, c);
      continue;
    }

    // Identifier / keyword / assert!/assert_eq!
    if (/[a-zA-Z_]/.test(ch)) {
      let val = '';
      while (pos < source.length && /[a-zA-Z0-9_]/.test(peek())) val += advance();
      // Check for assert!/assert_eq!
      if ((val === 'assert' || val === 'assert_eq') && peek() === '!') {
        val += advance(); // consume '!'
        const kwType = (Object.hasOwn(KEYWORDS, val) ? KEYWORDS[val] : undefined) || (val === 'assert!' ? 'assert!' : val === 'assert_eq!' ? 'assert_eq!' : 'ident');
        add(kwType as TokenType, val, l, c);
        continue;
      }
      // F-0738: own entries only. A plain-object index also found inherited
      // members, so `constructor` or `toString` lexed as a keyword token and
      // this tier refused programs the other six tiers compile.
      add((Object.hasOwn(KEYWORDS, val) ? KEYWORDS[val] : undefined) || 'ident', val, l, c);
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
// Type mapping: Move snake_case → Rúnar camelCase
// ---------------------------------------------------------------------------

function mapMoveType(name: string): string {
  // R-183: the seven tiers' Move type tables had drifted — `Bigint` was
  // accepted by 3 of 7, `Bytes` by 2 of 7 and `address` by 4 of 7, so the same
  // .runar.move source parsed in some tiers and not others. They are all
  // spellings of the same Rúnar type; every tier now accepts the same set.
  const map: Record<string, string> = {
    Int: 'bigint', Bigint: 'bigint', u64: 'bigint', u128: 'bigint', u256: 'bigint',
    Bool: 'boolean', bool: 'boolean',
    vector: 'ByteString', Bytes: 'ByteString',
    address: 'Addr',
  };
  // F-0738: own entries only; a plain-object index also finds inherited members
  // (`constructor`, `toString`, ...) and returned a function as a name.
  return (Object.hasOwn(map, name) ? map[name] : undefined) || name;
}

function snakeToCamel(name: string): string {
  return snakeToCamelCore(name);
}

// ---------------------------------------------------------------------------
// Bounded-loop folding constants
// ---------------------------------------------------------------------------

/**
 * Iterator name of the synthetic for_statement `parseWhileStatement` emits for
 * a `while` that has not yet been folded into a counting loop. It is a
 * placeholder, never a real induction variable — `reportUnfoldedWhiles`
 * refuses any that survives the fold.
 */
const WHILE_STUB_ITER = '_w';

/** Emitted for a `while` that is not a representable bounded counting loop. */
const MOVE_WHILE_SHAPE_DIAGNOSTIC =
  'Move `while` must be a bounded counting loop: `let i = K; while (i < N) ' +
  '{ ...; i = i + 1; }`, or the counting-down form `let i = K; while (i > N) ' +
  '{ ...; i = i - 1; }`. The iterator declaration, the comparison direction ' +
  'and a unit step must all agree.';

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

class MoveParser {
  private tokens: Token[];
  private pos = 0;
  private file: string;
  private errors: CompilerDiagnostic[];
  /** F-213 measure (A): parse nesting. */
  private readonly nest = new NestingCounter();

  /** F-017: (source spelling, Rúnar name) of every declared identifier. */
  private declared: Array<[string, string]> = [];

  /** Convert a DECLARED identifier and record it for the F-017 collision rule
   *  (see `identifierCollisionMessage` in ./snake-to-camel.ts). */
  private declare(raw: string): string {
    const name = snakeToCamel(raw);
    this.declared.push([raw, name]);
    return name;
  }

  constructor(tokens: Token[], file: string, errors: CompilerDiagnostic[] = []) {
    this.tokens = tokens;
    this.file = file;
    this.errors = errors;
  }

  private current(): Token { return this.tokens[this.pos] ?? this.tokens[this.tokens.length - 1]!; }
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

  private skipUseDecl(): void {
    while (this.current().type !== ';' && this.current().type !== 'eof') this.advance();
    this.match(';');
  }

  parse(): ParseResult {
    // F-0424: `use` lines go inside the module.
    while (this.current().type === 'use') {
      this.errors.push(makeDiagnostic(OUTSIDE_CONTRACT, 'error', this.loc()));
      this.skipUseDecl();
    }

    // `unsafe module Name { ... }` marks an UnsafeSmartContract — the
    // asm-escape-hatch base class. Plain `module Name { ... }` infers
    // SmartContract / StatefulSmartContract structurally as before.
    let isUnsafe = false;
    if (this.current().type === 'ident' && this.current().value === 'unsafe') {
      this.advance();
      isUnsafe = true;
    }

    // module ContractName { ... }
    const moduleToken = this.expect('module');
    // N-490: the synthesized constructor is anchored at the first struct's
    // `struct` keyword (the `resource` token when it stands alone), or at
    // `module` when the contract declares no struct.
    let ctorLoc: SourceLocation = { file: this.file, line: moduleToken.line, column: moduleToken.column };
    let sawStruct = false;
    const contractName = this.expect('ident').value;
    this.expect('{');

    let parentClass: 'SmartContract' | 'StatefulSmartContract' | 'UnsafeSmartContract' =
      isUnsafe ? 'UnsafeSmartContract' : 'SmartContract';
    const properties: PropertyNode[] = [];
    const methods: MethodNode[] = [];
    let unknown = false; // F-0424: one error for a run of unknown tokens

    while (this.current().type !== '}' && this.current().type !== 'eof') {
      // N-093: attributes before a function (`#[sighash(...)]`). Anything
      // else they precede reads neither directive, so each one is refused.
      const attrs = this.parseAttributes();
      if (attrs.length > 0 && this.current().type !== 'public' && this.current().type !== 'fun') {
        this.reportLostAttributes(attrs);
      }
      if (this.current().type === 'resource' || this.current().type === 'struct') {
        const isResource = this.current().type === 'resource';
        let kindToken = this.advance();
        if (this.current().type === 'struct') kindToken = this.advance(); // "resource struct"
        if (!sawStruct) {
          sawStruct = true;
          ctorLoc = { file: this.file, line: kindToken.line, column: kindToken.column };
        } else {
          this.errors.push(makeDiagnostic(MOVE_SECOND_STRUCT, 'error', { file: this.file, line: kindToken.line, column: kindToken.column }));
        }

        // Struct name (skip, should match module name)
        if (this.current().type === 'ident') this.advance();

        // Optional "has key, store" abilities. `StatefulSmartContract` among
        // them names the base class (F-0455); the others have no effect.
        let namesStateful = false;
        if (this.current().type === 'has') {
          this.advance();
          while (this.current().type !== '{' && this.current().type !== 'eof') {
            if (this.advance().value === 'StatefulSmartContract') namesStateful = true;
          }
        }

        this.expect('{');
        let hasMutableField = false;
        while (this.current().type !== '}' && this.current().type !== 'eof') {
          const propLoc = this.loc();
          // N-093: `#[embed_always]` before a field is the native spelling
          // of `@embedAlways`; `#[sighash(...)]` here annotates nothing.
          let embedAlways = false;
          for (const attr of this.parseAttributes()) {
            if (attr.kind === 'embed_always') embedAlways = true;
            else this.reportLostAttributes([attr]);
          }
          const propName = this.declare(this.expect('ident').value);
          this.expect(':');

          // Check for &mut (mutable reference)
          let readonly = true;
          if (this.current().type === '&') {
            this.advance();
            if (this.current().type === 'mut') {
              this.advance();
              readonly = false;
            }
          }

          const typeName = this.parseMoveType();
          if (!readonly) hasMutableField = true;

          // Optional initializer: = value
          let initializer: Expression | undefined;
          if (this.current().type === '=') {
            this.advance();
            initializer = this.parseExpression();
          }

          properties.push({
            kind: 'property',
            name: propName,
            type: typeName,
            readonly,
            initializer,
            ...(embedAlways ? { embedAlways: true } : {}),
            sourceLocation: propLoc,
          });

          this.match(',');
        }
        this.expect('}');

        // If the struct is not marked resource, check for "stateful" marker.
        // `unsafe module` opts out of structural inference — the user has
        // explicitly chosen UnsafeSmartContract.
        if (!isUnsafe && (isResource || hasMutableField || namesStateful)) {
          parentClass = 'StatefulSmartContract';
        }
      } else if (this.current().type === 'public' || this.current().type === 'fun') {
        const { method, hasMutReceiver: hasMut } = this.parseFunction(attrs);
        if (hasMut && !isUnsafe) parentClass = 'StatefulSmartContract';
        methods.push(method);
      } else if (this.current().type === 'use') {
        this.skipUseDecl();
      } else {
        if (!unknown) this.errors.push(makeDiagnostic(MOVE_UNKNOWN_ITEM, 'error', this.loc()));
        unknown = true;
        this.advance();
        continue;
      }
      unknown = false;
    }
    this.expect('}');
    if (this.current().type !== 'eof') this.errors.push(makeDiagnostic(OUTSIDE_CONTRACT, 'error', this.loc()));

    // Determine parent class from property mutability. `unsafe module`
    // opts out of structural inference.
    const hasMutable = properties.some(p => !p.readonly);
    if (hasMutable && !isUnsafe) parentClass = 'StatefulSmartContract';

    // Build constructor — only non-initialized properties become params
    const loc = ctorLoc;
    const uninitProps = properties.filter(p => !p.initializer);
    const constructorNode: MethodNode = {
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

    const contract: ContractNode = {
      kind: 'contract',
      name: contractName,
      parentClass,
      properties,
      constructor: constructorNode,
      methods,
      sourceFile: this.file,
    };

    const collision = identifierCollisionMessage(this.declared);
    if (collision !== null) {
      this.errors.push(makeDiagnostic(collision, 'error'));
    }

    return { contract, errors: this.errors };
  }

  private parseMoveType(): TypeNode {
    const nameLoc = this.loc();
    const name = this.expect('ident').value;
    const mapped = mapMoveType(name);

    // FixedArray<T, N> — nestable: FixedArray<FixedArray<bigint, 2>, 2>.
    // The `>>` lexer eagerly forms a shift token, so when we see `>>` while
    // closing a FixedArray generic, we split it into two `>` by patching
    // the token in place and falling through to the next `>` close.
    if (name === 'FixedArray' && this.current().type === '<') {
      this.advance();
      const inner = this.nest.nested(this.loc(), () => this.parseMoveType());
      this.expect(',');
      const length = parseInt(this.expect('number').value, 10);
      this.consumeGenericClose();
      return { kind: 'fixed_array_type', element: inner, length };
    }

    if (name === 'vector' && this.current().type === '<') {
      this.errors.push(makeDiagnostic(MOVE_NO_VECTOR, 'error', nameLoc));
      this.advance();
      this.nest.nested(this.loc(), () => this.parseMoveType());
      this.consumeGenericClose();
      return { kind: 'primitive_type', name: 'ByteString' };
    }

    const primitives = new Set([
      'bigint', 'boolean', 'ByteString', 'PubKey', 'Sig', 'Sha256',
      'Ripemd160', 'Addr', 'SigHashPreimage', 'RabinSig', 'RabinPubKey', 'Point',
      'P256Point', 'P384Point', 'void',
    ]);
    if (primitives.has(mapped)) {
      return { kind: 'primitive_type', name: mapped as PrimitiveTypeName };
    }
    return { kind: 'custom_type', name: mapped };
  }

  /**
   * Close a generic-argument list. Accepts either a plain `>` or splits a
   * `>>` shift token into two `>` (consuming the first half here and
   * leaving a `>` for an outer generic close).
   */
  private consumeGenericClose(): void {
    const t = this.current();
    if (t.type === '>') {
      this.advance();
      return;
    }
    if (t.type === '>>') {
      // Split `>>` into two `>` tokens in-place: consume one half here,
      // and mutate the remaining token to a single `>` so the outer
      // close sees it.
      this.tokens[this.pos] = { type: '>', value: '>', line: t.line, column: t.column + 1 };
      return;
    }
    this.expect('>');
  }

  /**
   * N-093: parse `#[...]` attributes. Only `#[embed_always]` and
   * `#[sighash(FLAGS)]` exist; any other attribute is refused (it would
   * otherwise be ignored). For `sighash`, `flags` is the `|`-joined
   * identifier list, or `null` when the parentheses hold anything else or are
   * missing.
   */
  private parseAttributes(): MoveAttribute[] {
    const attrs: MoveAttribute[] = [];
    while (this.current().type === '#') {
      const loc = this.loc();
      this.advance();
      this.expect('[');
      const name = this.current().type === 'ident' ? this.advance().value : '';
      let flags: string | null = null;
      let hasArgs = false;
      if (this.current().type === '(') {
        hasArgs = true;
        this.advance();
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
        flags = ok ? text : null;
      }
      while (this.current().type !== ']' && this.current().type !== 'eof') this.advance();
      this.expect(']');
      if (name === 'embed_always' && !hasArgs) {
        attrs.push({ kind: 'embed_always', flags: null, loc });
      } else if (name === 'sighash') {
        attrs.push({ kind: 'sighash', flags, loc });
      } else {
        this.errors.push(makeDiagnostic(unknownMoveAttributeMessage(name + (hasArgs ? '(...)' : '')), 'error', loc));
      }
    }
    return attrs;
  }

  private reportLostAttributes(attrs: MoveAttribute[]): void {
    for (const attr of attrs) {
      this.errors.push(makeDiagnostic(
        lostDirectiveMessage(attr.kind === 'sighash' ? '@sighash' : '@embedAlways'),
        'error',
        attr.loc,
      ));
    }
  }

  private parseFunction(attrs: MoveAttribute[] = []): { method: MethodNode; hasMutReceiver: boolean } {
    const location = this.loc();
    let visibility: 'public' | 'private' = 'private';
    if (this.current().type === 'public') {
      this.advance();
      visibility = 'public';
    }

    this.expect('fun');
    const rawName = this.expect('ident').value;
    const name = this.declare(rawName);

    this.expect('(');
    const params: ParamNode[] = [];
    let hasMutReceiver = false;
    while (this.current().type !== ')' && this.current().type !== 'eof') {
      // Skip &self, &mut self, contract: &ContractName
      let isMut = false;
      if (this.current().type === '&') {
        this.advance();
        if (this.current().type === 'mut') {
          isMut = true;
          this.advance();
        }
        if (this.current().type === 'ident' && this.current().value === 'self') {
          if (isMut) hasMutReceiver = true;
          this.advance();
          if (this.current().type === ',') this.advance();
          continue;
        }
      }
      if (this.current().type === 'ident' && this.current().value === 'self') {
        this.advance();
        if (this.current().type === ',') this.advance();
        continue;
      }

      const pLoc = this.loc();
      const pNameRaw = this.expect('ident').value;

      // Check if this is "contract: &Type" pattern (skip it)
      if (this.current().type === ':') {
        this.advance();
        // Skip reference markers
        if (this.current().type === '&') {
          this.advance();
          if (this.current().type === 'mut') {
            isMut = true;
            this.advance();
          }
        }
        const pType = this.parseMoveType();

        // If param name is 'contract' or 'self', skip it
        if (pNameRaw === 'contract' || pNameRaw === 'self') {
          if (isMut) hasMutReceiver = true;
          if (this.current().type === ',') this.advance();
          continue;
        }

        if (isMut) this.errors.push(makeDiagnostic(MOVE_MUT_PARAM, 'error', pLoc));
        params.push({
          kind: 'param',
          name: this.declare(pNameRaw),
          type: pType,
        });
      }

      if (this.current().type !== ')') this.expect(',');
    }
    this.expect(')');

    // Optional return type
    let hasReturnType = false;
    let returnType: TypeNode | undefined;
    if (this.current().type === ':') {
      this.advance();
      const rt = this.parseMoveType();
      checkReturnType(rt, name, location, this.errors, visibility === 'public');
      returnType = declaredReturnType(rt);
      hasReturnType = true;
    }

    this.expect('{');
    const rawBody: Statement[] = [];
    while (this.current().type !== '}' && this.current().type !== 'eof') {
      // Skip stray semicolons (e.g. `};` after an if/while block).
      if (this.current().type === ';') { this.advance(); continue; }
      rawBody.push(this.parseStatement());
    }
    this.expect('}');

    // Fold canonical `let i = K; while (i < N) { ... ; i = i + 1; }` pattern
    // into a single for_statement so the ANF lowering produces the same bounded
    // loop IR as TypeScript's native `for (let i = 0n; i < N; i++) { ... }`.
    const body = foldWhileAsFor(rawBody);
    // Every nested block folded itself on the way up, so a stub that survives
    // to here — at ANY depth — is a `while` the bounded-loop model cannot
    // represent. Refuse it rather than lower a dummy iterator.
    reportUnfoldedWhiles(body, this.errors, this.file);

    // Move allows an implicit return of the final expression when the function
    // declares a return type. Convert the trailing expression statement into
    // an explicit return statement so the type checker can infer it.
    // N-511: also through the arms of a trailing if/else.
    if (hasReturnType) promoteTailReturns(body);

    // N-093: `#[sighash(FLAGS)]` on the function; `#[embed_always]` here
    // annotates nothing.
    this.reportLostAttributes(attrs.filter((a) => a.kind !== 'sighash'));
    const sighash = resolveNativeSighash(
      name,
      visibility === 'public',
      attrs.filter((a) => a.kind === 'sighash').map((a) => a.flags),
    );
    if (sighash && 'error' in sighash) {
      this.errors.push(makeDiagnostic(sighash.error, 'error', location));
    }

    return {
      method: {
        kind: 'method', name, params, body, visibility,
        ...(sighash && 'value' in sighash ? { sighashType: sighash.value } : {}),
        ...(returnType !== undefined ? { returnType } : {}),
        sourceLocation: location,
      },
      hasMutReceiver,
    };
  }

  private parseStatement(): Statement {
    return this.nest.nested(this.loc(), () => this.parseStatementInner());
  }

  private parseStatementInner(): Statement {
    const location = this.loc();

    // assert!(expr, code) -> assert(expr)
    if (this.current().type === 'assert!' as TokenType) {
      this.advance();
      this.expect('(');
      const expr = this.parseExpression();
      // Skip optional error code
      if (this.current().type === ',') {
        this.advance();
        const codeLoc = this.loc();
        if (this.parseExpression().kind !== 'bigint_literal') {
          this.errors.push(makeDiagnostic(MOVE_ASSERT_CODE, 'error', codeLoc));
        }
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

    // assert_eq!(a, b) -> assert(a === b)
    if (this.current().type === 'assert_eq!' as TokenType) {
      this.advance();
      this.expect('(');
      const left = this.parseExpression();
      this.expect(',');
      const right = this.parseExpression();
      if (this.current().type === ',') {
        this.advance();
        this.errors.push(makeDiagnostic(MOVE_ASSERT_EQ_CODE, 'error', this.loc()));
        this.parseExpression();
      }
      this.expect(')');
      this.expect(';');
      return {
        kind: 'expression_statement',
        expression: {
          kind: 'call_expr',
          callee: { kind: 'identifier', name: 'assert' },
          args: [{
            kind: 'binary_expr',
            op: '===',
            left,
            right,
          }],
        },
        sourceLocation: location,
      };
    }

    // let [mut] name [: type] = expr;
    if (this.current().type === 'let') {
      this.advance();
      let mutable = false;
      if (this.current().type === 'mut') {
        this.advance();
        mutable = true;
      }
      const varName = this.declare(this.expect('ident').value);
      let varType: TypeNode | undefined;
      if (this.current().type === ':') {
        this.advance();
        varType = this.parseMoveType();
      }
      this.expect('=');
      const init = this.parseExpression();
      this.expect(';');
      return { kind: 'variable_decl', name: varName, type: varType, mutable, init, sourceLocation: location };
    }

    // if
    if (this.current().type === 'if') {
      return this.parseIfStatement();
    }

    // while (cond) { ... }
    if (this.current().type === 'while') {
      return this.parseWhileStatement();
    }

    // loop { ... }
    if (this.current().type === 'loop') {
      return this.parseLoopStatement();
    }

    // return
    if (this.current().type === 'return') {
      this.advance();
      const value = this.current().type !== ';' && this.current().type !== '}' ? this.parseExpression() : undefined;
      this.match(';');
      return { kind: 'return_statement', value, sourceLocation: location };
    }

    // Expression statement
    const expr = this.parseExpression();

    // Assignment
    if (this.current().type === '=') {
      this.advance();
      const value = this.parseExpression();
      this.expect(';');
      return { kind: 'assignment', target: this.convertMoveExpr(expr), value, sourceLocation: location };
    }

    // Compound assignments
    if (this.current().type === '+=') {
      this.advance();
      const rhs = this.parseExpression();
      this.expect(';');
      const target = this.convertMoveExpr(expr);
      return { kind: 'assignment', target, value: { kind: 'binary_expr', op: '+', left: target, right: rhs }, sourceLocation: location };
    }
    if (this.current().type === '-=') {
      this.advance();
      const rhs = this.parseExpression();
      this.expect(';');
      const target = this.convertMoveExpr(expr);
      return { kind: 'assignment', target, value: { kind: 'binary_expr', op: '-', left: target, right: rhs }, sourceLocation: location };
    }

    this.match(';');
    return { kind: 'expression_statement', expression: expr, sourceLocation: location };
  }

  private convertMoveExpr(expr: Expression): Expression {
    // Convert Move-style &contract.field to this.field
    if (expr.kind === 'member_expr' && expr.object.kind === 'identifier' && expr.object.name === 'contract') {
      return { kind: 'property_access', property: snakeToCamel(expr.property) };
    }
    return expr;
  }

  private parseWhileStatement(): Statement {
    const location = this.loc();
    this.expect('while');
    // Optional parentheses around condition
    const hasParen = this.current().type === '(';
    if (hasParen) this.advance();
    const condition = this.parseExpression();
    if (hasParen) this.expect(')');
    this.expect('{');
    const body: Statement[] = [];
    while (this.current().type !== '}' && this.current().type !== 'eof') {
      if (this.current().type === ';') { this.advance(); continue; }
      body.push(this.parseStatement());
    }
    this.expect('}');
    // Move while → for_statement with dummy init/update so downstream IR passes
    // treat it as a bounded loop.
    return {
      kind: 'for_statement',
      init: {
        kind: 'variable_decl',
        name: WHILE_STUB_ITER,
        mutable: true,
        init: { kind: 'bigint_literal', value: 0n },
        sourceLocation: location,
      },
      condition,
      update: {
        kind: 'expression_statement',
        expression: { kind: 'bigint_literal', value: 0n },
        sourceLocation: location,
      },
      body: foldWhileAsFor(body),
      sourceLocation: location,
    };
  }

  private parseLoopStatement(): Statement {
    const location = this.loc();
    this.expect('loop');
    this.expect('{');
    const body: Statement[] = [];
    while (this.current().type !== '}' && this.current().type !== 'eof') {
      if (this.current().type === ';') { this.advance(); continue; }
      body.push(this.parseStatement());
    }
    this.expect('}');
    return {
      kind: 'for_statement',
      init: {
        kind: 'variable_decl',
        name: '_l',
        mutable: true,
        init: { kind: 'bigint_literal', value: 0n },
        sourceLocation: location,
      },
      condition: { kind: 'bool_literal', value: true },
      update: {
        kind: 'expression_statement',
        expression: { kind: 'bigint_literal', value: 0n },
        sourceLocation: location,
      },
      body: foldWhileAsFor(body),
      sourceLocation: location,
    };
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
      if (this.current().type === ';') { this.advance(); continue; }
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
          if (this.current().type === ';') { this.advance(); continue; }
          elseBranch.push(this.parseStatement());
        }
        this.expect('}');
      }
    }

    return {
      kind: 'if_statement',
      condition,
      then: foldWhileAsFor(thenBranch),
      else: elseBranch ? foldWhileAsFor(elseBranch) : undefined,
      sourceLocation: location,
    };
  }

  // Expression parsing (same precedence climbing as Solidity parser)
  private parseExpression(): Expression { return this.nest.nested(this.loc(), () => this.parseOr()); }

  private parseOr(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseAnd();
    while (this.current().type === '||') { this.advance(); left = { kind: 'binary_expr', op: '||', left, right: this.parseAnd(), sourceLocation: start }; }
    return left;
  }
  private parseAnd(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseBitOr();
    while (this.current().type === '&&') { this.advance(); left = { kind: 'binary_expr', op: '&&', left, right: this.parseBitOr(), sourceLocation: start }; }
    return left;
  }
  private parseBitOr(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseBitXor();
    while (this.current().type === '|' && this.tokens[this.pos + 1]?.type !== '|') { this.advance(); left = { kind: 'binary_expr', op: '|', left, right: this.parseBitXor(), sourceLocation: start }; }
    return left;
  }
  private parseBitXor(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseBitAnd();
    while (this.current().type === '^') { this.advance(); left = { kind: 'binary_expr', op: '^', left, right: this.parseBitAnd(), sourceLocation: start }; }
    return left;
  }
  private parseBitAnd(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseEquality();
    while (this.current().type === '&' && this.tokens[this.pos + 1]?.type !== '&') { this.advance(); left = { kind: 'binary_expr', op: '&', left, right: this.parseEquality(), sourceLocation: start }; }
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
    if (this.current().type === '!') { this.advance(); return { kind: 'unary_expr', op: '!', operand: this.nest.nested(this.loc(), () => this.parseUnary()), sourceLocation: at }; }
    if (this.current().type === '-') { this.advance(); return { kind: 'unary_expr', op: '-', operand: this.nest.nested(this.loc(), () => this.parseUnary()), sourceLocation: at }; }
    if (this.current().type === '~') { this.advance(); return { kind: 'unary_expr', op: '~', operand: this.nest.nested(this.loc(), () => this.parseUnary()), sourceLocation: at }; }
    // Dereference & — skip
    if (this.current().type === '&') {
      this.advance();
      if (this.current().type === 'mut') this.advance();
      return this.parsePostfix();
    }
    return this.parsePostfix();
  }

  private parsePostfix(): Expression {
    let expr = this.parsePrimary();
    while (true) {
      if (this.current().type === '(') {
        this.advance();
        const args: Expression[] = [];
        while (this.current().type !== ')' && this.current().type !== 'eof') {
          args.push(this.parseExpression());
          if (this.current().type !== ')') this.expect(',');
        }
        this.expect(')');
        // Free helper functions in Move take `contract: &Self` as the first
        // argument. The parser drops `contract` from helper parameter lists on
        // the definition side, so strip a matching `contract`/`self` identifier
        // as the first argument at call sites too.
        let callArgs = args;
        if (
          expr.kind === 'identifier' &&
          callArgs.length > 0 &&
          callArgs[0]?.kind === 'identifier' &&
          (callArgs[0].name === 'contract' || callArgs[0].name === 'self')
        ) {
          callArgs = callArgs.slice(1);
        }
        expr = { kind: 'call_expr', callee: expr, args: callArgs };
      } else if (this.current().type === '.') {
        this.advance();
        const prop = snakeToCamel(this.expect('ident').value);
        if (expr.kind === 'identifier' && (expr.name === 'self' || expr.name === 'contract')) {
          expr = { kind: 'property_access', property: prop };
        } else {
          expr = { kind: 'member_expr', object: expr, property: prop };
        }
      } else if (this.current().type === '::') {
        this.advance();
        const member = this.expect('ident').value;
        // module::function -> just function name
        expr = { kind: 'identifier', name: snakeToCamel(member) };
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
    if (t.type === 'number') { this.advance(); return { kind: 'bigint_literal', value: BigInt(t.value) }; }
    if (t.type === 'hexstring') { this.advance(); return { kind: 'bytestring_literal', value: t.value, sourceLocation: { file: this.file, line: t.line, column: t.column } }; }
    if (t.type === 'true') { this.advance(); return { kind: 'bool_literal', value: true }; }
    if (t.type === 'false') { this.advance(); return { kind: 'bool_literal', value: false }; }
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
      // R-113: consult the builtin table on the RAW name first, mirroring the
      // Go tier (`moveMapBuiltin`). Several Rúnar builtin names legitimately
      // contain an underscore — `verifyECDSA_P256`, `verifySLHDSA_SHA2_128s` —
      // and the old TS regex preserved them only by accident, because it
      // refused to uppercase after `_` unless the next character was
      // lower-case. Now that the normalisation matches the other six tiers,
      // those names have to be anchored explicitly, which is what Go does.
      const preserved: Record<string, string> = {
        verifyECDSA_P256: 'verifyECDSA_P256',
        verifyECDSA_P384: 'verifyECDSA_P384',
        verify_ecdsa_p256: 'verifyECDSA_P256',
        verify_ecdsa_p384: 'verifyECDSA_P384',
      };
      // F-0738: own entries only.
      const anchored = Object.hasOwn(preserved, t.value) ? preserved[t.value] : undefined;
      if (anchored !== undefined) {
        return { kind: 'identifier', name: anchored, sourceLocation: { file: this.file, line: t.line, column: t.column } };
      }
      const name = snakeToCamel(t.value);
      // Map Move builtins to Rúnar builtins.
      // After snakeToCamel, most names already match (e.g. check_sig → checkSig).
      // Explicit entries are needed for:
      //   1. Names where snakeToCamel produces wrong casing (num_2_bin → num2Bin, not num2bin)
      //   2. Names where the Move convention differs from the Rúnar name
      //      (reverse_byte_string → reverseByteString, but Rúnar uses reverseBytes)
      //   3. Builtins whose names pass through snakeToCamel unchanged and need anchoring
      const builtinMap: Record<string, string> = {
        // Hashing
        hash160: 'hash160', hash256: 'hash256', sha256: 'sha256', ripemd160: 'ripemd160',
        // Signature verification
        checkSig: 'checkSig', checkMultiSig: 'checkMultiSig',
        checkPreimage: 'checkPreimage', verifyRabinSig: 'verifyRabinSig',
        // Post-quantum signature verification
        verifyWOTS: 'verifyWOTS', verifyWots: 'verifyWOTS',
        verifyWOTSPlus: 'verifyWOTSPlus', verifyWotsPlus: 'verifyWOTSPlus',
        // verify_slhdsa_sha2_128s → verifySlhdsaSha2128s, verify_slh_dsa_sha2_128s → verifySlhDsaSha2128s
        verifySlhdsaSha2128s: 'verifySLHDSA_SHA2_128s', verifySlhDsaSha2128s: 'verifySLHDSA_SHA2_128s',
        verifySlhdsaSha2128f: 'verifySLHDSA_SHA2_128f', verifySlhDsaSha2128f: 'verifySLHDSA_SHA2_128f',
        verifySlhdsaSha2192s: 'verifySLHDSA_SHA2_192s', verifySlhDsaSha2192s: 'verifySLHDSA_SHA2_192s',
        verifySlhdsaSha2192f: 'verifySLHDSA_SHA2_192f', verifySlhDsaSha2192f: 'verifySLHDSA_SHA2_192f',
        verifySlhdsaSha2256s: 'verifySLHDSA_SHA2_256s', verifySlhDsaSha2256s: 'verifySLHDSA_SHA2_256s',
        verifySlhdsaSha2256f: 'verifySLHDSA_SHA2_256f', verifySlhDsaSha2256f: 'verifySLHDSA_SHA2_256f',
        // Byte operations — fixups for digit-containing names
        num2bin: 'num2bin', num2Bin: 'num2bin',
        bin2num: 'bin2num', bin2Num: 'bin2num',
        int2str: 'int2str', int2Str: 'int2str',
        // Byte operations — name divergence fixups
        reverseByteString: 'reverseBytes', reverseBytes: 'reverseBytes',
        toByteString: 'toByteString',
        cat: 'cat', substr: 'substr', split: 'split', left: 'left', right: 'right',
        len: 'len', pack: 'pack', unpack: 'unpack', bool: 'bool',
        // Preimage extractors
        extractVersion: 'extractVersion',
        extractHashPrevouts: 'extractHashPrevouts',
        extractHashSequence: 'extractHashSequence',
        extractOutpoint: 'extractOutpoint',
        extractScriptCode: 'extractScriptCode',
        extractSequence: 'extractSequence',
        extractSigHashType: 'extractSigHashType',
        extractInputIndex: 'extractInputIndex',
        extractOutputs: 'extractOutputs',
        extractAmount: 'extractAmount',
        extractLocktime: 'extractLocktime',
        extractOutputHash: 'extractOutputHash',
        // Output construction
        addOutput: 'addOutput',
        // Math builtins
        abs: 'abs', min: 'min', max: 'max', within: 'within',
        safediv: 'safediv', safemod: 'safemod', clamp: 'clamp', sign: 'sign',
        pow: 'pow', mulDiv: 'mulDiv', percentOf: 'percentOf', sqrt: 'sqrt',
        gcd: 'gcd', divmod: 'divmod', log2: 'log2',
        // EC builtins
        ecAdd: 'ecAdd', ecMul: 'ecMul', ecMulGen: 'ecMulGen',
        ecNegate: 'ecNegate', ecOnCurve: 'ecOnCurve', ecModReduce: 'ecModReduce',
        ecEncodeCompressed: 'ecEncodeCompressed', ecMakePoint: 'ecMakePoint',
        ecPointX: 'ecPointX', ecPointY: 'ecPointY',
        // Baby Bear field arithmetic
        bbFieldAdd: 'bbFieldAdd', bbFieldSub: 'bbFieldSub',
        bbFieldMul: 'bbFieldMul', bbFieldInv: 'bbFieldInv',
        // Merkle proof verification
        merkleRootSha256: 'merkleRootSha256', merkleRootHash256: 'merkleRootHash256',
      };
      // F-0738: own entries only.
      return { kind: 'identifier', name: (Object.hasOwn(builtinMap, name) ? builtinMap[name] : undefined) || name, sourceLocation: { file: this.file, line: t.line, column: t.column } };
    }

    // Nothing in the Move surface syntax can start an expression with this
    // token. Report it instead of inventing an identifier named after it —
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
// Pattern folding: `let i = K; while (i < N) { ...; i = i + S; }` → for_statement
// ---------------------------------------------------------------------------

/**
 * Move lacks a native C-style `for` loop, so developers express bounded
 * iteration with an induction variable declared just before a `while`:
 *
 *   let i: Int = 0;          let i: Int = 5;
 *   while (i < 5) {          while (i > 1) {
 *     ...                      ...
 *     i = i + 1;               i = i - 1;
 *   }                        }
 *
 * This helper walks a statement list and folds that canonical pattern into a
 * single for_statement whose init/condition/update match what TypeScript's
 * native for-loop would produce, so downstream ANF lowering emits the same
 * bounded-loop IR across all formats.
 *
 * The COUNTING-DOWN column used to be missing. The fold matched `i = i + …`
 * only, so `i = i - 1` fell through to the unfolded `while` stub — a
 * for_statement over the dummy iterator `_w = 0` whose update is the literal
 * `0`. `extractLoopShape` then read start 0 from the dummy, inferred step -1
 * from the `>`, and computed count = 0 - bound, clamped to 0: the loop body,
 * and every assertion in it, was dropped from the locking script with no
 * diagnostic at all. See conformance/move_countdown_loop_execution_test.go,
 * which spends the miscompiled script on the consensus interpreter.
 *
 * Two rules keep that class from coming back:
 *
 *   1. The step must be a literal 1 and its SIGN must agree with the
 *      comparison direction (`<`/`<=` ascends, `>`/`>=` descends). The ANF
 *      loop node carries only `start + k*step` with step ±1, so anything else
 *      — `i = i + 2`, or an `i = i - 1` under `i < N` — is not representable.
 *      `i = i + 2` used to fold to `i++` and silently run the wrong iterator
 *      values.
 *   2. A `while` that does not fold is an ERROR, not a stub. The stub path
 *      always produced a trip count computed from a dummy iterator, which is
 *      a wrong number rather than a refusal.
 */
function foldWhileAsFor(stmts: Statement[]): Statement[] {
  const out: Statement[] = [];
  for (let i = 0; i < stmts.length; i++) {
    const s = stmts[i]!;
    const next = stmts[i + 1];
    if (s.kind === 'variable_decl' && next && isWhileStub(next)) {
      const folded = foldCountingWhile(s, next);
      if (folded) {
        out.push(folded);
        i++; // skip the consumed while
        continue;
      }
    }
    out.push(s);
  }
  return out;
}

/** The synthetic shape `parseWhileStatement` emits for an unfolded `while`. */
function isWhileStub(
  stmt: Statement,
): stmt is Extract<Statement, { kind: 'for_statement' }> {
  return (
    stmt.kind === 'for_statement' &&
    stmt.init.kind === 'variable_decl' &&
    stmt.init.name === WHILE_STUB_ITER
  );
}

/**
 * Fold `decl` + a `while` stub into a real counting for_statement, or return
 * null when the pair is not a representable counting loop.
 */
function foldCountingWhile(
  decl: Extract<Statement, { kind: 'variable_decl' }>,
  stub: Extract<Statement, { kind: 'for_statement' }>,
): Statement | null {
  const iterName = decl.name;
  // N-115: `while (5 > i)` folds exactly like `while (i < 5)`.
  const cond = normalizeLoopCondition(stub.condition, iterName);
  if (cond.kind !== 'binary_expr') return null;
  if (cond.left.kind !== 'identifier' || cond.left.name !== iterName) return null;

  // `<`/`<=` counts up, `>`/`>=` counts down. Any other comparison is not a
  // loop bound the unrolled model can represent.
  let ascending: boolean;
  if (cond.op === '<' || cond.op === '<=') ascending = true;
  else if (cond.op === '>' || cond.op === '>=') ascending = false;
  else return null;

  // The step is the last statement of the while body.
  const whileBody = stub.body;
  if (whileBody.length === 0) return null;
  const last = whileBody[whileBody.length - 1]!;
  if (last.kind !== 'assignment') return null;
  if (last.target.kind !== 'identifier' || last.target.name !== iterName) return null;
  if (last.value.kind !== 'binary_expr') return null;
  const stepExpr = last.value;
  if (stepExpr.op !== '+' && stepExpr.op !== '-') return null;

  // Accept `i + 1`, `1 + i` (addition only) and `i - 1`.
  const isIter = (e: Expression): boolean => e.kind === 'identifier' && e.name === iterName;
  const isOne = (e: Expression): boolean => e.kind === 'bigint_literal' && e.value === 1n;
  const unitStep =
    stepExpr.op === '+'
      ? (isIter(stepExpr.left) && isOne(stepExpr.right)) ||
        (isOne(stepExpr.left) && isIter(stepExpr.right))
      : isIter(stepExpr.left) && isOne(stepExpr.right);
  if (!unitStep) return null;

  // The step's sign must agree with the comparison direction; `i = i - 1`
  // under `i < N` never terminates, and `i = i + 1` under `i > N` is the
  // shape that used to compile to a zero-trip loop.
  if (ascending !== (stepExpr.op === '+')) return null;

  return {
    kind: 'for_statement',
    init: {
      kind: 'variable_decl',
      name: iterName,
      type: decl.type,
      mutable: true,
      init: decl.init,
      sourceLocation: decl.sourceLocation,
    },
    condition: cond,
    update: {
      kind: 'expression_statement',
      expression: ascending
        ? { kind: 'increment_expr', operand: { kind: 'identifier', name: iterName }, prefix: false }
        : { kind: 'decrement_expr', operand: { kind: 'identifier', name: iterName }, prefix: false },
      sourceLocation: stub.sourceLocation,
    },
    body: whileBody.slice(0, -1),
    sourceLocation: stub.sourceLocation,
  };
}

/**
 * Report every `while` stub that survived the fold, at any nesting depth.
 *
 * A surviving stub is not a loop — it is a for_statement over a dummy
 * iterator, and every downstream pass reads a trip count off it as if it
 * were real. Refusing is the only honest outcome.
 */
function reportUnfoldedWhiles(
  stmts: readonly Statement[],
  errors: CompilerDiagnostic[],
  file: string,
): void {
  for (const stmt of stmts) {
    switch (stmt.kind) {
      case 'for_statement':
        if (isWhileStub(stmt)) {
          errors.push(makeDiagnostic(
            MOVE_WHILE_SHAPE_DIAGNOSTIC,
            'error',
            stmt.sourceLocation ?? { file, line: 0, column: 0 },
          ));
        }
        reportUnfoldedWhiles(stmt.body, errors, file);
        break;
      case 'if_statement':
        reportUnfoldedWhiles(stmt.then, errors, file);
        if (stmt.else) reportUnfoldedWhiles(stmt.else, errors, file);
        break;
      default:
        break;
    }
  }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

export function parseMoveSource(source: string, fileName?: string): ParseResult {
  // R-146: this function is exported from the package index, so the
  // dispatcher's size guard has to be here too — see ./source-limits.ts.
  assertSourceWithinLimits(source, 'parseMoveSource');
  const file = fileName ?? 'contract.runar.move';
  // X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
  const loneCr = loneCarriageReturnResult(source, file);
  if (loneCr) return loneCr;
  const errors: CompilerDiagnostic[] = [];
  const tokens = tokenize(source, file, errors);
  const parser = new MoveParser(tokens, file, errors);
  return withNestingLimit(file, () => parser.parse());
}
