/**
 * Go contract parser for Rúnar contracts.
 *
 * Parses `.runar.go` files into the same Rúnar AST that the TypeScript
 * parser produces. Uses hand-written recursive descent, extending ParserCore
 * for expression parsing.
 *
 * Go contract syntax conventions:
 *   - `type Foo struct { runar.SmartContract; ... }` / `runar.StatefulSmartContract`
 *   - `func (c *Foo) Method(...)` for methods (capitalized = public)
 *   - `func helper(...)` for standalone private helpers
 *   - `c.Field` for property access (maps to `this.Field`)
 *   - `runar.Assert(...)` for assertions
 *   - `runar.X(args)` for builtins (PascalCase → camelCase)
 *   - ``runar:"readonly"`` struct tags for immutable properties
 *   - `init()` method for property initializers
 *   - PascalCase names → camelCase in AST (PubKeyHash → pubKeyHash, Unlock → unlock)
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
  ArrayLiteralExpr,
  SourceLocation,
} from '../ir/index.js';
import type { ParseResult } from './01-parse.js';
import { ParserCore } from './parser-core.js';
import type { Token } from './parser-core.js';
import type { CompilerDiagnostic } from '../errors.js';
import { checkReturnType, declaredReturnType, invalidEscapeSequenceMessage, makeDiagnostic, GO_GLUED_STATEMENTS, GO_LINE_BREAK, GO_LOCAL_CONST, GO_RETURN_LINE_BREAK, GO_VAR_GROUP, UNTERMINATED_BLOCK_COMMENT, UNTERMINATED_STRING_LITERAL } from '../errors.js';
import { identifierCollisionMessage } from './snake-to-camel.js';
import { builtinLookalikeKey, isBuiltinLookalikeName } from '../ir/builtin-arity.js';
import { assertSourceWithinLimits, loneCarriageReturnResult, withNestingLimit } from './source-limits.js';
import { invalidIntegerLiteral, isNumberContinue, parseIntLiteral, scanNumberEnd } from './int-literal.js';
import { INIT_EXPORTED_MESSAGE, INIT_STATEMENT_MESSAGE } from './constructor-writes.js';
import { lostDirectiveMessage, resolveNativeSighash, unknownGoDirectiveMessage } from './sighash-directive.js';

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

type TokenType =
  | 'package' | 'import' | 'type' | 'struct' | 'func'
  | 'if' | 'else' | 'for' | 'return' | 'var'
  | 'true' | 'false'
  | 'ident' | 'number' | 'hexstring' | 'string'
  | '(' | ')' | '{' | '}' | '[' | ']'
  | ';' | ',' | '.' | ':'
  | '+' | '-' | '*' | '/' | '%'
  | '==' | '!=' | '<' | '<=' | '>' | '>=' | '&&' | '||'
  | '<<' | '>>'
  | '&' | '|' | '^' | '~' | '!'
  | '=' | '+=' | '-=' | '*=' | '/=' | '%=' | ':='
  | '++' | '--'
  | 'backtick'
  | 'eof';

interface GoToken extends Token {
  type: string; // TokenType (widened for ParserCore compatibility)
  value: string;
  /** 'string' tokens only (N-435): the Go string's bytes, one per char. */
  bytes?: string;
  line: number;
  column: number;
}

const KEYWORDS = new Map<string, TokenType>([
  ['package', 'package'], ['import', 'import'], ['type', 'type'],
  ['struct', 'struct'], ['func', 'func'],
  ['if', 'if'], ['else', 'else'], ['for', 'for'],
  ['return', 'return'], ['var', 'var'],
  ['true', 'true'], ['false', 'false'],
]);

/**
 * F-0425: the options of a contract field's struct tag, or null when the tag is
 * anything but one `runar:"..."` key with known options. A misspelled key or
 * option used to be dropped, which made the field mutable state.
 */
function runarTagOptions(tag: string): string[] | null {
  const value = /^\s*runar:"([^"]*)"\s*$/.exec(tag)?.[1]!.trim();
  if (value === '') return []; // `runar:""` spells a mutable field
  const options = value?.split(',').map((o) => o.trim());
  return options?.every((o) => o === 'readonly' || o === 'embedAlways') ? options : null;
}
const QUOTED_STRUCT_TAG = "unsupported struct tag: a contract field's tag must be written in backquotes";
function unsupportedStructTagMessage(tag: string): string {
  return `unsupported struct tag \`${tag}\` (expected runar:"readonly", runar:"embedAlways" or both in one tag)`;
}

/**
 * N-093: a Go DSL directive comment `//runar:<name> <args>` (Go's own
 * `//go:` convention: no space after `//`). `tokenIndex` is the index of the
 * first token after the comment, so a directive attaches to the declaration
 * that follows it, with only comments and blank lines in between.
 */
interface GoDirective {
  name: string;
  args: string;
  tokenIndex: number;
  line: number;
  column: number;
}

/**
 * N-437: decode the body of a Go interpreted string literal with Go's rules
 * (https://go.dev/ref/spec#String_literals). `bytes` is the Go string's BYTES,
 * one per char (latin-1 style): literal text and `\u`/`\U` escapes are UTF-8
 * encoded, `\xNN` and `\NNN` (octal, at most 255) are the single byte.
 * `val` keeps the one-char-per-escape shape the bare-literal (hex) path reads.
 * An escape Go refuses sets `error` (the shared invalid-escape diagnostic).
 */
function decodeGoStringBody(body: string): { val: string; bytes: string; error?: string } {
  let val = '';
  let bytes = '';
  let lit = '';
  const flush = () => {
    for (const b of new TextEncoder().encode(lit)) bytes += String.fromCharCode(b);
    lit = '';
  };
  const SIMPLE: Record<string, string> = {
    a: '\x07', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v', '\\': '\\', '"': '"',
  };
  const fail = (esc: string) => { flush(); return { val, bytes, error: invalidEscapeSequenceMessage(esc) }; };
  let i = 0;
  while (i < body.length) {
    const c = body[i]!;
    if (c !== '\\') { val += c; lit += c; i++; continue; }
    const e = body[i + 1] ?? '';
    const simple = SIMPLE[e];
    if (simple !== undefined) { val += simple; lit += simple; i += 2; continue; }
    if (e === 'x') {
      const h = body.slice(i + 2, i + 4);
      if (!/^[0-9a-fA-F]{2}$/.test(h)) return fail('\\x');
      const b = parseInt(h, 16);
      val += String.fromCharCode(b); flush(); bytes += String.fromCharCode(b);
      i += 4; continue;
    }
    if (e === 'u' || e === 'U') {
      const n = e === 'u' ? 4 : 8;
      const h = body.slice(i + 2, i + 2 + n);
      const cp = h.length === n && /^[0-9a-fA-F]+$/.test(h) ? parseInt(h, 16) : -1;
      if (cp < 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return fail('\\' + e);
      const ch = String.fromCodePoint(cp);
      val += ch; lit += ch;
      i += 2 + n; continue;
    }
    if (e >= '0' && e <= '7') {
      const run = /^[0-7]{1,3}/.exec(body.slice(i + 1))![0];
      if (run.length < 3 || parseInt(run, 8) > 0xff) return fail('\\' + run);
      const b = parseInt(run, 8);
      val += String.fromCharCode(b); flush(); bytes += String.fromCharCode(b);
      i += 4; continue;
    }
    return fail('\\' + (e === '' ? '' : String.fromCodePoint(body.codePointAt(i + 1)!)));
  }
  flush();
  return { val, bytes };
}

function tokenize(
  source: string,
  file: string,
  errors: CompilerDiagnostic[],
  directives: GoDirective[] = [],
): GoToken[] {
  const tokens: GoToken[] = [];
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
      const start = pos;
      while (pos < source.length && peek() !== '\n') advance();
      // N-093: `//runar:<name> <args>` is a directive, not prose.
      const text = source.slice(start, pos).replace(/\r$/, '');
      if (text.startsWith('//runar:')) {
        const body = text.slice('//runar:'.length);
        const m = /^[^ \t]*/.exec(body)!;
        directives.push({ name: m[0], args: body.slice(m[0].length), tokenIndex: tokens.length, line: l, column: c });
      }
      continue;
    }

    // Block comments
    if (ch === '/' && peekN(1) === '*') {
      advance(); advance();
      let closed = false;
      while (pos < source.length) {
        if (peek() === '*' && peekN(1) === '/') { advance(); advance(); closed = true; break; }
        advance();
      }
      // F-0741: an unclosed comment is reported at its opening `/*`, as Go
      // does ("comment not terminated"). Go block comments do not nest.
      if (!closed) errors.push(makeDiagnostic(UNTERMINATED_BLOCK_COMMENT, 'error', { file, line: l, column: c }));
      continue;
    }

    // Backtick-delimited struct tags
    if (ch === '`') {
      let val = '';
      advance(); // consume opening backtick
      while (pos < source.length && peek() !== '`') {
        val += advance();
      }
      // F-011: a raw string may span lines, so only end of file leaves it
      // unterminated.
      if (pos < source.length) advance(); // consume closing backtick
      else errors.push(makeDiagnostic(UNTERMINATED_STRING_LITERAL, 'error', { file, line: l, column: c }));
      add('backtick', val, l, c);
      continue;
    }

    // Three-char operators: <<=, >>= (not needed, but :=)
    if (ch === ':' && peekN(1) === '=') { advance(); advance(); add(':=', ':=', l, c); continue; }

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
    const singles = '(){}[];,.:+-*/%<>=&|^~!';
    if (singles.includes(ch as string)) {
      advance();
      add(ch as TokenType, ch, l, c);
      continue;
    }

    // String literal
    if (ch === '"') {
      let body = '';
      advance(); // consume opening quote
      // F-011: a Go interpreted string cannot span lines; one that reaches a
      // line break (escaped or not) or end of file is unterminated.
      while (pos < source.length && peek() !== '"' && peek() !== '\n') {
        if (peek() === '\\') {
          body += advance(); // backslash
          const esc = peek();
          if (esc === '\n' || esc === '') break;
          body += advance();
        } else {
          body += advance();
        }
      }
      if (peek() === '"') advance(); // consume closing quote
      else errors.push(makeDiagnostic(UNTERMINATED_STRING_LITERAL, 'error', { file, line: l, column: c }));
      // N-437: the body is decoded with Go's string-literal rules; an escape
      // Go refuses is refused here too.
      const dec = decodeGoStringBody(body);
      if (dec.error !== undefined) errors.push(makeDiagnostic(dec.error, 'error', { file, line: l, column: c }));
      add('string', dec.val, l, c);
      tokens[tokens.length - 1]!.bytes = dec.bytes;
      continue;
    }

    // Number (F-026): the whole glued [0-9A-Za-z_] run is one Go integer
    // literal, `0x` included (Go reads it as an integer, not a ByteString).
    if (/[0-9]/.test(ch)) {
      const text = source.slice(pos, scanNumberEnd(source, pos));
      while (pos < source.length && isNumberContinue(peek())) advance();
      const lit = parseIntLiteral('go', text);
      if (!lit) errors.push(makeDiagnostic(invalidIntegerLiteral('go', text), 'error', { file, line: l, column: c }));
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
// Name conversion: Go PascalCase → camelCase
// ---------------------------------------------------------------------------

/**
 * Convert a Go-style exported name to camelCase for the Rúnar AST.
 * e.g., "PubKeyHash" -> "pubKeyHash", "AddOutput" -> "addOutput"
 * Lowercase names pass through unchanged.
 */
function goToCamel(name: string): string {
  if (name.length === 0) return name;
  const first = name[0]!;
  if (first !== first.toUpperCase() || first === first.toLowerCase()) {
    // Already starts with lowercase (or non-letter)
    return name;
  }
  return first.toLowerCase() + name.slice(1);
}

// ---------------------------------------------------------------------------
// Type mapping: Go types → Rúnar types
// ---------------------------------------------------------------------------

const GO_TYPE_MAP: Record<string, string> = {
  Int: 'bigint', Bigint: 'bigint', BigintBig: 'bigint',
  Bool: 'boolean', bool: 'boolean', int64: 'bigint',
  ByteString: 'ByteString',
  PubKey: 'PubKey', Sig: 'Sig', Sha256: 'Sha256', Sha256Digest: 'Sha256',
  Ripemd160: 'Ripemd160', Ripemd160Hash: 'Ripemd160', Addr: 'Addr',
  SigHashPreimage: 'SigHashPreimage',
  RabinSig: 'RabinSig', RabinPubKey: 'RabinPubKey',
  Point: 'Point',
  P256Point: 'P256Point',
  P384Point: 'P384Point',
};

function mapGoType(name: string): string {
  // F-0738: own entries only; a plain-object index also finds inherited members
  // (`constructor`, `toString`, ...) and returned a function as a name.
  return (Object.hasOwn(GO_TYPE_MAP, name) ? GO_TYPE_MAP[name] : undefined) || name;
}

const PRIMITIVE_TYPES = new Set([
  'bigint', 'boolean', 'ByteString', 'PubKey', 'Sig', 'Sha256',
  'Ripemd160', 'Addr', 'SigHashPreimage', 'RabinSig', 'RabinPubKey',
  'Point', 'P256Point', 'P384Point', 'void',
]);

function makePrimitiveOrCustom(name: string): TypeNode {
  if (PRIMITIVE_TYPES.has(name)) {
    return { kind: 'primitive_type', name: name as PrimitiveTypeName };
  }
  return { kind: 'custom_type', name };
}

// ---------------------------------------------------------------------------
// Builtin mapping: Go PascalCase → Rúnar camelCase
// ---------------------------------------------------------------------------

export const GO_BUILTIN_MAP: Record<string, string> = {
  // the *Big peers of num2bin / bin2num. They lower to the SAME builtins as Num2Bin / Bin2Num, exactly as compilers/go has always done: the suffix names a different Go RUNTIME type (*big.Int, so the Go-side mock does not truncate), not a different Script operation. Six tiers fell through to the default rule and produced `num2BinBig` / `bin2NumBig`, names no builtin registry has (R-Bigint)
  Num2BinBig: 'num2bin',
  Bin2NumBig: 'bin2num',

  // the *Big peers of abs / gcd. Same rule as Num2BinBig / Bin2NumBig above: the suffix names a different Go RUNTIME type (*big.Int, so the Go-side mock does not narrow at MinInt64), not a different Script operation — OP_ABS and the gcd builtin are arbitrary-width after Genesis. These were mapped in ZERO tiers while `Abs(math.MinInt64)` and `Gcd(math.MinInt64, 0)` in packages/runar-go panic telling the author to use them, naming the .runar.go parser as the thing that lowers them
  AbsBig: 'abs',
  GcdBig: 'gcd',

  // Assertions
  Assert: 'assert',
  // Hashing
  Hash160: 'hash160', Hash256: 'hash256', Sha256: 'sha256', Sha256Hash: 'sha256', Ripemd160: 'ripemd160',
  // Signature verification
  CheckSig: 'checkSig', CheckMultiSig: 'checkMultiSig',
  CheckPreimage: 'checkPreimage', VerifyRabinSig: 'verifyRabinSig',
  // Post-quantum signature verification
  VerifyWOTS: 'verifyWOTS',
  VerifyWOTSPlus: 'verifyWOTSPlus',
  VerifySLHDSA_SHA2_128s: 'verifySLHDSA_SHA2_128s',
  VerifySLHDSA_SHA2_128f: 'verifySLHDSA_SHA2_128f',
  VerifySLHDSA_SHA2_192s: 'verifySLHDSA_SHA2_192s',
  VerifySLHDSA_SHA2_192f: 'verifySLHDSA_SHA2_192f',
  VerifySLHDSA_SHA2_256s: 'verifySLHDSA_SHA2_256s',
  VerifySLHDSA_SHA2_256f: 'verifySLHDSA_SHA2_256f',
  // Byte operations
  Num2Bin: 'num2bin', Bin2Num: 'bin2num', Int2Str: 'int2str',
  Cat: 'cat', Substr: 'substr', Split: 'split',
  Left: 'left', Right: 'right',
  Len: 'len', Pack: 'pack', Unpack: 'unpack',
  ReverseBytes: 'reverseBytes', ToByteString: 'toByteString',
  ToBool: 'bool',
  // Preimage extractors
  ExtractVersion: 'extractVersion',
  ExtractHashPrevouts: 'extractHashPrevouts',
  ExtractHashSequence: 'extractHashSequence',
  ExtractOutpoint: 'extractOutpoint',
  ExtractScriptCode: 'extractScriptCode',
  ExtractSequence: 'extractSequence',
  ExtractSigHashType: 'extractSigHashType',
  ExtractInputIndex: 'extractInputIndex',
  ExtractOutputs: 'extractOutputs',
  ExtractOutputHash: 'extractOutputHash',
  ExtractAmount: 'extractAmount',
  ExtractLocktime: 'extractLocktime',
  // Intent sub-covenant intrinsics (BSVM Phase 13)
  ExtractPrevOutputScript: 'extractPrevOutputScript',
  RequireOutputP2PKH: 'requireOutputP2PKH',
  CurrentBlockHeight: 'currentBlockHeight',
  ContinuationAmount: 'continuationAmount',
  // Output construction
  AddOutput: 'addOutput', AddRawOutput: 'addRawOutput', AddDataOutput: 'addDataOutput',
  GetStateScript: 'getStateScript',
  // Math builtins
  Abs: 'abs', Min: 'min', Max: 'max', Within: 'within',
  Safediv: 'safediv', Safemod: 'safemod', Clamp: 'clamp', Sign: 'sign',
  Pow: 'pow', MulDiv: 'mulDiv', PercentOf: 'percentOf', Sqrt: 'sqrt',
  Gcd: 'gcd', Divmod: 'divmod', Log2: 'log2',
  // EC builtins (secp256k1)
  EcAdd: 'ecAdd', EcMul: 'ecMul', EcMulGen: 'ecMulGen',
  EcNegate: 'ecNegate', EcOnCurve: 'ecOnCurve', EcModReduce: 'ecModReduce',
  EcEncodeCompressed: 'ecEncodeCompressed', EcMakePoint: 'ecMakePoint',
  EcPointX: 'ecPointX', EcPointY: 'ecPointY',
  // EC builtins (P-256 / secp256r1)
  P256Add: 'p256Add', P256Mul: 'p256Mul', P256MulGen: 'p256MulGen',
  P256Negate: 'p256Negate', P256OnCurve: 'p256OnCurve',
  P256EncodeCompressed: 'p256EncodeCompressed',
  VerifyECDSAP256: 'verifyECDSA_P256',
  // EC builtins (P-384 / secp384r1)
  VerifyECDSAP384: 'verifyECDSA_P384',
  // Baby Bear field arithmetic
  BbFieldAdd: 'bbFieldAdd', BbFieldSub: 'bbFieldSub',
  BbFieldMul: 'bbFieldMul', BbFieldInv: 'bbFieldInv',
  // Merkle proof verification
  MerkleRootSha256: 'merkleRootSha256', MerkleRootHash256: 'merkleRootHash256',
  // SHA-256 partial
  Sha256Compress: 'sha256Compress', Sha256Finalize: 'sha256Finalize',
};

/**
 * Known type names used for type cast detection.
 *
 * MUST stay disjoint from `GO_BUILTIN_MAP`. `Sha256` and `Ripemd160` are both
 * Rúnar type names and Rúnar builtin names, and the Go surface spells a cast
 * and a call identically — `runar.Sha256(x)`. While both names sat here the
 * cast branch ran first and `runar.Sha256(preimage)` unwrapped to an identity
 * binding: `assert(sha256(x) === digest)` compiled to `assert(x === digest)`,
 * with the digest in the locking script for anyone to read and push back.
 *
 * In call position the FUNCTION wins. `docs/formats/go.md` has documented
 * `runar.Sha256(data)` -> `sha256(data)` since the surface shipped, five of the
 * seven tiers already implemented it, and the cast reading loses nothing:
 * `Sha256` and `Ripemd160` are ByteString subtypes, so the conversion was an
 * identity on the value and a no-op on the bytes. Both names still resolve as
 * TYPES — that is `GO_TYPE_MAP`, consulted from type position only.
 *
 * The disjointness is asserted in `01-parse-go.test.ts`; adding a name to both
 * tables is what reintroduces the bug.
 */
export const GO_CAST_TYPES = new Set([
  'Int', 'Bigint', 'BigintBig', 'Bool', 'ByteString', 'PubKey', 'Sig',
  'Addr', 'SigHashPreimage', 'RabinSig', 'RabinPubKey',
  'Point', 'P256Point', 'P384Point',
]);

/**
 * BigintBig operator helpers → the Rúnar binary operator each one stands for.
 *
 * `runar.BigintBig` is `*big.Int` in packages/runar-go, and Go has no operator
 * overloading: `a < b` does not compile on two of them and `a == b` compiles
 * into POINTER IDENTITY, which is worse. So a `.runar.go` contract carrying
 * arbitrary-precision values spells its arithmetic as `runar.BigintBigLess(a, b)`
 * and the parser rewrites the call back into the operator. The emitted script is
 * identical to the one the operator itself produces — that is the point.
 *
 * This table has to agree with `bigintBigOpFor` in
 * compilers/go/frontend/parser_gocontract.go and with the eleven helpers in
 * packages/runar-go/runar.go. It lived ONLY in the Go compiler until R-Bigint:
 * the other six tiers parse `.runar.go` as well (frontend parity, no
 * exceptions) and rejected `bigintBigEqual` as an unknown function, which no
 * fixture had ever exercised.
 */
export const GO_BIGINTBIG_OPS: Record<string, string> = {
  BigintBigLess: '<',
  BigintBigLessEq: '<=',
  BigintBigGreater: '>',
  BigintBigGreaterEq: '>=',
  BigintBigEqual: '===',
  BigintBigNotEqual: '!==',
  BigintBigAdd: '+',
  BigintBigSub: '-',
  BigintBigMul: '*',
  BigintBigMod: '%',
  BigintBigDiv: '/',
};

function mapGoBuiltin(name: string): string {
  // F-0738: own entries only; a plain-object index also finds inherited members
  // (`constructor`, `toString`, ...) and returned a function as a name.
  if (Object.hasOwn(GO_BUILTIN_MAP, name) && GO_BUILTIN_MAP[name]) return GO_BUILTIN_MAP[name]!;
  // Default: lowercase first letter
  if (name.length === 0) return name;
  return name[0]!.toLowerCase() + name.slice(1);
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

/**
 * F-0187: the refusal for a contract function spelled like a `runar.`-qualified
 * call. The same sentence in all seven tiers.
 */
export function runarQualifiedCaptureMessage(fn: string, member: string): string {
  return `Contract function '${fn}' is spelled like 'runar.${member}' (ignoring case and underscores); a runar.-qualified call always names the runar package, never a contract function, so the call is ambiguous; rename the function.`;
}

class GoParser extends ParserCore<GoToken> {
  /**
   * The self-names set used by parsePostfixChain. Contains the current
   * receiver name so `c.Field` maps to `property_access`.
   */
  private selfNames = new Set<string>();

  /**
   * Name of the contract struct, used to verify receiver types.
   */
  private contractName = '';

  /** F-017: (source spelling, Rúnar name) of every declared identifier. */
  private declared: Array<[string, string]> = [];

  /** Convert a DECLARED identifier and record it for the F-017 collision rule
   *  (see `identifierCollisionMessage` in ./snake-to-camel.ts). */
  private declare(raw: string): string {
    const name = goToCamel(raw);
    this.declared.push([raw, name]);
    return name;
  }

  /** F-0272: source spelling of the current method's receiver ('' if none). */
  private receiverName = '';

  /**
   * F-0272: declare a parameter or local of the current method. A binding
   * whose Rúnar name equals the receiver's is refused at the binding: the
   * receiver set has no lexical scope, so a selector on that binding would
   * otherwise be read as a contract property.
   */
  private declareLocal(tok: GoToken): string {
    // F-0274: `true` / `false` are predeclared constants, not keywords, in Go;
    // a binding that shadows one would still be read as the literal.
    if (tok.value === 'true' || tok.value === 'false') {
      this.errors.push(makeDiagnostic(goPredeclaredShadowMessage(tok.value), 'error',
        { file: this.file, line: tok.line, column: tok.column }));
    }
    if (this.receiverName !== '' && tok.value !== '_' && goToCamel(tok.value) === goToCamel(this.receiverName)) {
      this.errors.push(makeDiagnostic(goReceiverShadowMessage(tok.value, this.receiverName), 'error',
        { file: this.file, line: tok.line, column: tok.column }));
    }
    return this.declare(tok.value);
  }

  /** F-0274: the name token of a binding; `true` / `false` are lexed as keywords. */
  private bindingName(): GoToken {
    const t = this.current();
    if (t.type === 'true' || t.type === 'false') return this.advance();
    return this.expect('ident');
  }

  /** F-0187: every `runar.<member>` expression reference, in source order. */
  private runarRefs: Array<{ member: string; loc: SourceLocation }> = [];

  /** N-093: every `//runar:` directive in the file, in source order. */
  directives: GoDirective[] = [];
  private consumedDirectives = new Set<GoDirective>();

  /**
   * N-093: the flag specs of the `//runar:sighash` directives attached to the
   * declaration starting at token `tokenIndex` (`null` for a malformed one).
   */
  private takeSighashDirectives(tokenIndex: number): Array<string | null> {
    const specs: Array<string | null> = [];
    for (const d of this.directives) {
      if (d.tokenIndex !== tokenIndex || d.name !== 'sighash') continue;
      this.consumedDirectives.add(d);
      specs.push(d.args.length === 0 || /^[ \t][A-Za-z0-9_| \t]*$/.test(d.args) ? d.args : null);
    }
    return specs;
  }

  /** N-093: refuse every directive that is unknown or attached to no func. */
  private reportStrayDirectives(): void {
    for (const d of this.directives) {
      if (this.consumedDirectives.has(d)) continue;
      const loc = { file: this.file, line: d.line, column: d.column };
      const msg = d.name === 'sighash' ? lostDirectiveMessage('@sighash') : unknownGoDirectiveMessage(d.name + d.args);
      this.errors.push(makeDiagnostic(msg, 'error', loc));
    }
  }

  /**
   * F-0274 round 2: a package-scope `const` / `var` / `type` / `func` whose
   * name is `true` or `false` shadows the predeclared constant for the whole
   * file, and every later `true` / `false` would still be read as the
   * literal. The parser skips package-scope `const` / `var`, so they are found
   * here by a token scan at brace depth 0. Inside a `( ... )` group a spec
   * starts at the group's first token, after `;`, and at the first token of a
   * line when Go would have inserted a semicolon there (the previous token is
   * an identifier, literal, `)`, `]` or `}`).
   */
  private checkPackageScopePredeclared(): void {
    const toks = this.tokens;
    const isName = (t: GoToken | undefined) => t !== undefined && (t.type === 'ident' || t.type === 'true' || t.type === 'false');
    const check = (t: GoToken | undefined) => {
      if (t !== undefined && (t.type === 'true' || t.type === 'false')) {
        this.errors.push(makeDiagnostic(goPredeclaredShadowMessage(t.value), 'error',
          { file: this.file, line: t.line, column: t.column }));
      }
    };
    const checkNames = (j: number) => {
      if (!isName(toks[j])) return;
      check(toks[j]);
      while (toks[j + 1]?.type === ',' && isName(toks[j + 2])) {
        j += 2;
        check(toks[j]);
      }
    };
    const endsStatement = (t: GoToken) =>
      ['ident', 'number', 'hexstring', 'string', 'backtick', 'true', 'false', ')', ']', '}'].includes(t.type);
    let depth = 0;
    for (let i = 0; i < toks.length; i++) {
      const t = toks[i]!;
      if (t.type === '{') depth++;
      else if (t.type === '}') depth--;
      if (depth !== 0) continue;
      if (t.type === 'func' && isName(toks[i + 1])) {
        check(toks[i + 1]);
        continue;
      }
      const isDecl = t.type === 'var' || t.type === 'type' || (t.type === 'ident' && t.value === 'const');
      if (!isDecl) continue;
      if (toks[i + 1]?.type !== '(') {
        checkNames(i + 1);
        continue;
      }
      let pd = 1;
      let specStart = true;
      for (let j = i + 2; j < toks.length && pd > 0; j++) {
        const u = toks[j]!;
        const prev = toks[j - 1]!;
        if (pd === 1 && (specStart || (u.line > prev.line && endsStatement(prev)))) checkNames(j);
        specStart = false;
        if (u.type === '(') pd++;
        else if (u.type === ')') pd--;
        else if (u.type === ';' && pd === 1) specStart = true;
        i = j;
      }
    }
  }

  /**
   * F-0717: refuse a line that starts by continuing the line above, and a
   * statement on the line of the `}` before it. F-0793, F-0038: refuse `const`
   * and `var (` inside a method.
   */
  private checkLineBreaks(): void {
    const ends = ['ident', 'number', 'hexstring', 'string', 'true', 'false', ')', ']', '}'];
    const goesOn = ['+', '-', '*', '/', '%', '&', '|', '^', '<<', '>>', '&&', '||', '==', '!=', '<', '<=', '>', '>=', '.', ',', '(', '[', '{', '=', ':=', '+=', '-=', '*=', '/=', '%=', '++', '--'];
    let depth = 0;
    const calls: boolean[] = []; // per open `(` or `[`: is it a call's, whose missing `,` parseArguments refuses
    for (let i = 0; i < this.tokens.length; i++) {
      const t = this.tokens[i]!;
      const prev = this.tokens[i - 1];
      if (t.type === '(' || t.type === '[') calls.push(t.type === '(' && prev?.type === 'ident');
      const closes = (t.type === ')' || t.type === ']') && calls.pop() !== true && depth > 0;
      if (prev !== undefined && t.line > prev.line && ends.includes(prev.type) && (goesOn.includes(t.type) || closes)) {
        this.errors.push(makeDiagnostic(GO_LINE_BREAK, 'error', { file: this.file, line: t.line, column: t.column }));
      }
      const word = /^[a-z]+$/.test(t.type) && !['number', 'string', 'hexstring', 'backtick', 'eof'].includes(t.type);
      const refused = prev?.type === 'return' && t.line > prev.line && !['}', ';', 'eof'].includes(t.type) ? GO_RETURN_LINE_BREAK
        : depth > 0 && t.type === 'ident' && t.value === 'const' ? GO_LOCAL_CONST
        : depth > 0 && prev?.type === 'var' && t.type === '(' ? GO_VAR_GROUP
        : prev?.type === '}' && t.line === prev.line && word && t.type !== 'else' ? GO_GLUED_STATEMENTS
        : undefined;
      if (refused !== undefined) {
        this.errors.push(makeDiagnostic(refused, 'error', { file: this.file, line: t.line, column: t.column }));
      }
      if (t.type === '{') depth++;
      else if (t.type === '}') depth--;
    }
  }

  parse(): ParseResult {
    this.checkPackageScopePredeclared();
    this.checkLineBreaks();
    // Skip `package contract`
    if (this.current().type === 'package') {
      this.advance();
      if (this.current().type === 'ident') this.advance();
      while (this.current().type === ';') this.advance();
    }

    // Skip `import runar "..."`
    this.skipImports();

    const structs: Array<ReturnType<GoParser['parseStructDecl']>> = [];
    const funcs: Array<ReturnType<GoParser['parseFuncDecl']>> = [];

    // Parse top-level declarations
    while (this.current().type !== 'eof') {
      const t = this.current();
      if (t.type === ';') {
        this.advance();
      } else if (t.type === 'type' && this.tokens[this.pos + 2]?.type === 'struct') {
        structs.push(this.parseStructDecl());
      } else if (t.type === 'func') {
        funcs.push(this.parseFuncDecl());
      } else if (t.type === 'type' || t.type === 'var' || (t.type === 'ident' && t.value === 'const')) {
        this.skipIgnoredDecl();
      } else {
        this.refuseNonDeclaration();
      }
    }
    this.reportStrayDirectives();

    // F-010: the contract is THE struct embedding a Rúnar base class — never
    // "the last struct in the file". Any other struct is ignored, and a
    // method whose receiver is not the contract type is refused: before this
    // rule an exported method on a helper type became a public entry point.
    const contracts = structs.filter(s => s.embedsBase);
    const contractStruct = contracts[0];
    if (contractStruct === undefined) {
      this.errors.push(makeDiagnostic(goNoContractMessage(), 'error'));
      return { contract: null, errors: this.errors };
    }
    for (const extra of contracts.slice(1)) {
      this.errors.push(makeDiagnostic(goMultipleContractsMessage(contractStruct.name, extra.name), 'error'));
    }
    this.contractName = contractStruct.name;
    const parentClass = contractStruct.parentClass;
    const properties: PropertyNode[] = [...contractStruct.properties];
    const methods: MethodNode[] = [];
    for (const f of funcs) {
      if (f.receiverType !== null && f.receiverType !== this.contractName) {
        this.errors.push(makeDiagnostic(
          goForeignReceiverMessage(f.goName, f.receiverType, this.contractName), 'error', f.method.sourceLocation));
        continue;
      }
      // N-018: a free `init`/`main` is not an ordinary private helper. Real
      // Go reserves both names for the package initializer / entry point,
      // which can never be called as a function; the Go/Rust/Python/Java
      // tiers already skip it here (see their equivalent loop).
      if (f.receiverType === null && (f.goName === 'init' || f.goName === 'main')) {
        continue;
      }
      if (f.method.name === 'init' && f.goName !== 'init' && f.method.params.length === 0) {
        this.errors.push(makeDiagnostic(INIT_EXPORTED_MESSAGE, 'error', f.method.sourceLocation));
        continue;
      }
      methods.push(f.method);
    }

    // Process init() method: extract property initializers
    const finalMethods: MethodNode[] = [];
    for (const m of methods) {
      if (m.name === 'init' && m.params.length === 0) {
        // Extract property assignments as initializers
        for (const stmt of m.body) {
          if (stmt.kind === 'assignment' && stmt.target.kind === 'property_access') {
            const propName = stmt.target.property;
            const i = properties.findIndex((p) => p.name === propName);
            if (i >= 0) {
              properties[i] = { ...properties[i]!, initializer: stmt.value };
              continue;
            }
          }
          this.errors.push(makeDiagnostic(INIT_STATEMENT_MESSAGE, 'error', stmt.sourceLocation));
        }
      } else {
        finalMethods.push(m);
      }
    }

    // Build auto-generated constructor, anchored at the contract's `struct`
    // keyword (N-490), not a fake 1:0.
    const loc: SourceLocation = contractStruct.structLoc;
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
      name: this.contractName || 'UnnamedContract',
      parentClass,
      properties,
      constructor: constructorNode,
      methods: finalMethods,
      sourceFile: this.file,
    };

    this.checkRunarQualifiedCapture(funcs.map((f) => f.goName));

    const collision = identifierCollisionMessage(this.declared);
    if (collision !== null) {
      this.errors.push(makeDiagnostic(collision, 'error'));
    }

    return { contract, errors: this.errors };
  }

  /**
   * F-0187: a `runar.`-qualified call never binds a contract function. In Go,
   * `runar.X` can only be the runar package's `X`, but the parsers drop the
   * qualifier, so a contract function spelled `X` captured the call in some
   * tiers (`runar.PubKey(a)` next to `func PubKey`, `runar.Bn254FieldNegP`
   * next to `func Bn254FieldNegP`) and not in others. Refuse every such pair,
   * comparing names ignoring case and underscores. A name spelled like a
   * built-in is left to F-0033's validator rule, which already refuses it.
   */
  private checkRunarQualifiedCapture(funcNames: string[]): void {
    const funcs = new Map<string, string>();
    for (const name of funcNames) {
      const key = builtinLookalikeKey(name);
      if (!funcs.has(key)) funcs.set(key, name);
    }
    const reported = new Set<string>();
    for (const ref of this.runarRefs) {
      const key = builtinLookalikeKey(ref.member);
      const fn = funcs.get(key);
      if (fn === undefined || reported.has(key) || isBuiltinLookalikeName(ref.member)) continue;
      reported.add(key);
      this.errors.push(makeDiagnostic(runarQualifiedCaptureMessage(fn, ref.member), 'error', ref.loc));
    }
  }

  // -----------------------------------------------------------------------
  // Import skipping
  // -----------------------------------------------------------------------

  /**
   * F-0256: consume one package-scope `const` / `var` / non-contract `type`
   * declaration, up to a `;` or a line break where Go inserts one. A
   * declaration that starts inside it means that it is unfinished: that is
   * refused, or the declaration would vanish with it.
   */
  private skipIgnoredDecl(): void {
    const first = this.advance();
    let prev = first;
    let depth = 0;
    for (;;) {
      const t = this.current();
      const complete = prev !== first &&
        ['ident', 'number', 'hexstring', 'string', 'backtick', 'true', 'false', ')', ']', '}'].includes(prev.type);
      if (depth === 0 && complete && t.line > prev.line) return;
      const closes = t.type === ')' || t.type === ']' || t.type === '}';
      if (t.type === 'eof' || (depth === 0 && (closes || t.type === ';'))) {
        if (depth > 0 || !complete) this.refuseUnfinishedDecl(first);
        return;
      }
      if (this.startsFuncDecl() || (depth === 0 && (['type', 'var', 'import', 'package'].includes(t.type) ||
          (t.type === 'ident' && t.value === 'const')))) {
        this.refuseUnfinishedDecl(first);
        return;
      }
      if (t.type === '(' || t.type === '[' || t.type === '{') depth++;
      else if (closes) depth--;
      prev = this.advance();
    }
  }

  /** F-0256: at `func Name` or `func (...) Name(`, which only a declaration has. */
  private startsFuncDecl(): boolean {
    if (this.current().type !== 'func') return false;
    let i = this.pos + 1;
    if (this.tokens[i]?.type === '(') {
      let depth = 0;
      do {
        const type = this.tokens[i]?.type;
        if (type === undefined || type === 'eof') return false;
        if (type === '(') depth++;
        else if (type === ')') depth--;
        i++;
      } while (depth > 0);
      return this.tokens[i]?.type === 'ident' && this.tokens[i + 1]?.type === '(';
    }
    return this.tokens[i]?.type === 'ident';
  }

  private refuseUnfinishedDecl(first: GoToken): void {
    const t = this.current();
    this.errors.push(makeDiagnostic(
      `unexpected ${t.value || 'end of file'} in the ${first.value} declaration at line ${first.line}`, 'error', this.loc()));
  }

  /**
   * F-0256: the current token begins no top-level declaration. Report it, as
   * go/parser does, and resume at the next one. It used to be skipped, so a
   * stray `}` ended a method early and the statements after it, a signature
   * check included, vanished.
   */
  private refuseNonDeclaration(): void {
    this.errors.push(makeDiagnostic(`expected declaration, found ${this.current().value}`, 'error', this.loc()));
    do {
      this.advance();
    } while (!['func', 'type', 'var', 'eof'].includes(this.current().type) &&
      !(this.current().type === 'ident' && this.current().value === 'const'));
  }

  private skipImports(): void {
    while (this.current().type === 'import') {
      this.advance();
      if (this.current().type === '(') {
        // import ( ... )
        this.advance();
        while (this.current().type !== ')' && this.current().type !== 'eof') {
          this.advance();
        }
        if (this.current().type === ')') this.advance();
      } else {
        // import runar "..."
        // Could be: import ident "string"
        if (this.current().type === 'ident' || this.current().type === '.') this.advance();
        if (this.current().type === 'string' || this.current().type === 'hexstring') this.advance();
      }
      while (this.current().type === ';') this.advance();
    }
  }

  // -----------------------------------------------------------------------
  // Struct declaration
  // -----------------------------------------------------------------------

  /**
   * F-0273: refuse every embedded field of a contract struct that is not
   * exactly `runar.<Base>` by value. A stateful base under a second import
   * name, an alias or a dot import compiled as a stateless contract. The parser
   * is at the first token of the body and does not move. A struct without a
   * base is left alone: it is not the contract (F-010).
   */
  private refuseOtherEmbeds(): void {
    const toks = this.tokens;
    const type = (i: number): string => toks[i]?.type ?? 'eof';
    // A field ends where Go puts a `;`: at the line break after such a token.
    const breaks = (i: number): boolean => toks[i]!.line > toks[i - 1]!.line &&
      ['ident', 'number', 'hexstring', 'string', 'backtick', 'true', 'false', ')', ']', '}'].includes(type(i - 1));
    const ends = (i: number): boolean => ['eof', ';', '}', 'string', 'backtick'].includes(type(i)) || breaks(i);
    const isBase = (i: number): boolean => toks[i]?.value === 'runar' && type(i + 1) === '.' &&
      ['SmartContract', 'StatefulSmartContract', 'UnsafeSmartContract'].includes(toks[i + 2]?.value ?? '');
    const refused: SourceLocation[] = [];
    let hasBase = false;
    let i = this.pos;
    while (type(i) !== '}' && type(i) !== 'eof') {
      if (type(i) === ';') { i++; continue; }
      const start = i;
      let embedded = true; // or no field at all
      if (type(i) === 'backtick' || type(i) === 'string') {
        embedded = false; // the tag of an embedded base
      } else if (type(i) === '*' && isBase(i + 1)) {
        hasBase = true;
        embedded = false; // goPointerBaseMessage
      } else if (type(i) === 'ident' && type(i + 1) === '.') {
        const base = isBase(i);
        hasBase ||= base;
        embedded = !base || !ends(i + 3);
      } else if (type(i) === 'ident') {
        // `Name[int]` is embedded, `Name [2]int` is not.
        let end = i + 1;
        if (type(end) === '[' && !breaks(end)) {
          while (type(end) !== ']' && type(end) !== '}' && type(end) !== 'eof') end++;
          if (type(end) === ']') end++;
        }
        embedded = ends(end);
      }
      if (embedded) refused.push({ file: this.file, line: toks[start]!.line, column: toks[start]!.column });
      for (let depth = 0; type(i) !== 'eof';) {
        if (embedded && isBase(i)) hasBase = true; // `(runar.<Base>)`
        if ('([{'.includes(type(i))) depth++;
        else if (')]}'.includes(type(i))) depth--;
        i++;
        if (depth <= 0 && (type(i) === ';' || type(i) === '}' || type(i) === 'eof' || breaks(i))) break;
      }
    }
    if (hasBase) for (const loc of refused) this.errors.push(makeDiagnostic(GO_EMBEDDED_FIELD, 'error', loc));
  }

  private parseStructDecl(): {
    name: string;
    parentClass: 'SmartContract' | 'StatefulSmartContract' | 'UnsafeSmartContract';
    properties: PropertyNode[];
    /** F-010: embeds runar.SmartContract / StatefulSmartContract / UnsafeSmartContract. */
    embedsBase: boolean;
    /** N-490: the `struct` keyword, where the synthesized constructor is anchored. */
    structLoc: SourceLocation;
  } {
    this.expect('type');
    const nameToken = this.expect('ident');
    const name = nameToken.value;
    const structToken = this.expect('struct');
    const structLoc: SourceLocation = { file: this.file, line: structToken.line, column: structToken.column };
    this.expect('{');

    let parentClass: 'SmartContract' | 'StatefulSmartContract' | 'UnsafeSmartContract' = 'SmartContract';
    let embedsBase = false;
    this.refuseOtherEmbeds();
    // F-0742: the first recognized base embedding, to refuse a second one.
    let firstBase: string | null = null;
    const properties: PropertyNode[] = [];

    while (this.current().type !== '}' && this.current().type !== 'eof') {
      const propLoc = this.loc();

      // Check for embedded type: runar.SmartContract /
      // runar.StatefulSmartContract / runar.UnsafeSmartContract
      if (this.current().type === 'ident' && this.current().value === 'runar' &&
          this.tokens[this.pos + 1]?.type === '.') {
        this.advance(); // skip 'runar'
        this.advance(); // skip '.'
        const embedName = this.expect('ident').value;
        if (embedName === 'StatefulSmartContract') {
          parentClass = 'StatefulSmartContract';
        } else if (embedName === 'UnsafeSmartContract') {
          parentClass = 'UnsafeSmartContract';
        }
        if (embedName === 'SmartContract' || embedName === 'StatefulSmartContract' ||
            embedName === 'UnsafeSmartContract') {
          embedsBase = true;
          if (firstBase !== null) {
            this.errors.push(makeDiagnostic(goSecondBaseMessage(firstBase, embedName), 'error', propLoc));
          } else {
            firstBase = embedName;
          }
        }
        continue;
      }

      // F-0273: a pointer embedding of a base is refused. It counts as the base
      // from here on, so the refusal is the only diagnostic for it.
      if (this.current().type === '*' && this.tokens[this.pos + 1]?.value === 'runar' &&
          this.tokens[this.pos + 2]?.type === '.') {
        const base = this.tokens[this.pos + 3]?.value;
        if (base === 'SmartContract' || base === 'StatefulSmartContract' || base === 'UnsafeSmartContract') {
          for (let i = 0; i < 4; i++) this.advance();
          this.errors.push(makeDiagnostic(goPointerBaseMessage(base), 'error', propLoc));
          parentClass = base;
          embedsBase = true;
          continue;
        }
      }

      // Property: Name Type [`runar:"readonly"`]
      // Handle comma-separated field names: X, Y runar.Bigint
      const fieldNames: string[] = [];
      fieldNames.push(this.expect('ident').value);

      while (this.current().type === ',') {
        this.advance();
        fieldNames.push(this.expect('ident').value);
      }

      // Parse type
      const propType = this.parseGoType();

      // Check for struct tag. The `runar` key holds comma-separated options
      // (N-093): `readonly`, and `embedAlways` — the native spelling of the
      // `@embedAlways` directive — in any order.
      let readonly = false;
      let embedAlways = false;
      if (this.current().type === 'backtick') {
        const tagValue = this.current().value;
        const options = runarTagOptions(tagValue);
        if (options === null) this.errors.push(makeDiagnostic(unsupportedStructTagMessage(tagValue), 'error', this.loc()));
        else {
          readonly = options.includes('readonly');
          embedAlways = options.includes('embedAlways');
        }
        this.advance();
      } else if (this.current().type === 'string') {
        // F-0425: a double-quoted tag is refused: the compilers read it differently.
        this.errors.push(makeDiagnostic(QUOTED_STRUCT_TAG, 'error', this.loc()));
        this.advance();
      }

      for (const fieldName of fieldNames) {
        properties.push({
          kind: 'property',
          name: this.declare(fieldName),
          type: propType,
          readonly,
          ...(embedAlways ? { embedAlways: true } : {}),
          sourceLocation: propLoc,
        });
      }
    }
    this.expect('}');

    return { name, parentClass, properties, embedsBase, structLoc };
  }

  // -----------------------------------------------------------------------
  // Type parsing
  // -----------------------------------------------------------------------

  private parseGoType(): TypeNode {
    // Handle runar.TypeName
    if (this.current().type === 'ident' && this.current().value === 'runar' &&
        this.tokens[this.pos + 1]?.type === '.') {
      this.advance(); // skip 'runar'
      this.advance(); // skip '.'
      const typeName = this.expect('ident').value;
      const mapped = mapGoType(typeName);
      return makePrimitiveOrCustom(mapped);
    }

    // Handle bare types: bool, int, etc.
    if (this.current().type === 'ident') {
      const typeName = this.advance().value;
      const mapped = mapGoType(typeName);
      return makePrimitiveOrCustom(mapped);
    }

    // Handle array types: [N]Type
    if (this.current().type === '[') {
      this.advance();
      // F-0740: range-check the exact value before it becomes a number. The
      // token holds the exact decimal value, but parseInt rounded anything
      // beyond 2^53, and an oversized length reached the fixed-array
      // expansion. The bound is the Go tier's (math.MaxInt32, F-0277).
      const dim = this.expect('number');
      this.expect(']');
      const element = this.nest.nested(this.loc(), () => this.parseGoType());
      if (dim.type === 'number' && BigInt(dim.value) > 2147483647n) {
        this.errors.push(makeDiagnostic(
          `array length ${dim.value} is out of range for a compile-time integer (maximum 2147483647)`,
          'error',
          { file: this.file, line: dim.line, column: dim.column },
        ));
        return { kind: 'custom_type', name: 'unknown' };
      }
      return { kind: 'fixed_array_type', element, length: parseInt(dim.value, 10) };
    }

    // Fallback
    this.advance();
    return { kind: 'custom_type', name: 'unknown' };
  }

  // -----------------------------------------------------------------------
  // Function/method declaration
  // -----------------------------------------------------------------------

  /**
   * Parse one `func` declaration. `receiverType` is the receiver's type name
   * (`*` stripped) or null for a free function; `parse()` checks it against
   * the contract struct once the whole file has been read (F-010).
   */
  private parseFuncDecl(): { method: MethodNode; goName: string; receiverType: string | null } {
    const location = this.loc();
    // N-093: the `//runar:sighash` directives directly above this func.
    const funcTokenIndex = this.pos;
    this.expect('func');

    // Check for receiver: (c *Type)
    let hasReceiver = false;
    let recvName = '';
    let receiverType: string | null = null;

    if (this.current().type === '(') {
      // This is a method with a receiver
      this.advance(); // '('
      recvName = this.expect('ident').value;
      // Skip '*'
      if (this.current().type === '*') this.advance();
      // Type name. An unnamed receiver `(Type)` has only the type.
      receiverType = '';
      if (this.current().type === 'ident') {
        receiverType = this.advance().value;
      } else if (this.current().type === ')') {
        receiverType = recvName;
        recvName = '';
      }
      this.expect(')');
      hasReceiver = true;
    }

    // Method/function name
    const funcName = this.expect('ident').value;

    // Set receiver name for this method
    if (hasReceiver) {
      this.selfNames = new Set([recvName]);
    } else {
      this.selfNames = new Set();
    }
    this.receiverName = recvName;

    // Parameters
    this.expect('(');
    const params: ParamNode[] = [];
    while (this.current().type !== ')' && this.current().type !== 'eof') {
      // Handle grouped params: x, y runar.Bigint
      const paramNames: GoToken[] = [];
      paramNames.push(this.bindingName());

      while (this.current().type === ',') {
        // Peek ahead: is this another param name followed by a type, or a new param group?
        // If next token after comma is an ident and the one after that is a comma or ')' or runar, it's still names.
        // If next token after comma is an ident and then '.', it's a new param group (runar.Type).
        const savedPos = this.pos;
        this.advance(); // skip ','

        // Check if this looks like a type (runar.X or bare type)
        if (this.current().type === 'ident') {
          const lookahead1 = this.tokens[this.pos + 1];
          if (lookahead1 && lookahead1.type === '.') {
            // This could be runar.Type for a new param, or more names followed by runar.Type
            // Look further: if after runar.Type there's a comma or ), it's a type for the group
            // If the current ident is 'runar', this is a type
            if (this.current().value === 'runar') {
              // This is the type for the current group - don't consume
              this.pos = savedPos;
              break;
            }
            // Otherwise it's another param name
            paramNames.push(this.expect('ident'));
          } else if (lookahead1 && (lookahead1.type === ',' || lookahead1.type === ')')) {
            // identifier followed by comma or ) — could be more names without type yet
            // but in Go, this means it's another name in the same group
            paramNames.push(this.expect('ident'));
          } else {
            // identifier followed by something else — could be a name with a following type
            // Check if after this ident, the next token is runar/type-ish or comma
            // Since we're looking at simple patterns, assume it's another name if followed by a known Go keyword type
            paramNames.push(this.expect('ident'));
          }
        } else {
          // Not an ident after comma — restore and break
          this.pos = savedPos;
          break;
        }
      }

      // Parse type
      const pType = this.parseGoType();

      for (const pTok of paramNames) {
        params.push({ kind: 'param', name: this.declareLocal(pTok), type: pType });
      }

      if (this.current().type === ',') this.advance();
    }
    this.expect(')');

    // Optional return type
    let returnType: TypeNode | undefined;
    if (this.current().type !== '{') {
      // The AST keeps no return type: could be runar.Bigint, bool, etc.
      // N-331 refuses an unknown name.
      // N-332: an exported method with a receiver is a public entry point.
      const isEntryPoint = hasReceiver && funcName.length > 0 &&
        funcName[0]! === funcName[0]!.toUpperCase() && funcName[0]! !== funcName[0]!.toLowerCase();
      const rt = this.parseGoType();
      checkReturnType(rt, funcName, location, this.errors, isEntryPoint);
      // D12 FE-F4: kept on the method for the type checker.
      returnType = declaredReturnType(rt);
    }

    // Body
    this.expect('{');
    const body: Statement[] = [];
    while (this.current().type !== '}' && this.current().type !== 'eof') {
      body.push(this.parseStatement());
      this.skipStatementSeparators();
    }
    this.expect('}');

    // Determine visibility: capitalized = public, lowercase = private
    const isExported = funcName.length > 0 && funcName[0]! === funcName[0]!.toUpperCase() &&
                       funcName[0]! !== funcName[0]!.toLowerCase();
    let visibility: 'public' | 'private' = isExported ? 'public' : 'private';

    // Standalone functions are always private
    if (!hasReceiver) {
      visibility = 'private';
    }

    // Convert method name from Go PascalCase to Rúnar camelCase
    const name = this.declare(funcName);

    const sighash = resolveNativeSighash(name, visibility === 'public', this.takeSighashDirectives(funcTokenIndex));
    if (sighash && 'error' in sighash) {
      this.errors.push(makeDiagnostic(sighash.error, 'error', location));
    }

    return {
      method: {
        kind: 'method',
        name,
        params,
        body,
        visibility,
        ...(sighash && 'value' in sighash ? { sighashType: sighash.value } : {}),
        ...(returnType !== undefined ? { returnType } : {}),
        sourceLocation: location,
      },
      goName: funcName,
      receiverType,
    };
  }

  // -----------------------------------------------------------------------
  // Statement parsing
  // -----------------------------------------------------------------------

  private parseStatement(): Statement {
    return this.nest.nested(this.loc(), () => this.parseStatementInner());
  }

  /**
   * N-154: a `;` that ends a statement on the same line separates it from
   * the next one (`a := 1; b := 2`, `runar.Assert(x);`), as go/parser
   * accepts. Any other `;` — after another `;`, or on a later line than the
   * statement it would end (where Go has already inserted one) — is an
   * EMPTY statement, which stays refused (N-153). Called only between the
   * statements of a block, never in a `for` header.
   */
  private skipStatementSeparators(): void {
    const before = this.tokens[this.pos - 1];
    const next = this.current();
    if (before !== undefined && before.line === next.line && !['{', '}', ';'].includes(before.type)
      && !['}', ';', 'eof'].includes(next.type)) {
      this.errors.push(makeDiagnostic(GO_GLUED_STATEMENTS, 'error', this.loc()));
    }
    while (this.current().type === ';') {
      const prev = this.tokens[this.pos - 1];
      const separates = prev !== undefined && prev.type !== '{' && prev.type !== ';' && prev.line === this.current().line;
      if (!separates) {
        this.errors.push(makeDiagnostic(`Unexpected token in expression: ';'`, 'error', this.loc()));
      }
      this.advance();
    }
  }

  private parseStatementInner(): Statement {
    const location = this.loc();

    // N-153: a `{` cannot start a statement. Rúnar has no block statement,
    // and reading it as a brace composite literal accepted `{ x, f(x) }`
    // (not Go) while refusing real Go blocks for unrelated reasons. Refuse
    // it and skip the balanced braces. Composite literals in expression
    // position are unaffected.
    if (this.current().type === '{') {
      this.errors.push(makeDiagnostic(`Unexpected token in expression: '{'`, 'error', location));
      let depth = 0;
      do {
        const t = this.advance().type;
        if (t === '{') depth++;
        else if (t === '}') depth--;
      } while (depth > 0 && this.current().type !== 'eof');
      return { kind: 'expression_statement', expression: { kind: 'bigint_literal', value: 0n }, sourceLocation: location };
    }

    // return
    if (this.current().type === 'return') {
      this.advance();
      // Return value is optional; if the next token is '}' (or, N-154, a
      // `;` separator) there's no value
      const value = this.current().type !== '}' && this.current().type !== ';' ? this.parseExpression() : undefined;
      return { kind: 'return_statement', value, sourceLocation: location };
    }

    // if
    if (this.current().type === 'if') {
      return this.parseIfStatement();
    }

    // for
    if (this.current().type === 'for') {
      return this.parseForStatement();
    }

    // var declaration: var name Type = expr, or var name = expr. A `const` was
    // refused by checkLineBreaks and is read as a `var`.
    if (this.current().type === 'var' || (this.current().type === 'ident' && this.current().value === 'const')) {
      this.advance();
      const varName = this.declareLocal(this.bindingName());
      const varType = this.current().type === '=' ? undefined : this.parseGoType();
      this.expect('=');
      const init = this.parseExpression();
      return {
        kind: 'variable_decl',
        name: varName,
        type: varType,
        mutable: true,
        init,
        sourceLocation: location,
      };
    }

    // Short variable declaration: name := expr
    // We need to distinguish: ident := expr  vs  expr (which starts with ident)
    const declType = this.current().type;
    if ((declType === 'ident' || declType === 'true' || declType === 'false') && this.tokens[this.pos + 1]?.type === ':=') {
      const varName = this.declareLocal(this.advance());
      this.advance(); // skip ':='
      const init = this.parseExpression();
      return {
        kind: 'variable_decl',
        name: varName,
        mutable: true,
        init,
        sourceLocation: location,
      };
    }

    // Expression statement (including assignments, inc/dec, calls)
    const expr = this.parseExpression();

    // Assignment: expr = expr
    if (this.current().type === '=') {
      this.advance();
      const value = this.parseExpression();
      return { kind: 'assignment', target: expr, value, sourceLocation: location };
    }

    // Compound assignments: +=, -=, *=, /=, %=
    if (this.current().type === '+=') {
      this.advance();
      const rhs = this.parseExpression();
      return {
        kind: 'assignment',
        target: expr,
        value: { kind: 'binary_expr', op: '+', left: expr, right: rhs },
        sourceLocation: location,
      };
    }
    if (this.current().type === '-=') {
      this.advance();
      const rhs = this.parseExpression();
      return {
        kind: 'assignment',
        target: expr,
        value: { kind: 'binary_expr', op: '-', left: expr, right: rhs },
        sourceLocation: location,
      };
    }
    if (this.current().type === '*=') {
      this.advance();
      const rhs = this.parseExpression();
      return {
        kind: 'assignment',
        target: expr,
        value: { kind: 'binary_expr', op: '*', left: expr, right: rhs },
        sourceLocation: location,
      };
    }
    if (this.current().type === '/=') {
      this.advance();
      const rhs = this.parseExpression();
      return {
        kind: 'assignment',
        target: expr,
        value: { kind: 'binary_expr', op: '/', left: expr, right: rhs },
        sourceLocation: location,
      };
    }
    if (this.current().type === '%=') {
      this.advance();
      const rhs = this.parseExpression();
      return {
        kind: 'assignment',
        target: expr,
        value: { kind: 'binary_expr', op: '%', left: expr, right: rhs },
        sourceLocation: location,
      };
    }

    // Postfix ++ / -- as statements
    if (this.current().type === '++') {
      this.advance();
      return {
        kind: 'expression_statement',
        expression: { kind: 'increment_expr', operand: expr, prefix: false },
        sourceLocation: location,
      };
    }
    if (this.current().type === '--') {
      this.advance();
      return {
        kind: 'expression_statement',
        expression: { kind: 'decrement_expr', operand: expr, prefix: false },
        sourceLocation: location,
      };
    }

    return { kind: 'expression_statement', expression: expr, sourceLocation: location };
  }

  private parseIfStatement(): Statement {
    const location = this.loc();
    this.expect('if');

    // Go if condition has no parentheses
    const condition = this.parseExpression();
    this.expect('{');
    const thenBranch: Statement[] = [];
    while (this.current().type !== '}' && this.current().type !== 'eof') {
      thenBranch.push(this.parseStatement());
      this.skipStatementSeparators();
    }
    const thenClose = this.expect('}');

    let elseBranch: Statement[] | undefined;
    if (this.current().type === 'else') {
      // F-0743: Go ends the if statement at a line break after `}`.
      const elseTok = this.current();
      if (elseTok.line !== thenClose.line) {
        this.errors.push(makeDiagnostic(goElseNewlineMessage(), 'error',
          { file: this.file, line: elseTok.line, column: elseTok.column }));
      }
      this.advance();
      if (this.current().type === 'if') {
        // else if — parse as nested if_statement in the else branch
        elseBranch = [this.nest.nested(this.loc(), () => this.parseIfStatement())];
      } else {
        this.expect('{');
        elseBranch = [];
        while (this.current().type !== '}' && this.current().type !== 'eof') {
          elseBranch.push(this.parseStatement());
          this.skipStatementSeparators();
        }
        this.expect('}');
      }
    }

    return { kind: 'if_statement', condition, then: thenBranch, else: elseBranch, sourceLocation: location };
  }

  private parseForStatement(): Statement {
    const location = this.loc();
    this.expect('for');

    // Init: i := 0 (or var i int = 0)
    let initStmt: Statement;
    if (this.current().type === 'var') {
      initStmt = this.parseStatement();
    } else {
      // Short variable declaration: name := expr
      const initName = this.declareLocal(this.bindingName());
      this.expect(':=');
      const initValue = this.parseExpression();
      initStmt = {
        kind: 'variable_decl',
        name: initName,
        mutable: true,
        init: initValue,
        sourceLocation: location,
      };
    }

    this.expect(';');

    // Condition
    const condition = this.parseExpression();
    this.expect(';');

    // Update: i++ or i-- or expr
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
    } else if (this.current().type === '+=') {
      this.advance();
      const rhs = this.parseExpression();
      update = {
        kind: 'assignment',
        target: updateExpr,
        value: { kind: 'binary_expr', op: '+', left: updateExpr, right: rhs },
        sourceLocation: location,
      };
    } else if (this.current().type === '-=') {
      this.advance();
      const rhs = this.parseExpression();
      update = {
        kind: 'assignment',
        target: updateExpr,
        value: { kind: 'binary_expr', op: '-', left: updateExpr, right: rhs },
        sourceLocation: location,
      };
    } else {
      update = { kind: 'expression_statement', expression: updateExpr, sourceLocation: location };
    }

    this.expect('{');
    const body: Statement[] = [];
    while (this.current().type !== '}' && this.current().type !== 'eof') {
      body.push(this.parseStatement());
      this.skipStatementSeparators();
    }
    this.expect('}');

    return {
      kind: 'for_statement',
      init: initStmt as any, // VariableDeclStatement
      condition,
      update,
      body,
      sourceLocation: location,
    };
  }

  // -----------------------------------------------------------------------
  // Expression parsing — ParserCore abstract methods
  // -----------------------------------------------------------------------

  /** N-056: operands returned by parseUnary (parenthesised groups, calls). */
  private goAtoms = new WeakSet<Expression>();
  /** N-448: string tokens whose bare use is legal (the opcode body of runar.Asm). */
  private bareLiteralOk = new WeakSet<GoToken>();

  /**
   * N-056: ParserCore builds the C ladder; go/parser (the Go tier) builds Go
   * precedence. Refuse any unparenthesised parent/child operator edge on which
   * the two schemes group differently, so every tier compiles the same tree.
   * Nested parenthesised groups are checked by their own parseExpression call.
   */
  protected parseExpression(): Expression {
    const expr = super.parseExpression();
    const work: Expression[] = [expr];
    while (work.length > 0) {
      const e = work.pop()!;
      if (e.kind !== 'binary_expr' || this.goAtoms.has(e)) continue;
      const edges: Array<[Expression, string, string]> = [];
      if (e.left.kind === 'binary_expr' && !this.goAtoms.has(e.left)) edges.push([e.left, e.left.op, e.op]);
      if (e.right.kind === 'binary_expr' && !this.goAtoms.has(e.right)) edges.push([e.right, e.op, e.right.op]);
      for (const [child, first, second] of edges) {
        if (isGoAmbiguousPrecedence(first, second)) {
          this.errors.push(makeDiagnostic(
            goAmbiguousPrecedenceMessage(first, second),
            'error',
            e.sourceLocation,
          ));
          return expr;
        }
        work.push(child);
      }
    }
    return expr;
  }

  /**
   * Override parsePostfixChain to apply goToCamel conversion on member
   * access properties. When the object is the receiver (self), the
   * property name is converted from PascalCase to camelCase to match the
   * Rúnar AST convention (e.g., c.PubKeyHash → this.pubKeyHash).
   * Non-self member accesses also get camelCase conversion.
   */
  /**
   * F-0749: one call-argument list, from `(` through `)`, for every call form
   * (ordinary calls, type conversions and the BigintBig helpers). Arguments
   * are separated by one `,`; a single trailing `,` is Go; a `)` on a later
   * line than the last argument needs that trailing `,`, because Go inserts a
   * `;` at the line break.
   */
  private parseGoCallArgs(): Expression[] {
    this.expect('(');
    const args: Expression[] = [];
    while (this.current().type !== ')' && this.current().type !== 'eof') {
      args.push(this.parseExpression());
      if (this.current().type === ',') {
        this.advance();
      } else if (this.current().type === ')' && this.current().line !== this.tokens[this.pos - 1]!.line) {
        // Go inserts a `;` after the last argument when `)` is on a later
        // line, so that argument needs a trailing `,`.
        const t = this.current();
        this.errors.push(makeDiagnostic("missing ',' before newline in argument list", 'error',
          { file: this.file, line: t.line, column: t.column }));
      } else if (this.current().type !== ')' && this.current().type !== 'eof') {
        // Arguments need a `,` between them, as in Go. `f(x x)` used to
        // parse as a two-argument call.
        const t = this.current();
        this.errors.push(makeDiagnostic("missing ',' in argument list", 'error',
          { file: this.file, line: t.line, column: t.column }));
        break;
      }
    }
    this.expect(')');
    return args;
  }

  protected parsePostfixChain(expr: Expression, selfNames: Set<string>): Expression {
    while (true) {
      if (this.current().type === '(') {
        // Function call
        const args = this.parseGoCallArgs();
        expr = { kind: 'call_expr', callee: expr, args };
      } else if (this.current().type === '.') {
        this.advance();
        const rawProp = this.current().value;
        this.advance();
        const prop = goToCamel(rawProp);
        // self.property -> PropertyAccessExpr
        if (expr.kind === 'identifier' && selfNames.has(expr.name)) {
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
    if (this.current().type === '^') {
      // Go uses ^ as bitwise NOT (complement) when used as unary prefix
      this.advance();
      return { kind: 'unary_expr', op: '~', operand: this.nest.nested(this.loc(), () => this.parseUnary()), sourceLocation: at };
    }

    let expr = this.parsePrimary();
    expr = this.parsePostfixChain(expr, this.selfNames);
    this.goAtoms.add(expr);
    return expr;
  }

  protected parsePrimary(): Expression {
    const t = this.current();

    // Number literal
    if (t.type === 'number') {
      this.advance();
      return { kind: 'bigint_literal', value: BigInt(t.value) };
    }

    // Hex string literal
    if (t.type === 'hexstring') {
      this.advance();
      return { kind: 'bytestring_literal', value: t.value, sourceLocation: { file: this.file, line: t.line, column: t.column } };
    }

    // String literal. N-448: a bare non-empty literal is REFUSED — natively it
    // is ASCII text while the compiler reads hex. The hex spelling is
    // runar.HexToBytes("..."); the empty string is exempt (zero bytes either
    // way) and so is the opcode body of runar.Asm(...) (see bareLiteralOk).
    if (t.type === 'string' || t.type === 'backtick') {
      this.advance();
      // N-439: a raw (backtick) literal is its text verbatim with carriage
      // returns discarded (Go spec), then goes through the same hex check.
      const value = t.type === 'backtick' ? t.value.replace(/\r/g, '') : t.value;
      if (value !== '' && !this.bareLiteralOk.has(t)) {
        this.errors.push(makeDiagnostic(goBareStringLiteralMessage(value), 'error', { file: this.file, line: t.line, column: t.column }));
      }
      return { kind: 'bytestring_literal', value, sourceLocation: { file: this.file, line: t.line, column: t.column } };
    }

    // Boolean literals
    if (t.type === 'true') {
      this.advance();
      return { kind: 'bool_literal', value: true };
    }
    if (t.type === 'false') {
      this.advance();
      return { kind: 'bool_literal', value: false };
    }

    // Parenthesized expression
    if (t.type === '(') {
      this.advance();
      const expr = this.parseExpression();
      this.expect(')');
      return expr;
    }

    // Go composite literal for arrays: [N]Type{elements} or [N][M]Type{{...},{...}}
    // Also accept plain `[expr, expr, ...]` form for compatibility with earlier
    // Go example contracts that used TS-style bracket literal syntax.
    if (t.type === '[') {
      // Look ahead to decide between Go composite literal (`[N]...{...}`)
      // and the legacy bracket-list form (`[a, b, c]`).
      const saved = this.pos;
      this.advance(); // skip '['
      // The declared lengths, outermost first, as exact decimal text.
      const dims: string[] = [];
      // Collect all leading `[N]` dimensions.
      if (this.current().type === 'number') {
        const maybeLen = this.current().value;
        // Peek one more token to see if it's ']'.
        if (this.tokens[this.pos + 1]?.type === ']') {
          // Composite path: consume `N]` plus any additional `[M]` dims.
          this.advance(); // skip number
          this.advance(); // skip ']'
          dims.push(maybeLen);
          while (this.current().type === '[' && this.tokens[this.pos + 1]?.type === 'number' && this.tokens[this.pos + 2]?.type === ']') {
            this.advance(); // '['
            dims.push(this.advance().value);
            this.advance(); // ']'
          }
          // Consume the element type: `runar.Bigint`, `bool`, etc.
          let elemType = '';
          if (this.current().type === 'ident' && this.current().value === 'runar' && this.tokens[this.pos + 1]?.type === '.') {
            this.advance(); // runar
            this.advance(); // .
            elemType = `runar.${this.advance().value}`; // type name
          } else if (this.current().type === 'ident') {
            elemType = this.advance().value;
          }
          // Now expect `{` — composite literal body.
          if (this.current().type === '{') {
            const lit = this.parseGoBraceLiteral();
            const problem = goArrayLiteralProblem(lit, dims, elemType);
            if (problem !== null) {
              this.errors.push(makeDiagnostic(problem, 'error', { file: this.file, line: t.line, column: t.column }));
            }
            return lit;
          }
          // Not a composite literal after all — roll back.
          this.pos = saved;
        }
      }
      if (this.pos === saved) {
        this.advance(); // skip '['
      }
      const elements: Expression[] = [];
      while (this.current().type !== ']' && this.current().type !== 'eof') {
        elements.push(this.parseExpression());
        if (this.current().type === ',') this.advance();
      }
      this.expect(']');
      return { kind: 'array_literal', elements };
    }

    // Nested composite literal body: `{elem, elem, ...}` or `{ {..}, {..} }`.
    if (t.type === '{') {
      return this.parseGoBraceLiteral();
    }

    // Identifier — handles runar.X, receiver.Field, plain idents
    if (t.type === 'ident') {
      this.advance();

      // Check for runar.X(args) — builtin call or type cast
      if (t.value === 'runar' && this.current().type === '.') {
        this.advance(); // skip '.'
        const memberName = this.expect('ident').value;
        this.runarRefs.push({ member: memberName, loc: { file: this.file, line: t.line, column: t.column } });

        // Special-case: runar.ByteString("literal") — hex-encode the raw bytes
        // of the string literal and emit a ByteString literal node directly.
        // runar.ByteString(variable) falls through to the generic type cast
        // unwrap below.
        if (memberName === 'ByteString' && this.current().type === '(' &&
            (this.tokens[this.pos + 1]?.type === 'string' || this.tokens[this.pos + 1]?.type === 'backtick') &&
            this.tokens[this.pos + 2]?.type === ')') {
          this.advance(); // '('
          const strTok = this.advance(); // consume string
          this.advance(); // ')'
          // Hex-encode the Go string's bytes (N-435: UTF-8 for literal text,
          // the raw byte for a \xNN escape — what `[]byte(s)` yields in Go).
          // N-437: a backtick raw string is its text verbatim as UTF-8, with
          // carriage returns discarded (Go spec, raw string literals).
          const bytes = strTok.type === 'backtick'
            ? Array.from(new TextEncoder().encode(strTok.value.replace(/\r/g, '')), (b) => String.fromCharCode(b)).join('')
            : (strTok as GoToken).bytes ?? strTok.value;
          let hex = '';
          for (let i = 0; i < bytes.length; i++) {
            hex += bytes.charCodeAt(i).toString(16).padStart(2, '0');
          }
          return { kind: 'bytestring_literal', value: hex };
        }

        // N-448: runar.HexToBytes("deadbeef") is the explicit hex spelling of a
        // ByteString literal (runar-go decodes it natively). The argument must
        // be one string literal; it is read exactly as a bare literal was
        // before (Go-decoded, then hex).
        if (memberName === 'HexToBytes' && this.current().type === '(') {
          const argTok = this.tokens[this.pos + 1];
          if ((argTok?.type === 'string' || argTok?.type === 'backtick') && this.tokens[this.pos + 2]?.type === ')') {
            this.advance(); // '('
            this.advance(); // literal
            this.advance(); // ')'
            return { kind: 'bytestring_literal', value: argTok.type === 'backtick' ? argTok.value.replace(/\r/g, '') : argTok.value, sourceLocation: { file: this.file, line: argTok.line, column: argTok.column } };
          }
          this.errors.push(makeDiagnostic(
            'runar.HexToBytes expects a single string literal argument',
            'error',
            { file: this.file, line: t.line, column: t.column },
          ));
        }

        // N-448: the first argument of runar.Asm(...) is an opcode body, not a
        // ByteString value, so a bare literal there stays legal.
        if (memberName === 'Asm' && this.current().type === '(') {
          const bodyTok = this.tokens[this.pos + 1];
          if (bodyTok && (bodyTok.type === 'string' || bodyTok.type === 'backtick')) this.bareLiteralOk.add(bodyTok);
        }

        // Check for type cast: runar.Bigint(expr), runar.Bool(expr), etc.
        if (GO_CAST_TYPES.has(memberName) && this.current().type === '(') {
          // F-0749: the shared argument loop, then the count, as the other
          // tiers do. A hand-written `(` expr `)` here skipped the newline
          // rule and refused a valid trailing comma.
          const args = this.parseGoCallArgs();
          if (args.length !== 1) {
            this.errors.push(makeDiagnostic(`runar.${memberName}() expects exactly 1 argument, got ${args.length}`,
              'error', { file: this.file, line: t.line, column: t.column }));
            return { kind: 'bigint_literal', value: 0n };
          }
          return args[0]!; // unwrap type cast
        }

        // BigintBig operator helper: runar.BigintBigEqual(a, b) === a === b.
        // See GO_BIGINTBIG_OPS for why contract source needs the spelling.
        // F-0738: own entries only (`runar.toString(...)` used to find the
        // inherited Object.prototype.toString and emit it as the operator).
        const bigOp = Object.hasOwn(GO_BIGINTBIG_OPS, memberName) ? GO_BIGINTBIG_OPS[memberName] : undefined;
        if (bigOp !== undefined && this.current().type === '(') {
          // F-0749: the shared argument loop, then the count.
          const args = this.parseGoCallArgs();
          if (args.length !== 2) {
            this.errors.push(makeDiagnostic(`runar.${memberName}() expects exactly 2 arguments, got ${args.length}`,
              'error', { file: this.file, line: t.line, column: t.column }));
            return { kind: 'bigint_literal', value: 0n };
          }
          return { kind: 'binary_expr', op: bigOp, left: args[0]!, right: args[1]! } as Expression;
        }

        // Map to builtin name
        const builtinName = mapGoBuiltin(memberName);
        return { kind: 'identifier', name: builtinName };
      }

      // Receiver access: c (or whatever the receiver name is) — will be
      // resolved to property_access by parsePostfixChain when followed by '.'
      // Non-receiver identifiers get camelCase conversion (e.g., function names)
      if (this.selfNames.has(t.value)) {
        return { kind: 'identifier', name: t.value };
      }
      return { kind: 'identifier', name: goToCamel(t.value), sourceLocation: { file: this.file, line: t.line, column: t.column } };
    }

    // Nothing in the Go surface syntax can start an expression with this
    // token. Report it instead of inventing an identifier named after it —
    // a fabricated identifier turns a syntax error into a wrong program.
    this.errors.push(makeDiagnostic(
      `Unexpected token in expression: '${t.value || t.type}'`,
      'error',
      this.loc(),
    ));
    this.advance();
    return { kind: 'bigint_literal', value: 0n };
  }

  /**
   * Parse a Go composite literal body: `{elem, elem, ...}`. Each element may
   * itself be a nested `{ ... }` for multi-dimensional arrays.
   */
  private parseGoBraceLiteral(): ArrayLiteralExpr {
    this.expect('{');
    const elements: Expression[] = [];
    while (this.current().type !== '}' && this.current().type !== 'eof') {
      if (this.current().type === '{') {
        elements.push(this.nest.nested(this.loc(), () => this.parseGoBraceLiteral()));
      } else {
        elements.push(this.parseExpression());
      }
      if (this.current().type === ',') this.advance();
    }
    this.expect('}');
    return { kind: 'array_literal', elements };
  }
}

// ---------------------------------------------------------------------------
// F-010 diagnostics — every tier's .runar.go parser emits these verbatim.
// ---------------------------------------------------------------------------

/** F-0274 — every tier's .runar.go parser emits this verbatim. */
export function goPredeclaredShadowMessage(name: string): string {
  return `'${name}' shadows the predeclared constant '${name}'; ` +
    'shadowing true or false is not supported in .runar.go source, rename it';
}

/**
 * F-0271 / F-0278 / F-0280 — the type of an array composite literal is checked
 * against its elements, then dropped (`array_literal` holds the elements
 * only). Every tier's .runar.go parser emits these verbatim.
 */
export function goArrayLiteralCountMessage(declared: string, listed: number): string {
  return `array literal type declares length ${declared} but the literal lists ${listed}; ` +
    'list every element in .runar.go source (Go fills omitted elements with zero values, Rúnar does not)';
}
export const goArrayLiteralNestingMessage =
  'array literal nesting does not match its type; each [N] of the type needs one level of { } in the literal';
export function goArrayLiteralElementTypeMessage(spelled: string): string {
  return `unsupported array literal element type '${spelled}' in .runar.go source`;
}

/** The diagnostic for a composite literal that does not match its type, or null. */
function goArrayLiteralProblem(lit: ArrayLiteralExpr, dims: string[], elemType: string): string | null {
  // Go spellings only: a Rúnar name (`bigint`) or `runar.int64` is not Go.
  if (!Object.hasOwn(GO_TYPE_MAP, elemType.replace(/^runar\./, '')) || elemType === 'runar.int64' || elemType === 'runar.bool') {
    return goArrayLiteralElementTypeMessage(elemType);
  }
  return goArrayLiteralMismatch(lit, dims);
}

/** Compares a literal with the declared lengths, outermost first. */
function goArrayLiteralMismatch(lit: ArrayLiteralExpr, dims: string[]): string | null {
  const [declared, ...inner] = dims;
  if (declared !== String(lit.elements.length)) return goArrayLiteralCountMessage(declared!, lit.elements.length);
  for (const el of lit.elements) {
    if ((el.kind === 'array_literal') !== inner.length > 0) return goArrayLiteralNestingMessage;
    const problem = el.kind === 'array_literal' ? goArrayLiteralMismatch(el, inner) : null;
    if (problem !== null) return problem;
  }
  return null;
}

/** F-0272 — every tier's .runar.go parser emits this verbatim. */
export function goReceiverShadowMessage(name: string, receiver: string): string {
  return `'${name}' shadows the method receiver '${receiver}' (names are compared after camelCase conversion); ` +
    'shadowing the receiver is not supported in .runar.go source, rename it';
}

/**
 * F-0743 — every tier's .runar.go parser emits this verbatim. Go inserts a
 * semicolon after a `}` that ends a line, so an `else` on a later line is a
 * stray statement there ("expected statement, found 'else'"), never the else
 * branch of the preceding `if`.
 */
export function goElseNewlineMessage(): string {
  return "'else' must directly follow the closing '}' of the if block on the same line in .runar.go source " +
    "(Go ends the if statement at a line break or ';')";
}

/**
 * F-0742 — every tier's .runar.go parser emits this verbatim, at the second
 * recognized base embedding of a struct. Which base wins used to depend on
 * the tier: TS and Ruby kept StatefulSmartContract once seen, the other five
 * took the last one, so one source compiled to a stateful contract in two
 * tiers and a stateless one in five.
 */
export function goSecondBaseMessage(first: string, second: string): string {
  return `a second Rúnar base embedding 'runar.${second}' (after 'runar.${first}'); ` +
    'a contract struct embeds exactly one of runar.SmartContract, runar.StatefulSmartContract or runar.UnsafeSmartContract';
}

/**
 * F-0273 — every tier's .runar.go parser emits this verbatim, at a pointer
 * embedding of a base. Four tiers skipped the `*` and compiled the struct; the
 * Go tier skipped the field, so `*runar.StatefulSmartContract` beside
 * `runar.SmartContract` compiled as a stateless contract.
 */
export function goPointerBaseMessage(base: string): string {
  return `pointer embedding '*runar.${base}' is not supported in .runar.go source; embed the base by value: runar.${base}`;
}

/** F-0273 — every tier's .runar.go parser emits this verbatim. */
const GO_EMBEDDED_FIELD =
  'embedded field in a contract struct is not supported in .runar.go source; ' +
  'embed exactly one of runar.SmartContract, runar.StatefulSmartContract or runar.UnsafeSmartContract, by value and under the import name runar';

/** N-448 — every tier's .runar.go parser emits this verbatim. */
export function goBareStringLiteralMessage(lit: string): string {
  return `bare string literal "${lit}" is ambiguous in .runar.go source: natively it is ASCII text but the compiler reads it as hex — ` +
    `write runar.HexToBytes("${lit}") for hex bytes or runar.ByteString("${lit}") for the text`;
}

export function goNoContractMessage(): string {
  return 'no Rúnar contract struct found in Go source';
}

export function goMultipleContractsMessage(first: string, second: string): string {
  return `multiple Rúnar contract structs found in Go source: '${first}' and '${second}'; ` +
    'exactly one struct may embed runar.SmartContract, runar.StatefulSmartContract or runar.UnsafeSmartContract';
}

export function goForeignReceiverMessage(method: string, receiverType: string, contract: string): string {
  return `method '${method}' has receiver type '${receiverType}', not the contract type '${contract}'; ` +
    'methods on other types are not allowed';
}

// ---------------------------------------------------------------------------
// N-056 — ambiguous operator precedence on .runar.go (every tier, verbatim)
// ---------------------------------------------------------------------------
//
// Go: `* / % << >> & &^` > `+ - | ^` > comparisons > `&&` > `||`.
// C ladder (every other surface): MulDiv > AddSub > Shift > Comparison >
// Equality > BitAnd > BitXor > BitOr > And > Or.
// For `x OP1 y OP2 z` a scheme groups left iff prec(OP1) >= prec(OP2). The
// ordered (OP1 class, OP2 class) pairs on which the schemes disagree are
// below: 23 class pairs, 72 operator pairs. `&^` is `&` over `~` in both.

const GO_PRECEDENCE_CLASS: Record<string, string> = {
  '*': 'mul', '/': 'mul', '%': 'mul',
  '<<': 'shift', '>>': 'shift',
  '&': 'and',
  '+': 'add', '-': 'add',
  '|': 'or', '^': 'xor',
  '<': 'rel', '<=': 'rel', '>': 'rel', '>=': 'rel',
  '==': 'eq', '!=': 'eq', '===': 'eq', '!==': 'eq',
  '&&': 'land', '||': 'lor',
};

export const GO_AMBIGUOUS_PRECEDENCE_PAIRS: ReadonlySet<string> = new Set([
  'shift mul', 'shift add',
  'and mul', 'and shift', 'and add', 'and rel', 'and eq',
  'add shift', 'add and',
  'or add', 'or xor', 'or rel', 'or eq',
  'xor add', 'xor rel', 'xor eq',
  'rel and', 'rel or', 'rel xor',
  'eq and', 'eq or', 'eq xor', 'eq rel',
]);

export function isGoAmbiguousPrecedence(first: string, second: string): boolean {
  const a = GO_PRECEDENCE_CLASS[first];
  const b = GO_PRECEDENCE_CLASS[second];
  return a !== undefined && b !== undefined && GO_AMBIGUOUS_PRECEDENCE_PAIRS.has(`${a} ${b}`);
}

export function goAmbiguousPrecedenceMessage(first: string, second: string): string {
  const go = (op: string) => (op === '===' ? '==' : op === '!==' ? '!=' : op);
  return `ambiguous operator precedence in .runar.go: \`a ${go(first)} b ${go(second)} c\` ` +
    `groups differently under Go precedence than in Rúnar's other surfaces; add parentheses`;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

export function parseGoSource(source: string, fileName?: string): ParseResult {
  // R-146: this function is exported from the package index, so the
  // dispatcher's size guard has to be here too — see ./source-limits.ts.
  assertSourceWithinLimits(source, 'parseGoSource');
  const file = fileName ?? 'contract.runar.go';
  // X-0007 / X-0008: the dispatcher's lone-CR and separator refusal, here too.
  const loneCr = loneCarriageReturnResult(source, file);
  if (loneCr) return loneCr;
  const errors: CompilerDiagnostic[] = [];
  const directives: GoDirective[] = [];
  const tokens = tokenize(source, file, errors, directives);
  const parser = new GoParser(tokens, file, errors);
  parser.directives = directives;
  return withNestingLimit(file, () => parser.parse());
}
