/**
 * Rust contract parser for Rúnar contracts.
 *
 * Parses `.runar.rs` files into the same Rúnar AST that the TypeScript
 * parser produces. Uses hand-written recursive descent, extending ParserCore
 * for expression parsing.
 *
 * Rust contract syntax conventions:
 *   - `#[runar::contract]` attribute on struct
 *   - plain `impl ContractName { ... }` block (no attribute required)
 *   - `pub fn` = public spending entry point, `fn` = private helper
 *   - `#[readonly]` attribute on readonly fields
 *   - `&self` / `&mut self` method receivers (stripped)
 *   - `&Type` reference parameters (stripped)
 *   - `.clone()` calls (stripped)
 *   - `assert!(expr)` macro → assert(expr)
 *   - `snake_case` names → camelCase in AST
 *   - `init()` method for property initializers
 *   - `for i in 0..n { }` range loops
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
import type { ParseResult } from './01-parse.js';
import { promoteTailReturns } from './tail-return.js';
import { identifierCollisionMessage, snakeToCamelCore } from './snake-to-camel.js';
import { ParserCore } from './parser-core.js';
import type { Token } from './parser-core.js';
import type { CompilerDiagnostic } from '../errors.js';
import { checkReturnType, declaredReturnType, makeDiagnostic, OUTSIDE_CONTRACT, RUST_OUTSIDE_FUNCTION, staticMethodMessage, UNTERMINATED_BLOCK_COMMENT, UNTERMINATED_STRING_LITERAL } from '../errors.js';
import { assertSourceWithinLimits, loneCarriageReturnResult, withNestingLimit } from './source-limits.js';
import { INIT_STATEMENT_MESSAGE } from './constructor-writes.js';
import { lostDirectiveMessage, resolveNativeSighash } from './sighash-directive.js';
import { invalidIntegerLiteral, isNumberContinue, parseIntLiteral, scanNumberEnd } from './int-literal.js';

/**
 * D10 — the diagnostic every tier shares. A `tx_preimage` field is the
 * implicit preimage of a stateful contract; in a contract that resolves to
 * stateless nothing checks it against the spending transaction.
 */
export const STATELESS_TX_PREIMAGE_MESSAGE =
  'a stateless contract cannot declare tx_preimage: nothing checks it against the spending transaction, ' +
  'so every field read from it is unverified; use #[runar::stateful_contract], or take the preimage as a ' +
  'method parameter and assert!(check_preimage(&preimage))';

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

type TokenType =
  | 'use' | 'pub' | 'struct' | 'impl' | 'fn' | 'let' | 'mut'
  | 'if' | 'else' | 'for' | 'in' | 'return'
  | 'true' | 'false' | 'self'
  | 'ident' | 'number' | 'hexstring' | 'string'
  | '(' | ')' | '{' | '}' | '[' | ']'
  | ';' | ',' | '.' | ':' | '::' | '->' | '#'
  | '+' | '-' | '*' | '/' | '%'
  | '==' | '!=' | '<' | '<=' | '>' | '>=' | '&&' | '||'
  | '<<' | '>>'
  | '&' | '|' | '^' | '~' | '!'
  | '=' | '+=' | '-=' | '*=' | '/=' | '%='
  | '..'
  | 'eof';

interface RustToken extends Token {
  type: string; // TokenType (widened for ParserCore compatibility)
  value: string;
  line: number;
  column: number;
  /** F-026: a number token's text as written. */
  raw?: string;
  /** F-026: valid only under a unary minus (`128i8`). */
  negOnly?: boolean;
}

const KEYWORDS = new Map<string, TokenType>([
  ['use', 'use'], ['pub', 'pub'], ['struct', 'struct'], ['impl', 'impl'],
  ['fn', 'fn'], ['let', 'let'], ['mut', 'mut'],
  ['if', 'if'], ['else', 'else'], ['for', 'for'], ['in', 'in'],
  ['return', 'return'],
  ['true', 'true'], ['false', 'false'],
  ['self', 'self'],
]);

// X-0052: which impl blocks may hold contract methods. Same sentences in all
// seven tiers.
const NESTED_IMPL_MESSAGE =
  "impl block inside another item (module, function or macro): a contract's impl blocks must be at the top level of the file";
const SECOND_CONTRACT_MESSAGE =
  'more than one contract struct in the file: a contract file holds exactly one contract struct';
const NESTED_CONTRACT_MESSAGE =
  'contract struct inside another item (module, function or macro): the contract struct must be at the top level of the file';
const UNSUPPORTED_CFG_MESSAGE =
  'conditional compilation (cfg, cfg_attr) is not supported here: only #[cfg(test)] is, and the item under it is not part of the contract';
const RAW_STRING_MESSAGE =
  'raw string literals (r"...", br"...", cr"...) are not supported: write an ordinary string';
// F-0215: Rust has no `++` / `--`: it rejects the one and reads the other as two
// minus signs, so `--x;` compiled as a statement that does nothing. Every tier
// refuses both, and a double negation (`- -x`) without parentheses.
const INCREMENT_MESSAGE =
  "'++' is not supported in .runar.rs source; write x += 1 to increment";
const DECREMENT_MESSAGE =
  "'--' is not supported in .runar.rs source; write x -= 1 to decrement, or -(-x) to negate twice";
// F-0425: an attribute the parser does not know is refused, not dropped. A
// misspelled #[readonly] made the field mutable state, and with it the contract
// a stateful one; a misspelled #[sighash(...)] lost the sighash type.
function unsupportedFieldAttributeMessage(attr: string): string {
  return `unsupported attribute #[${attr}] on a contract field (expected readonly or embed_always)`;
}
function unsupportedMethodAttributeMessage(attr: string): string {
  return `unsupported attribute #[${attr}] on a contract method (expected sighash)`;
}
function foreignImplMessage(type: string, contract: string): string {
  return `impl block for '${type}' is not allowed in a contract file: only the contract struct '${contract}' may have impl blocks; move it to another file`;
}

function tokenize(source: string, file: string, errors: CompilerDiagnostic[]): RustToken[] {
  const tokens: RustToken[] = [];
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

    // Line comments (including doc comments ///)
    if (ch === '/' && peekN(1) === '/') {
      while (pos < source.length && peek() !== '\n') advance();
      continue;
    }

    // F-0183: block comments nest, as in rustc: each `/*` opens a level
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

    // Two-char operators (order matters: check longer tokens first)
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
    // F-0215: `++` and `--` are refused wherever they stand, then read as two signs.
    if ((ch === '+' || ch === '-') && peekN(1) === ch) {
      errors.push(makeDiagnostic(ch === '+' ? INCREMENT_MESSAGE : DECREMENT_MESSAGE, 'error', { file, line: l, column: c }));
      advance(); advance();
      add(ch, ch, l, c); add(ch, ch, l, c + 1);
      continue;
    }
    if (ch === '+' && peekN(1) === '=') { advance(); advance(); add('+=', '+=', l, c); continue; }
    if (ch === '-' && peekN(1) === '=') { advance(); advance(); add('-=', '-=', l, c); continue; }
    if (ch === '*' && peekN(1) === '=') { advance(); advance(); add('*=', '*=', l, c); continue; }
    if (ch === '/' && peekN(1) === '=') { advance(); advance(); add('/=', '/=', l, c); continue; }
    if (ch === '%' && peekN(1) === '=') { advance(); advance(); add('%=', '%=', l, c); continue; }
    if (ch === '.' && peekN(1) === '.') { advance(); advance(); add('..', '..', l, c); continue; }

    // Single-char operators & punctuation
    const singles = '(){}[];,.:+-*/%<>=&|^~!#';
    if (singles.includes(ch as string)) {
      advance();
      add(ch as TokenType, ch, l, c);
      continue;
    }

    // String literal
    if (ch === '"') {
      let val = '';
      advance(); // consume opening quote
      while (pos < source.length && peek() !== '"') {
        if (peek() === '\\') {
          advance(); // skip backslash
          if (pos >= source.length) break;
          val += advance(); // take escaped char
        } else {
          val += advance();
        }
      }
      // F-011: Rust strings may span lines, so only end of file leaves one
      // unterminated.
      if (pos < source.length) advance(); // consume closing quote
      else errors.push(makeDiagnostic(UNTERMINATED_STRING_LITERAL, 'error', { file, line: l, column: c }));
      add('string', val, l, c);
      continue;
    }

    // Hex literal: 0x...
    if (ch === '0' && peekN(1) === 'x') {
      let val = '';
      advance(); advance(); // consume 0x
      while (pos < source.length && /[0-9a-fA-F]/.test(peek())) {
        val += advance();
      }
      add('hexstring', val, l, c);
      continue;
    }

    // Number (F-026): the whole glued [0-9A-Za-z_] run is one Rust integer
    // literal (a lowercase `0x` was taken above as a ByteString).
    if (/[0-9]/.test(ch)) {
      const text = source.slice(pos, scanNumberEnd(source, pos));
      while (pos < source.length && isNumberContinue(peek())) advance();
      const lit = parseIntLiteral('rs', text);
      if (!lit) errors.push(makeDiagnostic(invalidIntegerLiteral('rs', text), 'error', { file, line: l, column: c }));
      tokens.push({ type: 'number', value: lit ? lit.value.toString() : '0', line: l, column: c, raw: text, negOnly: lit?.negOnly ?? false });
      continue;
    }

    // Identifier or keyword
    if (/[a-zA-Z_]/.test(ch)) {
      let val = '';
      while (pos < source.length && /[a-zA-Z0-9_]/.test(peek())) {
        val += advance();
      }
      // X-0052: a raw string has no escapes, so read as an ordinary string
      // `r"\"` ran on and the text of the next string became code.
      if (/^(r|br|cr)$/.test(val) && /#*"/y.test(source.slice(pos))) {
        errors.push(makeDiagnostic(RAW_STRING_MESSAGE, 'error', { file, line: l, column: c }));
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
// Name conversion: Rust snake_case → camelCase
// ---------------------------------------------------------------------------

function snakeToCamel(name: string): string {
  return snakeToCamelCore(name);
}

// ---------------------------------------------------------------------------
// Builtin name mapping (same as Move parser)
// ---------------------------------------------------------------------------

const RUST_BUILTIN_MAP: Record<string, string> = {
  // Hashing
  hash160: 'hash160', hash256: 'hash256', sha256: 'sha256', ripemd160: 'ripemd160',
  // Signature verification
  checkSig: 'checkSig', checkMultiSig: 'checkMultiSig',
  checkPreimage: 'checkPreimage', verifyRabinSig: 'verifyRabinSig',
  // Post-quantum signature verification
  verifyWOTS: 'verifyWOTS', verifyWots: 'verifyWOTS',
  verifyWOTSPlus: 'verifyWOTSPlus', verifyWotsPlus: 'verifyWOTSPlus',
  // SLH-DSA: snake_to_camel may produce various forms; map all of them
  verifySlhDsaSha2128s: 'verifySLHDSA_SHA2_128s', verifySlhdsaSha2128s: 'verifySLHDSA_SHA2_128s',
  verifySlhDsaSha2128f: 'verifySLHDSA_SHA2_128f', verifySlhdsaSha2128f: 'verifySLHDSA_SHA2_128f',
  verifySlhDsaSha2192s: 'verifySLHDSA_SHA2_192s', verifySlhdsaSha2192s: 'verifySLHDSA_SHA2_192s',
  verifySlhDsaSha2192f: 'verifySLHDSA_SHA2_192f', verifySlhdsaSha2192f: 'verifySLHDSA_SHA2_192f',
  verifySlhDsaSha2256s: 'verifySLHDSA_SHA2_256s', verifySlhdsaSha2256s: 'verifySLHDSA_SHA2_256s',
  verifySlhDsaSha2256f: 'verifySLHDSA_SHA2_256f', verifySlhdsaSha2256f: 'verifySLHDSA_SHA2_256f',
  // Byte operations — fixups for digit-containing names
  num2bin: 'num2bin', num2Bin: 'num2bin',
  bin2num: 'bin2num', bin2Num: 'bin2num',
  // The arbitrary-precision spellings from packages/runar-rs. `num2bin_big`
  // camelises to `num2binBig`, which no builtin registry knows, so without
  // these two entries the typechecker answers "unknown function" — a
  // TYPECHECK diagnostic, which --parse-only cannot see. R-RustBigint.
  num2binBig: 'num2bin', bin2numBig: 'bin2num',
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
  addOutput: 'addOutput', addRawOutput: 'addRawOutput', addDataOutput: 'addDataOutput',
  getStateScript: 'getStateScript',
  // Math builtins
  abs: 'abs', min: 'min', max: 'max', within: 'within',
  safediv: 'safediv', safemod: 'safemod', clamp: 'clamp', sign: 'sign',
  pow: 'pow', mulDiv: 'mulDiv', percentOf: 'percentOf', sqrt: 'sqrt',
  gcd: 'gcd', divmod: 'divmod', log2: 'log2',
  // EC builtins (secp256k1)
  ecAdd: 'ecAdd', ecMul: 'ecMul', ecMulGen: 'ecMulGen',
  ecNegate: 'ecNegate', ecOnCurve: 'ecOnCurve', ecModReduce: 'ecModReduce',
  ecEncodeCompressed: 'ecEncodeCompressed', ecMakePoint: 'ecMakePoint',
  ecPointX: 'ecPointX', ecPointY: 'ecPointY',
  // EC builtins (P-256 / secp256r1)
  p256Add: 'p256Add', p256Mul: 'p256Mul', p256MulGen: 'p256MulGen',
  p256Negate: 'p256Negate', p256OnCurve: 'p256OnCurve',
  p256EncodeCompressed: 'p256EncodeCompressed',
  verify_ecdsa_p256: 'verifyECDSA_P256', verifyEcdsaP256: 'verifyECDSA_P256',
  // EC builtins (P-384 / secp384r1)
  verify_ecdsa_p384: 'verifyECDSA_P384', verifyEcdsaP384: 'verifyECDSA_P384',
  // Baby Bear field arithmetic
  bb_field_add: 'bbFieldAdd', bb_field_sub: 'bbFieldSub',
  bb_field_mul: 'bbFieldMul', bb_field_inv: 'bbFieldInv',
  // Merkle proof verification
  merkle_root_sha256: 'merkleRootSha256', merkle_root_hash256: 'merkleRootHash256',
  // SHA-256 partial
  sha256Compress: 'sha256Compress', sha256Finalize: 'sha256Finalize',
  // BLAKE3
  blake3Compress: 'blake3Compress', blake3Hash: 'blake3Hash',
};

/**
 * Map a Rust identifier (after snakeToCamel) to its Rúnar builtin name.
 * Falls through to the camelCase name if no explicit mapping exists.
 */
function mapRustBuiltin(name: string): string {
  return RUST_BUILTIN_MAP[name] || name;
}

// ---------------------------------------------------------------------------
// Type mapping: Rust types → Rúnar types
// ---------------------------------------------------------------------------

const RUST_TYPE_MAP: Record<string, string> = {
  Bigint: 'bigint', Int: 'bigint', i64: 'bigint', u64: 'bigint',
  i128: 'bigint', u128: 'bigint', i256: 'bigint', u256: 'bigint',
  // `BigintBig` is packages/runar-rs's num_bigint::BigInt, the wide half of a
  // pair whose narrow half (`Bigint` = i64) REFUSES what it cannot represent.
  // A different Rust runtime type, the same Script primitive: reaching for it
  // must not change one emitted byte. R-RustBigint.
  BigintBig: 'bigint',
  Bool: 'boolean', bool: 'boolean',
  ByteString: 'ByteString',
  PubKey: 'PubKey', Sig: 'Sig', Sha256: 'Sha256', Sha256Digest: 'Sha256',
  Ripemd160: 'Ripemd160', Addr: 'Addr',
  SigHashPreimage: 'SigHashPreimage',
  RabinSig: 'RabinSig', RabinPubKey: 'RabinPubKey',
  Point: 'Point',
  P256Point: 'P256Point',
  P384Point: 'P384Point',
};

function mapRustType(name: string): string {
  return RUST_TYPE_MAP[name] || name;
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
// Parser
// ---------------------------------------------------------------------------

class RustParser extends ParserCore<RustToken> {
  /** Self-names set for parsePostfixChain. Always contains 'self'. */
  private selfNames = new Set<string>(['self']);

  /** Name of the contract struct. */
  private contractName = '';
  /** N-490: the contract struct's `struct` keyword. */
  private contractLoc: SourceLocation = { file: '', line: 1, column: 0 };

  /** F-017: (source spelling, Rúnar name) of every declared identifier. */
  private declared: Array<[string, string]> = [];

  /** Convert a DECLARED identifier and record it for the F-017 collision rule
   *  (see `identifierCollisionMessage` in ./snake-to-camel.ts). */
  private declare(raw: string): string {
    const name = snakeToCamel(raw);
    this.declared.push([raw, name]);
    return name;
  }

  parse(): ParseResult {
    // Skip `use runar::prelude::*;` and other use declarations
    this.skipUseDecls();

    let parentClass: 'SmartContract' | 'StatefulSmartContract' | 'UnsafeSmartContract' = 'SmartContract';
    const properties: PropertyNode[] = [];
    const methods: MethodNode[] = [];
    // X-0052: the type each impl block names, checked once the contract is known.
    const implTypes: Array<{ name: string; loc: SourceLocation }> = [];
    let depth = 0; // open brackets of the items being skipped
    let outsideFunction = false;

    // Parse top-level declarations
    while (this.current().type !== 'eof') {
      // Skip attributes at top level (handled within struct/impl parsing)
      if (this.current().type === '#') {
        const attrStart = this.pos;
        const attr = this.parseAttribute();
        // Check for #[runar::contract] / #[runar::stateful_contract] /
        // #[runar::unsafe_contract] -> next should be struct
        if (
          this.attrText === 'runar::contract' ||
          this.attrText === 'runar::stateful_contract' ||
          this.attrText === 'runar::unsafe_contract'
        ) {
          // X-0052: exactly one contract struct, at the top level.
          if (this.contractName !== '') this.errors.push(makeDiagnostic(SECOND_CONTRACT_MESSAGE, 'error', this.loc()));
          if (depth !== 0) this.errors.push(makeDiagnostic(NESTED_CONTRACT_MESSAGE, 'error', this.loc()));
          // Optional pub keyword before struct
          if (this.current().type === 'pub') this.advance();
          if (this.current().type === 'struct') {
            const result = this.parseStructDecl();
            if (result) {
              this.contractName = result.name;
              this.contractLoc = result.structLoc;
              parentClass = result.parentClass;
              if (attr === 'runar::stateful_contract') {
                parentClass = 'StatefulSmartContract';
              } else if (attr === 'runar::unsafe_contract') {
                parentClass = 'UnsafeSmartContract';
              }
              properties.push(...result.properties);
              // D10: tx_preimage is the implicit preimage of a STATEFUL
              // contract, checked at every public method's entry. A contract
              // that resolves to stateless never checks it.
              if (result.txPreimageLoc && parentClass !== 'StatefulSmartContract') {
                this.errors.push(makeDiagnostic(STATELESS_TX_PREIMAGE_MESSAGE, 'error', result.txPreimageLoc));
              }
            }
          }
          continue;
        }
        // #[runar::methods] is no longer supported — bare `impl` blocks are
        // discovered directly. Emit a migration diagnostic; the `impl` branch
        // below still parses the block so recovery is clean.
        if (attr.startsWith('runar::methods')) {
          this.errors.push(makeDiagnostic(
            "#[runar::methods] is no longer supported — write a bare 'impl ContractName { ... }' block instead",
            'error',
            this.loc(),
          ));
          continue;
        }
        // X-0052: conditional compilation decides what is in the contract.
        const cfg = this.cfgKind(attrStart);
        if (cfg === 'test') this.skipTestOnlyItem();
        else if (cfg === 'other' && depth === 0) this.errors.push(makeDiagnostic(UNSUPPORTED_CFG_MESSAGE, 'error', this.loc()));
        // Other top-level attributes — skip
        continue;
      }

      // N-503: a struct without #[runar::contract] (or the stateful / unsafe
      // spellings) is not a contract; it falls through to the token skip below,
      // like every other tier.
      if (this.current().type === 'impl') {
        if (depth !== 0) {
          this.errors.push(makeDiagnostic(NESTED_IMPL_MESSAGE, 'error', this.loc()));
          this.advance();
          continue;
        }
        const target = this.tokens[this.pos + 1];
        if (target?.type === 'ident') implTypes.push({ name: target.value, loc: this.loc() });
        const implMethods = this.parseImplBlock();
        methods.push(...implMethods);
        continue;
      }

      const kind = this.current().type;
      if (kind === '(' || kind === '[' || kind === '{') depth++;
      else if (kind === ')' || kind === ']' || kind === '}') {
        if (depth === 0) this.errors.push(makeDiagnostic(OUTSIDE_CONTRACT, 'error', this.loc()));
        else depth--;
      } else if (kind === 'fn' || (kind === 'self' && !outsideFunction)) {
        // F-0424: a method here is lost. `self` catches one whose `fn` is misspelled.
        outsideFunction = true;
        this.errors.push(makeDiagnostic(RUST_OUTSIDE_FUNCTION, 'error', this.loc()));
      }
      // Skip unknown top-level tokens
      this.advance();
    }

    // N-284: no #[runar::contract] struct means there is no contract to
    // compile. Refuse it like Go/Rust/Zig/Ruby (null contract + one error)
    // instead of silently inventing an "UnnamedContract" placeholder.
    if (this.contractName === '') {
      this.errors.push(makeDiagnostic('no Rúnar contract struct found in Rust source', 'error'));
      return { contract: null, errors: this.errors };
    }

    for (const t of implTypes) {
      if (t.name !== this.contractName) {
        this.errors.push(makeDiagnostic(foreignImplMessage(t.name, this.contractName), 'error', t.loc));
      }
    }

    // Process init() method: extract property initializers
    const finalMethods: MethodNode[] = [];
    for (const m of methods) {
      if (m.name === 'init' && m.params.length === 0) {
        // N-093: init() is not a spending entry point, so a #[sighash] on it
        // would be dropped with the method.
        if (m.sighashType !== undefined) {
          this.errors.push(makeDiagnostic(lostDirectiveMessage('@sighash'), 'error', m.sourceLocation));
        }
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
    const loc: SourceLocation = this.contractLoc;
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
            sourceLocation: loc,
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

    const collision = identifierCollisionMessage(this.declared);
    if (collision !== null) {
      this.errors.push(makeDiagnostic(collision, 'error'));
    }

    return { contract, errors: this.errors };
  }

  // -----------------------------------------------------------------------
  // Use declaration skipping
  // -----------------------------------------------------------------------

  private skipUseDecls(): void {
    while (this.current().type === 'use') {
      while (this.current().type !== ';' && this.current().type !== 'eof') {
        this.advance();
      }
      if (this.current().type === ';') this.advance();
    }
  }

  /**
   * X-0052: classify the attribute just parsed, whose `#` token is at `start`:
   * exactly `cfg(test)`, another `cfg` / `cfg_attr`, or neither. Tokens other
   * than names, parentheses and `::` do not count, as in the native tiers'
   * attribute text. `r#cfg` is the same attribute as `cfg`.
   */
  private cfgKind(start: number): 'test' | 'other' | null {
    const text = this.tokens.slice(start + 2, this.pos - 1)
      .filter((t) => t.type === 'ident' || t.type === '(' || t.type === ')' || t.type === '::')
      .map((t) => t.value).join('');
    if (text === 'cfg(test)') return 'test';
    return /^r?cfg(_attr)?\(/.test(text) ? 'other' : null;
  }

  /**
   * X-0052: skip the item under `#[cfg(test)]`. rustc leaves it out of the
   * contract, so its impl blocks and functions are not contract methods.
   * `const`, `static`, `use` and `type` items end at their `;`: a `}` at
   * depth 0 can close a block operand (`{1} + {2}`). Any other item also
   * ends at the `}` of its body.
   */
  private skipTestOnlyItem(): void {
    const loc = this.loc();
    let depth = 0;
    let kind: 'unknown' | 'const' | 'semi' | 'block' = 'unknown';
    while (this.current().type !== 'eof') {
      const t = this.current().type;
      const v = this.current().value;
      if (depth === 0 && kind === 'const') {
        kind = ['fn', 'unsafe', 'async', 'extern'].includes(v) ? 'block' : 'semi';
      } else if (depth === 0 && kind === 'unknown' && !['#', '(', '[', 'pub'].includes(t)) {
        kind = v === 'const' ? 'const' : ['static', 'use', 'type'].includes(v) ? 'semi' : 'block';
      }
      if (t === '(' || t === '[' || t === '{') depth++;
      else if (t === ')' || t === ']' || t === '}') {
        if (depth === 0) return; // the enclosing block ends
        depth--;
      }
      this.advance();
      if (depth === 0 && t === ';') return;
      if (depth === 0 && t === '}' && kind !== 'semi') return;
    }
    this.errors.push(makeDiagnostic('unterminated #[cfg(test)] item', 'error', loc));
  }

  // -----------------------------------------------------------------------
  // Attribute parsing: #[...] -> returns the attribute content as a string
  // -----------------------------------------------------------------------

  /**
   * N-093: classify a field/method attribute as one of the two directives.
   * `#[embed_always]` and `#[sighash(FLAGS)]` (optionally `runar::`-qualified)
   * are the native spellings of `@embedAlways` / `@sighash`. For `sighash`,
   * `flags` is the `|`-joined identifier list, or `null` when the
   * parentheses are missing or hold any other token. Every other attribute
   * is returned as `other` with its compact text, exactly as before.
   */
  private parseDirectiveAttribute():
    | { kind: 'embed_always'; loc: SourceLocation }
    | { kind: 'sighash'; flags: string | null; loc: SourceLocation }
    | { kind: 'other'; content: string } {
    const loc = this.loc();
    const start = this.pos;
    const content = this.parseAttribute();
    const toks = this.tokens.slice(start + 2, this.pos - 1); // inside `#[` ... `]`
    let i = 0;
    if (toks[0]?.type === 'ident' && toks[0].value === 'runar' && toks[1]?.type === '::') i = 2;
    const name = toks[i]?.type === 'ident' ? toks[i]!.value : '';
    const rest = toks.slice(i + 1);
    if (name === 'embed_always' && rest.length === 0) return { kind: 'embed_always', loc };
    if (name === 'sighash') {
      const ok = rest.length >= 2 && rest[0]!.type === '(' && rest[rest.length - 1]!.type === ')' &&
        rest.slice(1, -1).every((t) => t.type === 'ident' || t.type === '|');
      return { kind: 'sighash', flags: ok ? rest.slice(1, -1).map((t) => t.value).join('') : null, loc };
    }
    return { kind: 'other', content };
  }

  /**
   * The text of the attribute parsed last, for the exact comparison with a
   * known attribute and for messages: names, `::` and parentheses, cut off
   * with ` ...` at anything else. The compact text skips the rest, so
   * `#[readonly = false]` read as `#[readonly]` (F-0425).
   */
  private attrText = '';

  private setAttrText(toks: RustToken[]): void {
    this.attrText = '';
    for (const [i, t] of toks.entries()) {
      if (!['ident', '::', '(', ')'].includes(t.type) || (t.type === 'ident' && toks[i - 1]?.type === 'ident')) {
        this.attrText += this.attrText === '' ? '...' : ' ...';
        return;
      }
      this.attrText += t.value;
    }
  }

  private parseAttribute(): string {
    const start = this.pos + 2; // after `#[`
    this.expect('#');
    this.expect('[');
    let content = '';
    let depth = 1;
    while (depth > 0 && this.current().type !== 'eof') {
      if (this.current().type === '[') depth++;
      if (this.current().type === ']') {
        depth--;
        if (depth === 0) break;
      }
      if (content.length > 0 &&
          this.current().type !== '(' && this.current().type !== ')' &&
          this.current().type !== '::' &&
          content[content.length - 1] !== '(' && content[content.length - 1] !== ':') {
        // Intentionally don't add spaces between attribute tokens to keep it compact
      }
      content += this.current().value;
      this.advance();
    }
    this.setAttrText(this.tokens.slice(start, this.pos));
    this.expect(']');
    return content;
  }

  // -----------------------------------------------------------------------
  // Struct declaration
  // -----------------------------------------------------------------------

  private parseStructDecl(): {
    name: string;
    parentClass: 'SmartContract' | 'StatefulSmartContract' | 'UnsafeSmartContract';
    properties: PropertyNode[];
    /** N-490: the `struct` keyword, where the synthesized constructor is anchored. */
    structLoc: SourceLocation;
    /** D10: where a `tx_preimage` field was declared, if one was. */
    txPreimageLoc: SourceLocation | null;
  } | null {
    const structToken = this.expect('struct');
    const structLoc: SourceLocation = { file: this.file, line: structToken.line, column: structToken.column };
    const nameToken = this.expect('ident');
    const name = nameToken.value;
    this.expect('{');

    const properties: PropertyNode[] = [];
    let hasMutableField = false;
    let txPreimageLoc: SourceLocation | null = null;

    while (this.current().type !== '}' && this.current().type !== 'eof') {
      const propLoc = this.loc();
      let readonly = false;
      let embedAlways = false;

      // Field attributes, any number and order: #[readonly], and N-093's
      // #[embed_always] (the native spelling of `@embedAlways`). A
      // #[sighash(...)] here annotates nothing and is refused.
      while (this.current().type === '#') {
        const attrStart = this.pos;
        const attr = this.parseDirectiveAttribute();
        if (attr.kind === 'embed_always') {
          embedAlways = true;
        } else if (attr.kind === 'sighash') {
          this.errors.push(makeDiagnostic(lostDirectiveMessage('@sighash'), 'error', attr.loc));
        } else if (this.attrText === 'readonly') {
          readonly = true;
        } else if (this.cfgKind(attrStart) !== null) {
          this.errors.push(makeDiagnostic(UNSUPPORTED_CFG_MESSAGE, 'error', this.loc()));
        } else {
          this.errors.push(makeDiagnostic(unsupportedFieldAttributeMessage(this.attrText), 'error', this.loc()));
        }
      }

      // Skip optional `pub` keyword
      if (this.current().type === 'pub') this.advance();

      // Field name
      const fieldNameRaw = this.expect('ident').value;
      const fieldName = this.declare(fieldNameRaw);

      // Colon + type
      this.expect(':');
      const propType = this.parseRustType();

      // Skip txPreimage — it's an implicit property injected by the compiler
      // for StatefulSmartContract. Rust contracts must declare all struct fields
      // explicitly, but txPreimage should not appear in the parsed AST. D10:
      // it does not make the contract stateful either; parse() refuses it if
      // the contract resolves to stateless.
      if (fieldName === 'txPreimage') {
        txPreimageLoc = propLoc;
        this.match(',');
        continue;
      }

      if (!readonly) hasMutableField = true;

      properties.push({
        kind: 'property',
        name: fieldName,
        type: propType,
        readonly,
        ...(embedAlways ? { embedAlways: true } : {}),
        sourceLocation: propLoc,
      });

      // Skip trailing comma
      this.match(',');
    }
    this.expect('}');

    const parentClass = hasMutableField ? 'StatefulSmartContract' : 'SmartContract';

    return { name, parentClass, properties, structLoc, txPreimageLoc };
  }

  // -----------------------------------------------------------------------
  // Type parsing
  // -----------------------------------------------------------------------

  private parseRustType(): TypeNode {
    // Handle reference types: &Type, &mut Type
    if (this.current().type === '&') {
      this.advance();
      if (this.current().type === 'mut') this.advance();
      return this.nest.nested(this.loc(), () => this.parseRustType());
    }

    // Handle array types: [Type; N]
    if (this.current().type === '[') {
      this.advance();
      const element = this.nest.nested(this.loc(), () => this.parseRustType());
      this.expect(';');
      const length = parseInt(this.expect('number').value, 10);
      this.expect(']');
      return { kind: 'fixed_array_type', element, length };
    }

    if (this.current().type === 'ident' || this.current().type === 'self') {
      const typeName = this.advance().value;
      const mapped = mapRustType(typeName);
      return makePrimitiveOrCustom(mapped);
    }

    // bool keyword
    if (this.current().type === 'true' || this.current().type === 'false') {
      // This shouldn't happen in type position but handle it gracefully
      this.advance();
      return makePrimitiveOrCustom('boolean');
    }

    // Fallback
    this.advance();
    return { kind: 'custom_type', name: 'unknown' };
  }

  // -----------------------------------------------------------------------
  // Impl block: impl Name { methods... }
  // -----------------------------------------------------------------------

  private parseImplBlock(): MethodNode[] {
    this.expect('impl');
    // Skip struct name
    if (this.current().type === 'ident') this.advance();
    this.expect('{');

    const methods: MethodNode[] = [];
    let reported = false; // one error for a run of unexpected tokens
    while (this.current().type !== '}' && this.current().type !== 'eof') {
      // #[public] is no longer supported — `pub fn` marks public methods.
      // Emit a migration diagnostic for any leftover attribute, then recover.
      // N-093: #[sighash(FLAGS)] is the native spelling of `@sighash`;
      // #[embed_always] on a method annotates nothing and is refused.
      const sighashSpecs: Array<string | null> = [];
      const unknown: CompilerDiagnostic[] = [];
      let testOnly = false;
      while (this.current().type === '#') {
        const attrStart = this.pos;
        const attr = this.parseDirectiveAttribute();
        const cfg = this.cfgKind(attrStart);
        if (attr.kind === 'sighash') {
          sighashSpecs.push(attr.flags);
        } else if (attr.kind === 'embed_always') {
          this.errors.push(makeDiagnostic(lostDirectiveMessage('@embedAlways'), 'error', attr.loc));
        } else if (this.attrText === 'public') {
          this.errors.push(makeDiagnostic(
            "#[public] is no longer supported — use 'pub fn' for public methods",
            'error',
            this.loc(),
          ));
        } else if (cfg === 'test') {
          testOnly = true;
        } else if (cfg === 'other') {
          this.errors.push(makeDiagnostic(UNSUPPORTED_CFG_MESSAGE, 'error', this.loc()));
        } else {
          unknown.push(makeDiagnostic(unsupportedMethodAttributeMessage(this.attrText), 'error', this.loc()));
        }
      }
      if (testOnly) {
        this.skipTestOnlyItem();
        continue;
      }
      this.errors.push(...unknown);

      // Doc comments are already handled by the tokenizer (skipped)

      // `pub fn` marks a public spending entry point; bare `fn` is a private helper.
      let isPublic = false;
      if (this.current().type === 'pub') {
        isPublic = true;
        this.advance();
      }

      if (this.current().type === 'fn') {
        const method = this.parseFnDecl(isPublic);
        if (method) {
          const sighash = resolveNativeSighash(method.name, isPublic, sighashSpecs);
          if (sighash && 'error' in sighash) {
            this.errors.push(makeDiagnostic(sighash.error, 'error', method.sourceLocation));
          } else if (sighash) {
            method.sighashType = sighash.value;
          }
          methods.push(method);
        }
      } else {
        for (const _ of sighashSpecs) {
          this.errors.push(makeDiagnostic(lostDirectiveMessage('@sighash'), 'error', this.loc()));
        }
        if (!reported) this.errors.push(makeDiagnostic("expected 'fn' in an impl block", 'error', this.loc()));
        reported = true;
        this.advance(); // skip unknown tokens in impl block
      }
    }
    this.expect('}');

    return methods;
  }

  // -----------------------------------------------------------------------
  // Function/method declaration
  // -----------------------------------------------------------------------

  private parseFnDecl(isPublic: boolean): MethodNode | null {
    const location = this.loc();
    this.expect('fn');

    // Method name
    const rawName = this.expect('ident').value;
    const name = this.declare(rawName);

    // Parameters
    this.expect('(');
    const params: ParamNode[] = [];
    let hasSelf = false;

    while (this.current().type !== ')' && this.current().type !== 'eof') {
      // Handle &self, &mut self, self
      if (this.current().type === '&') {
        this.advance();
        if (this.current().type === 'mut') this.advance();
        if (this.current().type === 'self') {
          hasSelf = true;
          this.advance();
          if (this.current().type === ',') this.advance();
          continue;
        }
        // If not self after &, this is a reference type parameter without name —
        // shouldn't happen in method signature, but handle gracefully
      }
      if (this.current().type === 'self') {
        hasSelf = true;
        this.advance();
        if (this.current().type === ',') this.advance();
        continue;
      }
      if (this.current().type === 'mut' &&
          this.tokens[this.pos + 1]?.type === 'self' as string) {
        hasSelf = true;
        this.advance(); // skip mut
        this.advance(); // skip self
        if (this.current().type === ',') this.advance();
        continue;
      }

      // Normal parameter: name: Type
      const paramNameRaw = this.expect('ident').value;
      this.expect(':');
      const paramType = this.parseRustType();

      params.push({
        kind: 'param',
        name: this.declare(paramNameRaw),
        type: paramType,
      });

      if (this.current().type === ',') this.advance();
    }
    this.expect(')');

    // N-050: a `pub fn` without a self receiver is an associated (static)
    // function, not a contract method; it used to become an entry point. A
    // private receiver-less `fn` stays a helper, like a Go free function (R9).
    if (isPublic && !hasSelf) {
      this.errors.push(makeDiagnostic(staticMethodMessage(rawName), 'error', location));
    }

    // Optional return type: -> Type
    let hasReturnType = false;
    let declaredReturn: TypeNode | undefined;
    if (this.current().type === '->') {
      this.advance();
      // N-331 refuses an unknown name; D12 FE-F4 keeps the declared type.
      const rt = this.parseRustType();
      checkReturnType(rt, name, location, this.errors, isPublic);
      declaredReturn = declaredReturnType(rt);
      hasReturnType = true;
    }

    // Body
    this.expect('{');
    const body: Statement[] = [];
    while (this.current().type !== '}' && this.current().type !== 'eof') {
      body.push(this.parseStatement());
    }
    this.expect('}');

    // Rust implicit returns: if the method has `-> Type` and the last statement
    // is an expression_statement (no semicolon in source), convert it to a
    // return_statement so the type checker can infer the return type.
    // N-511: also through the arms of a trailing if/else.
    if (hasReturnType) promoteTailReturns(body);

    const visibility: 'public' | 'private' = isPublic ? 'public' : 'private';

    return {
      kind: 'method',
      name,
      params,
      body,
      visibility,
      ...(declaredReturn !== undefined ? { returnType: declaredReturn } : {}),
      sourceLocation: location,
    };
  }

  // -----------------------------------------------------------------------
  // Statement parsing
  // -----------------------------------------------------------------------

  private parseStatement(): Statement {
    return this.nest.nested(this.loc(), () => this.parseStatementInner());
  }

  private parseStatementInner(): Statement {
    const location = this.loc();

    // return [expr];
    if (this.current().type === 'return') {
      this.advance();
      const value = (this.current().type !== ';' && this.current().type !== '}')
        ? this.parseExpression()
        : undefined;
      this.match(';');
      return { kind: 'return_statement', value, sourceLocation: location };
    }

    // if
    if (this.current().type === 'if') {
      return this.parseIfStatement();
    }

    // for i in 0..n { }
    if (this.current().type === 'for') {
      return this.parseForStatement();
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
        varType = this.parseRustType();
      }
      this.expect('=');
      const init = this.parseExpression();
      this.match(';');
      return { kind: 'variable_decl', name: varName, type: varType, mutable, init, sourceLocation: location };
    }

    // assert!(expr)
    if (this.current().type === 'ident' && this.current().value === 'assert' &&
        this.tokens[this.pos + 1]?.type === '!') {
      this.advance(); // skip 'assert'
      this.advance(); // skip '!'
      this.expect('(');
      const expr = this.parseExpression();
      this.expect(')');
      this.match(';');
      return {
        kind: 'expression_statement',
        expression: {
          kind: 'call_expr',
          callee: { kind: 'identifier', name: 'assert' },
          args: [expr],
          sourceLocation: location,
        },
        sourceLocation: location,
      };
    }

    // Expression statement (including assignments, calls, etc.)
    const expr = this.parseExpression();

    // Assignment: expr = expr
    if (this.current().type === '=') {
      this.advance();
      const value = this.parseExpression();
      this.match(';');
      return { kind: 'assignment', target: expr, value, sourceLocation: location };
    }

    // Compound assignments: +=, -=, *=, /=, %=
    if (this.current().type === '+=') {
      this.advance();
      const rhs = this.parseExpression();
      this.match(';');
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
      this.match(';');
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
      this.match(';');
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
      this.match(';');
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
      this.match(';');
      return {
        kind: 'assignment',
        target: expr,
        value: { kind: 'binary_expr', op: '%', left: expr, right: rhs },
        sourceLocation: location,
      };
    }

    this.match(';');
    return { kind: 'expression_statement', expression: expr, sourceLocation: location };
  }

  private parseIfStatement(): Statement {
    const location = this.loc();
    this.expect('if');

    // Rust if has no parentheses around the condition
    const condition = this.parseExpression();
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
        // else if -> nested if_statement in the else branch
        elseBranch = [this.nest.nested(this.loc(), () => this.parseIfStatement())];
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

    // for i in 0..n { body }
    // Parse loop variable
    const loopVarRaw = this.expect('ident').value;
    const loopVar = this.declare(loopVarRaw);
    this.expect('in');

    // Two loop headers, both of them real Rust that iterates exactly these
    // values:
    //
    //   for i in a..b        -> a, a+1, … b-1   (ascending)
    //   for i in (a..b).rev()-> b-1, b-2, … a   (DESCENDING)
    //
    // `.rev()` is what lets the Rust surface spell a countdown. A Rust range
    // only ever ascends — `(5..2)` is empty — so `step = -1` was unreachable
    // from this surface and no fixture could exercise it across all nine.
    // `Iterator::rev` is the language's own reversal, and it reverses the
    // half-open range: the descending loop starts at `b - 1` and ends at `a`
    // INCLUSIVE, which is why the guard below is `>=` against `a` rather than
    // `>` against something one lower.
    const hasParen = this.current().type === '(';
    if (hasParen) this.advance();

    // Parse range: start..end
    const rangeStart = this.parseExpression();

    // The '..' should have been consumed inside the expression parser if the
    // start is a literal, OR it might be the next token. We already lex '..'
    // as a single token. The expression parser does NOT handle '..', so it
    // will stop before consuming it.
    this.expect('..');
    const rangeEnd = this.parseExpression();

    let descending = false;
    if (hasParen) {
      this.expect(')');
      this.expect('.');
      const method = this.expect('ident');
      if (method.value !== 'rev') {
        this.errors.push(makeDiagnostic(
          `Unsupported range method '.${method.value}()' in for loop — only '.rev()' is supported`,
          'error',
          location,
        ));
      }
      this.expect('(');
      this.expect(')');
      descending = true;
    }

    // `(a..b).rev()` starts at `b - 1`. The unrolled loop model needs that
    // start as a compile-time literal — it synthesizes iteration k as
    // `start + k*step` — so fold the subtraction here when `b` is one, and
    // otherwise hand the un-foldable expression straight through so ANF
    // lowering raises its own "Cannot determine loop start" diagnostic rather
    // than this parser inventing a second wording for the same rule.
    let startExpr: Expression = rangeStart;
    let endExpr: Expression = rangeEnd;
    if (descending) {
      const upper = literalIntValue(rangeEnd);
      startExpr = upper === null
        ? rangeEnd
        : { kind: 'bigint_literal', value: upper - 1n };
      endExpr = rangeStart;
    }

    this.expect('{');
    const body: Statement[] = [];
    while (this.current().type !== '}' && this.current().type !== 'eof') {
      body.push(this.parseStatement());
    }
    this.expect('}');

    // Translate to C-style for: init=let i=start, cond=i<end, update=i++
    const init = {
      kind: 'variable_decl' as const,
      name: loopVar,
      mutable: true,
      init: startExpr,
      sourceLocation: location,
    };
    const condition = {
      kind: 'binary_expr' as const,
      op: (descending ? '>=' : '<') as BinaryOp,
      left: { kind: 'identifier' as const, name: loopVar },
      right: endExpr,
    };
    const update: Statement = {
      kind: 'expression_statement' as const,
      expression: descending
        ? {
          kind: 'decrement_expr' as const,
          operand: { kind: 'identifier' as const, name: loopVar },
          prefix: false,
        }
        : {
          kind: 'increment_expr' as const,
          operand: { kind: 'identifier' as const, name: loopVar },
          prefix: false,
        },
      sourceLocation: location,
    };

    return {
      kind: 'for_statement',
      init,
      condition,
      update,
      body,
      sourceLocation: location,
    };
  }

  // -----------------------------------------------------------------------
  // Expression parsing — ParserCore abstract methods
  // -----------------------------------------------------------------------

  /**
   * Override parsePostfixChain to apply snakeToCamel conversion on member
   * access properties and handle .clone() stripping.
   *
   * When the object is 'self', the property name is converted from snake_case
   * to camelCase and a `property_access` node is generated.
   *
   * `.clone()` calls are stripped — the expression becomes just the object.
   */
  protected parsePostfixChain(expr: Expression, selfNames: Set<string>): Expression {
    while (true) {
      // R-142: same locations the base ParserCore attaches — this override
      // exists only for snake_case conversion and `.clone()` stripping.
      const at = this.loc();
      if (this.current().type === '(') {
        // Function call
        this.advance();
        const args: Expression[] = [];
        while (this.current().type !== ')' && this.current().type !== 'eof') {
          // Strip leading & in arguments (reference operator)
          if (this.current().type === '&') {
            this.advance();
            // Skip 'mut' after &
            if (this.current().type === 'mut') this.advance();
          }
          args.push(this.parseExpression());
          if (this.current().type === ',') this.advance();
        }
        this.expect(')');
        expr = { kind: 'call_expr', callee: expr, args, sourceLocation: at };
      } else if (this.current().type === '.') {
        this.advance();
        const rawProp = this.current().value;
        this.advance();
        const prop = snakeToCamel(rawProp);

        // Check for .clone() — strip it
        if (prop === 'clone' && this.current().type === '(') {
          this.advance(); // '('
          this.expect(')');
          // expr stays unchanged — clone is stripped
          continue;
        }

        // self.property -> PropertyAccessExpr
        if (expr.kind === 'identifier' && selfNames.has(expr.name)) {
          expr = { kind: 'property_access', property: prop, sourceLocation: at };
        } else {
          expr = { kind: 'member_expr', object: expr, property: prop, sourceLocation: at };
        }
      } else if (this.current().type === '[') {
        this.advance();
        const index = this.parseExpression();
        this.expect(']');
        expr = { kind: 'index_access', object: expr, index, sourceLocation: at };
      } else {
        break;
      }
    }
    return expr;
  }

  protected parseUnary(): Expression {
    const at = this.loc();
    if (this.current().type === '!') {
      this.advance();
      return { kind: 'unary_expr', op: '!', operand: this.nest.nested(this.loc(), () => this.parseUnary()), sourceLocation: at };
    }
    if (this.current().type === '-') {
      this.advance();
      // F-0215: the tokenizer has refused two signs side by side.
      // Only this tier reads an operator after a `&`, so it looks past those.
      let n = this.pos;
      while (this.tokens[n]?.type === '&' || this.tokens[n]?.type === 'mut') n++;
      const next = this.tokens[n];
      if (next?.type === '-' && (next.line !== at.line || next.column !== at.column + 1)) {
        this.errors.push(makeDiagnostic(DECREMENT_MESSAGE, 'error', at));
      }
      // F-026: a signed-suffix minimum (`128i8`) is legal under this minus,
      // through parentheses, as rustc's overflowing_literals lint allows.
      let k = this.pos;
      let opens = 0;
      while (this.tokens[k]?.type === '(') { k++; opens++; }
      const lit = this.tokens[k] as RustToken | undefined;
      if (lit?.type === 'number' && lit.negOnly) {
        let closed = true;
        for (let j = 1; j <= opens; j++) if (this.tokens[k + j]?.type !== ')') closed = false;
        if (closed) lit.negOnly = false;
      }
      return { kind: 'unary_expr', op: '-', operand: this.nest.nested(this.loc(), () => this.parseUnary()), sourceLocation: at };
    }
    if (this.current().type === '~') {
      this.advance();
      return { kind: 'unary_expr', op: '~', operand: this.nest.nested(this.loc(), () => this.parseUnary()), sourceLocation: at };
    }
    // Skip reference operator & in expression context
    if (this.current().type === '&') {
      this.advance();
      if (this.current().type === 'mut') this.advance();
      return this.nest.nested(this.loc(), () => this.parseUnary());
    }

    let expr = this.parsePrimary();
    expr = this.parsePostfixChain(expr, this.selfNames);
    return expr;
  }

  protected parsePrimary(): Expression {
    const t = this.current();

    // Number literal
    if (t.type === 'number') {
      const nt = t as RustToken;
      if (nt.negOnly) this.errors.push(makeDiagnostic(invalidIntegerLiteral('rs', nt.raw ?? nt.value), 'error', this.loc()));
      this.advance();
      return { kind: 'bigint_literal', value: BigInt(t.value) };
    }

    // Hex string literal
    if (t.type === 'hexstring') {
      this.advance();
      return { kind: 'bytestring_literal', value: t.value, sourceLocation: { file: this.file, line: t.line, column: t.column } };
    }

    // String literal — used for hex-encoded ByteString values
    if (t.type === 'string') {
      this.advance();
      return { kind: 'bytestring_literal', value: t.value, sourceLocation: { file: this.file, line: t.line, column: t.column } };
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

    // Array literal: [expr, expr, ...]
    if (t.type === '[') {
      this.advance();
      const elements: Expression[] = [];
      while (this.current().type !== ']' && this.current().type !== 'eof') {
        elements.push(this.parseExpression());
        if (this.current().type === ',') this.advance();
      }
      this.expect(']');
      return { kind: 'array_literal', elements };
    }

    // self keyword
    if (t.type === 'self') {
      this.advance();
      return { kind: 'identifier', name: 'self' };
    }

    // Identifier
    if (t.type === 'ident') {
      this.advance();
      const camelName = snakeToCamel(t.value);
      const name = mapRustBuiltin(camelName);
      return { kind: 'identifier', name, sourceLocation: { file: this.file, line: t.line, column: t.column } };
    }

    // Nothing in the Rust surface syntax can start an expression with this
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
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * The integer value of a literal expression, or null when it is not one.
 *
 * A negative literal arrives as a unary minus over a positive one, so both
 * shapes have to be walked — the same walk `extractBigIntValue` does in ANF
 * lowering, for the same reason (N-138).
 */
function literalIntValue(expr: Expression): bigint | null {
  if (expr.kind === 'bigint_literal') return expr.value;
  if (expr.kind === 'unary_expr' && expr.op === '-') {
    const inner = literalIntValue(expr.operand);
    return inner === null ? null : -inner;
  }
  return null;
}

export function parseRustSource(source: string, fileName?: string): ParseResult {
  // R-146: this function is exported from the package index, so the
  // dispatcher's size guard has to be here too — see ./source-limits.ts.
  assertSourceWithinLimits(source, 'parseRustSource');
  const file = fileName ?? 'contract.runar.rs';
  // X-0007: the dispatcher's lone-CR refusal, here too for the same reason.
  const loneCr = loneCarriageReturnResult(source, file);
  if (loneCr) return loneCr;
  const errors: CompilerDiagnostic[] = [];
  const tokens = tokenize(source, file, errors);
  const parser = new RustParser(tokens, file, errors);
  return withNestingLimit(file, () => parser.parse());
}
