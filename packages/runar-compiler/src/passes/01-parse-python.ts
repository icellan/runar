/**
 * Python parser for Rúnar contracts.
 *
 * Parses `.runar.py` files into the same Rúnar AST that the TypeScript
 * parser produces. Uses hand-written tokenizer with INDENT/DEDENT tokens
 * (for significant whitespace) plus recursive descent.
 *
 * Python syntax conventions:
 *   - `class Foo(SmartContract):` / `class Foo(StatefulSmartContract):`
 *   - `@public` decorator for public methods
 *   - `self.prop` for property access (maps to `this.prop`)
 *   - `assert_(expr)` or `assert expr` for assertions
 *   - `snake_case` names converted to `camelCase` in AST
 *   - `//` integer division maps to `/` in AST (OP_DIV)
 *   - `and`/`or`/`not` for boolean operators
 *   - `Readonly[T]` for readonly properties in stateful contracts
 *   - `for i in range(n):` for bounded loops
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
import { checkReturnType, declaredReturnType, invalidEscapeSequenceMessage, loopVariableRebindMessage, makeDiagnostic, METHOD_NAMED_CONSTRUCTOR, missingInitializerMessage, PY_IMPORT_ALIAS, pyImportAliasRenames, PY_LOWERCASE_BOOL, PY_NONE_VALUE, parameterRebindInBlockMessage, staticMethodMessage, unexpectedClassBodyTokenMessage, unexpectedTokenAfterClassMessage, unsupportedStatementMessage, PY_BYTES_NON_ASCII, PY_CHAINED_COMPARISON, PY_FROMHEX_STRING_LITERAL, PY_STATEMENT_LINE_BREAK, UNTERMINATED_STRING_LITERAL } from '../errors.js';
import { lostDirectiveMessage, resolveNativeSighash } from './sighash-directive.js';
import type { ParseResult } from './01-parse.js';
import { assertSourceWithinLimits, loneCarriageReturnResult, NestingCounter, withNestingLimit } from './source-limits.js';
import { invalidIntegerLiteral, parseIntLiteral, scanNumberEnd } from './int-literal.js';

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

type TokenType =
  | 'class' | 'def' | 'if' | 'elif' | 'else' | 'for' | 'in' | 'range'
  | 'return' | 'pass' | 'True' | 'False' | 'None'
  | 'and' | 'or' | 'not' | 'self' | 'super'
  | 'from' | 'import' | 'assert'
  | 'ident' | 'number' | 'hexstring' | 'string'
  | '(' | ')' | '[' | ']' | ':' | ',' | '.' | '->' | '@'
  | '+' | '-' | '*' | '/' | '//' | '%' | '**'
  | '==' | '!=' | '<' | '<=' | '>' | '>=' | '<<' | '>>'
  | '&' | '|' | '^' | '~' | '!'
  | '=' | '+=' | '-=' | '*=' | '/=' | '//=' | '%='
  | 'INDENT' | 'DEDENT' | 'NEWLINE'
  | 'eof';

interface Token {
  type: TokenType;
  value: string;
  line: number;
  column: number;
}

const KEYWORDS = new Map<string, TokenType>([
  ['class', 'class'], ['def', 'def'], ['if', 'if'], ['elif', 'elif'],
  ['else', 'else'], ['for', 'for'], ['in', 'in'], ['range', 'range'],
  ['return', 'return'], ['pass', 'pass'], ['True', 'True'], ['False', 'False'],
  ['None', 'None'], ['and', 'and'], ['or', 'or'], ['not', 'not'],
  ['self', 'self'], ['super', 'super'], ['from', 'from'], ['import', 'import'],
  ['assert', 'assert'],
]);

/**
 * N-053: the tokens that can begin an expression and are not already a
 * statement form of their own. A statement starting with one of these is an
 * expression statement; a statement starting with anything else is refused.
 */
const PY_EXPRESSION_START: ReadonlySet<TokenType> = new Set<TokenType>([
  'number', 'string', 'hexstring', 'True', 'False', 'None',
  '(', '[', '-', '~', '!', 'not',
]);

/** F-203: the single-character escapes CPython defines for bytes and str. */
const PY_SIMPLE_ESCAPES: ReadonlyMap<string, number> = new Map([
  ['\\', 0x5c], ["'", 0x27], ['"', 0x22], ['a', 0x07], ['b', 0x08],
  ['f', 0x0c], ['n', 0x0a], ['r', 0x0d], ['t', 0x09], ['v', 0x0b],
]);

const isOctal = (c: string | undefined): boolean => c !== undefined && c >= '0' && c <= '7';
const isHexDigit = (c: string | undefined): boolean => c !== undefined && /^[0-9a-fA-F]$/.test(c);

/**
 * F-203: decode the body of a .runar.py quoted literal (the text between the
 * quotes) the way CPython decodes a bytes (`bytes = true`) or str literal.
 * Returns the decoded text, its bytes as hex (meaningful for bytes only) and
 * the first refusal, or null. A body ending in a lone backslash only arises for an
 * unterminated literal, which the tokenizer already refuses; it is dropped.
 * `\xHH` keeps its two hex digits verbatim in `hex` so the literal's spelling
 * reaches the IR unchanged.
 */
function decodePyLiteral(body: string, bytes: boolean): { text: string; hex: string; error: string | null } {
  let text = '';
  let hex = '';
  const push = (v: number): void => { text += String.fromCharCode(v); hex += v.toString(16).padStart(2, '0'); };
  let i = 0;
  while (i < body.length) {
    const c = body[i]!;
    if (bytes && c.charCodeAt(0) >= 0x80) return { text, hex, error: PY_BYTES_NON_ASCII };
    if (c !== '\\') { text += c; if (bytes) hex += c.charCodeAt(0).toString(16).padStart(2, '0'); i++; continue; }
    if (i + 1 >= body.length) break;
    const e = body[i + 1]!;
    const simple = PY_SIMPLE_ESCAPES.get(e);
    if (simple !== undefined) { push(simple); i += 2; continue; }
    if (isOctal(e)) {
      let j = i + 1;
      while (j < body.length && j < i + 4 && isOctal(body[j])) j++;
      const v = parseInt(body.slice(i + 1, j), 8);
      if (v > 0xff) return { text, hex, error: invalidEscapeSequenceMessage(body.slice(i, j)) };
      push(v);
      i = j;
      continue;
    }
    if (e === 'x') {
      if (!isHexDigit(body[i + 2]) || !isHexDigit(body[i + 3])) {
        return { text, hex, error: invalidEscapeSequenceMessage('\\x') };
      }
      text += String.fromCharCode(parseInt(body.slice(i + 2, i + 4), 16));
      hex += body.slice(i + 2, i + 4);
      i += 4;
      continue;
    }
    if (bytes && e.charCodeAt(0) >= 0x80) return { text, hex, error: PY_BYTES_NON_ASCII };
    // Anything else — including str's \N{..}, \u and \U, which the surface
    // does not support — is refused.
    return { text, hex, error: invalidEscapeSequenceMessage('\\' + String.fromCodePoint(body.codePointAt(i + 1)!)) };
  }
  return { text, hex, error: null };
}

/**
 * F-203: scan a single-line quoted literal starting just after its opening
 * quote. A backslash always takes the next character with it (so an escaped
 * quote does not close the literal); a backslash at the line break is a
 * continuation, which this surface does not support — the literal is then
 * unterminated. Returns the body and the index just past the scan.
 */
function scanPyQuoted(line: string, start: number, quote: string): { body: string; end: number; closed: boolean } {
  let pos = start;
  while (pos < line.length && line[pos] !== quote) {
    pos += line[pos] === '\\' ? 2 : 1;
  }
  if (pos > line.length) pos = line.length;
  const body = line.slice(start, pos);
  return pos < line.length ? { body, end: pos + 1, closed: true } : { body, end: pos, closed: false };
}

function tokenize(source: string, file: string, errors: CompilerDiagnostic[]): Token[] {
  const tokens: Token[] = [];
  // X-0006: a lone CR (not followed by LF) is a line break, as in CPython and
  // the Go, Python, Zig and Java tiers. Splitting on '\n' alone let a lone CR
  // extend a `#` comment over the next statement, which was then dropped.
  // LF and CRLF sources are unchanged by this rewrite.
  const lines = source.replace(/\r(?!\n)/g, '\n').split('\n');
  const indentStack: number[] = [0];

  // Track state for multi-line expressions (parentheses nesting)
  let parenDepth = 0;

  // Track multi-line triple-quoted strings (docstrings).
  // When non-null, holds the closing quote sequence ('"""' or "'''").
  let inTripleQuote: string | null = null;
  // F-011: where the open triple-quoted string started; if it is still open
  // at end of file it is unterminated.
  let tripleStart = { line: 0, column: 0 };
  function unterminated(line: number, column: number) {
    errors.push(makeDiagnostic(UNTERMINATED_STRING_LITERAL, 'error', { file, line, column }));
  }

  // F-0216: the index of the closing triple quote at or after `from`, or -1. A
  // backslash escapes the next character, so an escaped quote never closes the
  // string (CPython); one at the end of the line escapes the line break.
  function findTripleClose(line: string, quote: string, from: number): number {
    for (let i = from; i < line.length; i++) {
      if (line[i] === '\\') i++;
      else if (line.startsWith(quote, i)) return i;
    }
    return -1;
  }

  // F-0185: only whitespace or a `#` comment may follow a closing triple
  // quote on its line. These lines are skipped whole, so any code there would
  // otherwise be dropped silently (e.g. `"""doc"""; assert_(...)`).
  // Whitespace here is ' ' and '\t' only (the same set in every tier); any
  // other character, Unicode spaces included, is refused.
  function refuseCodeAfterClose(line: string, afterClose: number, lineNum: number) {
    let column = afterClose;
    while (column < line.length && (line[column] === ' ' || line[column] === '\t')) column++;
    if (column < line.length && line[column] !== '#') {
      errors.push(makeDiagnostic(PY_STATEMENT_LINE_BREAK, 'error', { file, line: lineNum, column }));
    }
  }

  function add(type: TokenType, value: string, line: number, col: number) {
    tokens.push({ type, value, line, column: col });
  }

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const rawLine = lines[lineIdx]!;
    const lineNum = lineIdx + 1;

    // Strip trailing \r
    const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine;

    // If we're inside a multi-line triple-quoted string, skip until closing.
    if (inTripleQuote !== null) {
      const closeAt = findTripleClose(line, inTripleQuote, 0);
      if (closeAt !== -1) {
        refuseCodeAfterClose(line, closeAt + 3, lineNum);
        inTripleQuote = null;
      }
      continue;
    }

    // Skip blank lines and comment-only lines (they don't affect indentation)
    const stripped = line.trimStart();
    if (stripped === '' || stripped.startsWith('#')) {
      continue;
    }

    // Skip lines that are standalone triple-quoted docstrings (single-line or opening).
    // These appear as: """docstring""" or '''docstring''' (single line)
    // or opening: """multi-line docstring or '''multi-line docstring
    if (stripped.startsWith('"""') || stripped.startsWith("'''")) {
      const quote = stripped.substring(0, 3);
      // Check if the closing triple-quote is on the same line (after position 3)
      const closeIdx = findTripleClose(stripped, quote, 3);
      if (closeIdx === -1) {
        // Multi-line docstring: skip until closing quote found
        inTripleQuote = quote;
        tripleStart = { line: lineNum, column: line.length - stripped.length };
      } else {
        refuseCodeAfterClose(line, line.length - stripped.length + closeIdx + 3, lineNum);
      }
      // Either way, skip this line (it's a docstring, not code)
      continue;
    }

    // Compute indent level (only at paren depth 0)
    if (parenDepth === 0) {
      let indent = 0;
      for (let i = 0; i < line.length; i++) {
        if (line[i] === ' ') indent++;
        else if (line[i] === '\t') indent += 4;
        else break;
      }

      if (indent > indentStack[indentStack.length - 1]!) {
        indentStack.push(indent);
        add('INDENT', '', lineNum, 0);
      } else if (indent < indentStack[indentStack.length - 1]!) {
        while (indentStack.length > 1 && indentStack[indentStack.length - 1]! > indent) {
          indentStack.pop();
          add('DEDENT', '', lineNum, 0);
        }
      }
    }

    // Tokenize the content of this line
    let pos = stripped.length < line.length ? line.length - stripped.length : 0;

    while (pos < line.length) {
      const ch = line[pos]!;
      const col = pos;

      // Whitespace within line
      if (ch === ' ' || ch === '\t') {
        pos++;
        continue;
      }

      // Comment
      if (ch === '#') {
        break; // rest of line is comment
      }

      // Decorators
      if (ch === '@') {
        pos++;
        add('@', '@', lineNum, col);
        continue;
      }

      // Three-char operators: //= **
      if (ch === '/' && pos + 2 < line.length && line[pos + 1] === '/' && line[pos + 2] === '=') {
        add('//=', '//=', lineNum, col);
        pos += 3;
        continue;
      }
      if (ch === '*' && pos + 1 < line.length && line[pos + 1] === '*') {
        add('**', '**', lineNum, col);
        pos += 2;
        continue;
      }

      // Two-char operators
      if (ch === '/' && pos + 1 < line.length && line[pos + 1] === '/') {
        add('//', '//', lineNum, col);
        pos += 2;
        continue;
      }
      if (ch === '=' && pos + 1 < line.length && line[pos + 1] === '=') {
        add('==', '==', lineNum, col);
        pos += 2;
        continue;
      }
      if (ch === '!' && pos + 1 < line.length && line[pos + 1] === '=') {
        add('!=', '!=', lineNum, col);
        pos += 2;
        continue;
      }
      if (ch === '<' && pos + 1 < line.length && line[pos + 1] === '=') {
        add('<=', '<=', lineNum, col);
        pos += 2;
        continue;
      }
      if (ch === '>' && pos + 1 < line.length && line[pos + 1] === '=') {
        add('>=', '>=', lineNum, col);
        pos += 2;
        continue;
      }
      if (ch === '<' && pos + 1 < line.length && line[pos + 1] === '<') {
        add('<<', '<<', lineNum, col);
        pos += 2;
        continue;
      }
      if (ch === '>' && pos + 1 < line.length && line[pos + 1] === '>') {
        add('>>', '>>', lineNum, col);
        pos += 2;
        continue;
      }
      if (ch === '+' && pos + 1 < line.length && line[pos + 1] === '=') {
        add('+=', '+=', lineNum, col);
        pos += 2;
        continue;
      }
      if (ch === '-' && pos + 1 < line.length && line[pos + 1] === '=') {
        add('-=', '-=', lineNum, col);
        pos += 2;
        continue;
      }
      if (ch === '*' && pos + 1 < line.length && line[pos + 1] === '=') {
        add('*=', '*=', lineNum, col);
        pos += 2;
        continue;
      }
      if (ch === '/' && pos + 1 < line.length && line[pos + 1] === '=') {
        add('/=', '/=', lineNum, col);
        pos += 2;
        continue;
      }
      if (ch === '%' && pos + 1 < line.length && line[pos + 1] === '=') {
        add('%=', '%=', lineNum, col);
        pos += 2;
        continue;
      }
      if (ch === '-' && pos + 1 < line.length && line[pos + 1] === '>') {
        add('->', '->', lineNum, col);
        pos += 2;
        continue;
      }

      // Parentheses (track depth for multi-line expressions)
      if (ch === '(') { parenDepth++; add('(', '(', lineNum, col); pos++; continue; }
      if (ch === ')') { parenDepth = Math.max(0, parenDepth - 1); add(')', ')', lineNum, col); pos++; continue; }
      if (ch === '[') { parenDepth++; add('[', '[', lineNum, col); pos++; continue; }
      if (ch === ']') { parenDepth = Math.max(0, parenDepth - 1); add(']', ']', lineNum, col); pos++; continue; }

      // Single-char operators & delimiters
      if (',:+-%&|^~!'.includes(ch)) {
        add(ch as TokenType, ch, lineNum, col);
        pos++;
        continue;
      }
      if (ch === '.') {
        add('.', '.', lineNum, col);
        pos++;
        continue;
      }
      if (ch === '<') { add('<', '<', lineNum, col); pos++; continue; }
      if (ch === '>') { add('>', '>', lineNum, col); pos++; continue; }
      if (ch === '=') { add('=', '=', lineNum, col); pos++; continue; }
      if (ch === '*') { add('*', '*', lineNum, col); pos++; continue; }
      if (ch === '/') { add('/', '/', lineNum, col); pos++; continue; }

      // Byte string: b'..' or b".." — escapes decode as in CPython (F-203).
      if (ch === 'b' && pos + 1 < line.length && (line[pos + 1] === '\'' || line[pos + 1] === '"')) {
        const scan = scanPyQuoted(line, pos + 2, line[pos + 1]!);
        pos = scan.end;
        // F-011: a single-line literal that reaches the line break is
        // unterminated; it must never run on into the next line.
        if (!scan.closed) unterminated(lineNum, col);
        const dec = decodePyLiteral(scan.body, true);
        if (dec.error !== null) errors.push(makeDiagnostic(dec.error, 'error', { file, line: lineNum, column: col }));
        add('hexstring', dec.hex, lineNum, col);
        continue;
      }

      // String literals: handle triple-quoted strings first, then single-quoted
      if (ch === '\'' || ch === '"') {
        // Check for triple-quoted string (docstring): """ or '''
        if (pos + 2 < line.length && line[pos + 1] === ch && line[pos + 2] === ch) {
          const tripleQuote = ch + ch + ch;
          pos += 3; // skip opening triple-quote
          // Check if closing triple-quote is on this same line
          const closeIdx = findTripleClose(line, tripleQuote, pos);
          if (closeIdx !== -1) {
            pos = closeIdx + 3; // skip to after closing triple-quote
          } else {
            // Multi-line: skip rest of this line, mark for skipping subsequent lines
            inTripleQuote = tripleQuote;
            tripleStart = { line: lineNum, column: col };
            break; // stop tokenizing this line
          }
          continue; // triple-quoted strings are docstrings — skip, don't emit a token
        }

        const scan = scanPyQuoted(line, pos + 1, ch);
        pos = scan.end;
        if (!scan.closed) unterminated(lineNum, col); // F-011: reached the line break
        // F-203: a str literal decodes the same escapes as CPython does.
        const dec = decodePyLiteral(scan.body, false);
        if (dec.error !== null) errors.push(makeDiagnostic(dec.error, 'error', { file, line: lineNum, column: col }));
        add('string', dec.text, lineNum, col);
        continue;
      }

      // Numbers (F-026): the whole glued [0-9A-Za-z_] run is one literal.
      if (ch >= '0' && ch <= '9') {
        const end = scanNumberEnd(line, pos);
        const text = line.slice(pos, end);
        pos = end;
        const lit = parseIntLiteral('py', text);
        if (!lit) errors.push(makeDiagnostic(invalidIntegerLiteral('py', text), 'error', { file, line: lineNum, column: col }));
        add('number', lit ? lit.value.toString() : '0', lineNum, col);
        continue;
      }

      // Identifiers and keywords
      if (/[a-zA-Z_]/.test(ch)) {
        let val = '';
        while (pos < line.length && /[a-zA-Z0-9_]/.test(line[pos]!)) {
          val += line[pos];
          pos++;
        }
        const kw = KEYWORDS.get(val);
        add(kw || 'ident', val, lineNum, col);
        continue;
      }

      // Unrecognized character — reject it rather than dropping it silently.
      errors.push(makeDiagnostic(
        `Unexpected character '${ch}'`,
        'error',
        { file, line: lineNum, column: col },
      ));
      pos++;
    }

    // Emit NEWLINE at end of significant line (only if not inside parens)
    if (parenDepth === 0) {
      add('NEWLINE', '', lineNum, line.length);
    }
  }

  // F-011: a triple-quoted string still open at end of file swallowed every
  // line after it; refuse it instead.
  if (inTripleQuote !== null) unterminated(tripleStart.line, tripleStart.column);

  // Emit remaining DEDENTs
  while (indentStack.length > 1) {
    indentStack.pop();
    add('DEDENT', '', lines.length, 0);
  }

  add('eof', '', lines.length + 1, 0);
  return tokens;
}

// ---------------------------------------------------------------------------
// Name conversion helpers
// ---------------------------------------------------------------------------

/** Convert snake_case to camelCase. Single words pass through unchanged. */
function snakeToCamel(name: string): string {
  // Preserve dunder names (__init__, __foo__) unchanged
  if (name.startsWith('__') && name.endsWith('__') && name.length >= 4) {
    return name;
  }

  // Strip trailing underscore (e.g. assert_ -> assert)
  let n = name.endsWith('_') && name !== '_' ? name.slice(0, -1) : name;

  // Strip leading single underscore for private methods (Python convention:
  // _helper -> helper). Matches Go/Python/Zig/Ruby parser behavior.
  if (n.startsWith('_') && !n.startsWith('__')) {
    n = n.slice(1);
  }

  return snakeToCamelCore(n);
}

/** N-404: the AST name of a contract METHOD (declaration and `self.<m>(...)`
 *  call). Generic snake->camel, except `require_output_p2pkh`, which keeps the
 *  intrinsic's spelling like every other tier: a method of that name then hits
 *  the same `requireOutputP2PKH` refusal a native `.runar.ts` method does,
 *  rather than being accepted under the distinct name `requireOutputP2pkh`. */
function methodAstName(raw: string): string {
  return raw === 'require_output_p2pkh' ? 'requireOutputP2PKH' : snakeToCamel(raw);
}

/** Map Python built-in function names to AST callee names. */
function mapBuiltinName(name: string): string {
  // Exact-match special cases (names that don't follow simple snake_case → camelCase)
  const SPECIAL: Record<string, string> = {
    'assert_': 'assert',
    'verify_wots': 'verifyWOTS',
    'verify_wots_plus': 'verifyWOTSPlus',
    'verify_slh_dsa_sha2_128s': 'verifySLHDSA_SHA2_128s',
    'verify_slh_dsa_sha2_128f': 'verifySLHDSA_SHA2_128f',
    'verify_slh_dsa_sha2_192s': 'verifySLHDSA_SHA2_192s',
    'verify_slh_dsa_sha2_192f': 'verifySLHDSA_SHA2_192f',
    'verify_slh_dsa_sha2_256s': 'verifySLHDSA_SHA2_256s',
    'verify_slh_dsa_sha2_256f': 'verifySLHDSA_SHA2_256f',
    'verify_rabin_sig': 'verifyRabinSig',
    'check_sig': 'checkSig',
    'check_multi_sig': 'checkMultiSig',
    'check_preimage': 'checkPreimage',
    'hash160': 'hash160',
    'hash256': 'hash256',
    'sha256': 'sha256',
    'ripemd160': 'ripemd160',
    'num2bin': 'num2bin',
    'reverse_bytes': 'reverseBytes',
    'extract_locktime': 'extractLocktime',
    'extract_output_hash': 'extractOutputHash',
    'extract_amount': 'extractAmount',
    'extract_version': 'extractVersion',
    'extract_sequence': 'extractSequence',
    'ec_add': 'ecAdd',
    'ec_mul': 'ecMul',
    'ec_mul_gen': 'ecMulGen',
    'ec_negate': 'ecNegate',
    'ec_on_curve': 'ecOnCurve',
    'ec_mod_reduce': 'ecModReduce',
    'ec_encode_compressed': 'ecEncodeCompressed',
    'ec_make_point': 'ecMakePoint',
    'ec_point_x': 'ecPointX',
    'ec_point_y': 'ecPointY',
    // P-256 / secp256r1
    'p256_add': 'p256Add',
    'p256_mul': 'p256Mul',
    'p256_mul_gen': 'p256MulGen',
    'p256_negate': 'p256Negate',
    'p256_on_curve': 'p256OnCurve',
    'p256_encode_compressed': 'p256EncodeCompressed',
    'verify_ecdsa_p256': 'verifyECDSA_P256',
    // P-384 / secp384r1
    'verify_ecdsa_p384': 'verifyECDSA_P384',
    'bb_field_add': 'bbFieldAdd',
    'bb_field_sub': 'bbFieldSub',
    'bb_field_mul': 'bbFieldMul',
    'bb_field_inv': 'bbFieldInv',
    'merkle_root_sha256': 'merkleRootSha256',
    'merkle_root_hash256': 'merkleRootHash256',
    'mul_div': 'mulDiv',
    'percent_of': 'percentOf',
    // Names the mechanical snake -> camel rule cannot produce: a digit
    // ('to' -> '2') or an all-lowercase builtin with no interior capital.
    'int_to_str': 'int2str',
    'safe_div': 'safediv',
    'safe_mod': 'safemod',
    'div_mod': 'divmod',
    // The all-caps PKH token does not survive snake -> camel either
    // (it would come back as `requireOutputP2pkh`).
    'require_output_p2pkh': 'requireOutputP2PKH',
    'add_output': 'addOutput',
    'add_raw_output': 'addRawOutput',
    'add_data_output': 'addDataOutput',
    'get_state_script': 'getStateScript',
  };
  // F-0738: own entries only; a plain-object index also finds inherited members
  // (`constructor`, `toString`, ...) and returned a function as a name.
  const special = Object.hasOwn(SPECIAL, name) ? SPECIAL[name] : undefined;
  if (special) return special;

  // Names that pass through unchanged
  if (['bool', 'abs', 'min', 'max', 'len', 'pow', 'cat', 'within',
       'safediv', 'safemod', 'clamp', 'sign', 'sqrt', 'gcd', 'divmod',
       'log2', 'substr'].includes(name)) {
    return name;
  }

  // Default: snake_case -> camelCase
  return snakeToCamel(name);
}

/** Map Python type names to Rúnar AST types. */
function mapPyType(name: string): string {
  switch (name) {
    case 'Bigint': case 'int': case 'Int': return 'bigint';
    case 'bool': case 'Bool': return 'boolean';
    case 'ByteString': case 'bytes': return 'ByteString';
    case 'PubKey': return 'PubKey';
    case 'Sig': return 'Sig';
    case 'Addr': return 'Addr';
    case 'Sha256':
    case 'Sha256Digest':
      return 'Sha256';
    case 'Ripemd160': return 'Ripemd160';
    case 'SigHashPreimage': return 'SigHashPreimage';
    case 'RabinSig': return 'RabinSig';
    case 'RabinPubKey': return 'RabinPubKey';
    case 'Point': return 'Point';
    case 'P256Point': return 'P256Point';
    case 'P384Point': return 'P384Point';
    default: return name;
  }
}

const PRIMITIVE_TYPES = new Set<string>([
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

/**
 * Emitted for a `range` step the unrolled loop model cannot represent.
 *
 * Shared verbatim with the Go, Rust, Python, Zig, Ruby and Java tiers.
 */
const RANGE_STEP_DIAGNOSTIC =
  "range() step must be 1 or -1. The unrolled loop carries only a start value " +
  "and a unit step, so any other step -- range(0, 10, 2), say -- cannot be " +
  "represented and would be discarded.";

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

/**
 * F-0425: decorators a method may carry. Any other one is refused, not dropped:
 * a misspelled `@public` made the method private, so the script lost that
 * spending path. The last two have their own refusal (N-050).
 */
const KNOWN_DECORATORS: ReadonlySet<string> = new Set(['public', 'staticmethod', 'classmethod']);

class PyParser {
  private tokens: Token[];
  private pos = 0;
  private file: string;
  private errors: CompilerDiagnostic[];
  /** F-213 measure (A): parse nesting. */
  private readonly nest = new NestingCounter();
  /** F-017: (source spelling, Rúnar name) of every declared identifier. */
  private declared: Array<[string, string]> = [];
  /**
   * N-046: the locals already bound in the current method, so a later
   * `name = expr` of one of them is emitted as an `assignment`, not a fresh
   * `variable_decl`. Python is function-scoped, so rebinding an existing local
   * inside a loop body or an if-arm IS an assignment; ANF lowering alpha-renames
   * a `variable_decl` that reuses an enclosing binding's name (block-scoped
   * shadowing in every other surface). Snapshot/restored around if-branches
   * and loop bodies exactly as the Ruby parser's `declaredLocals`, so a name
   * first bound inside a branch stays branch-local as before.
   */
  private declaredLocals: Set<string> = new Set();
  /** F-0035: the current method's parameters (AST names). */
  private methodParams: Set<string> = new Set();
  /**
   * F-0428 (round 2): every `for` loop variable of the class, checked against
   * the property names once the whole class is parsed (a bare name that is not
   * a local reads the property, so a read after the loop would see it).
   */
  private loopVars: Array<{ name: string; raw: string; loc: SourceLocation }> = [];
  /** F-0035: statement-list nesting; 1 is the method body itself. */
  private blockDepth = 0;

  /** F-0035: refuse a block-local declaration that shadows a parameter. */
  private refuseParameterRebindInBlock(name: string, rawName: string, loc: SourceLocation): void {
    if (this.blockDepth > 1 && this.methodParams.has(name) && !this.declaredLocals.has(name)) {
      this.errors.push(makeDiagnostic(parameterRebindInBlockMessage(rawName), 'error', loc));
    }
  }


  constructor(tokens: Token[], file: string, errors: CompilerDiagnostic[] = []) {
    this.tokens = tokens;
    this.file = file;
    this.errors = errors;
  }

  /** Convert a DECLARED identifier and record it for the F-017 collision rule
   *  (see `identifierCollisionMessage` in ./snake-to-camel.ts). */
  private declare(raw: string): string {
    const name = snakeToCamel(raw);
    this.declared.push([raw, name]);
    return name;
  }

  /** N-017: declare a parameter, local or loop variable. References go through
   *  `mapBuiltinName`, so the declaration must too — otherwise `safe_div = ...`
   *  is declared `safeDiv` but read back as the builtin `safediv`. */
  private declareBinding(raw: string): string {
    const name = mapBuiltinName(raw);
    this.declared.push([raw, name]);
    return name;
  }

  private current(): Token { return this.tokens[this.pos] ?? this.tokens[this.tokens.length - 1]!; }
  private peek(): Token { return this.current(); }

  private advance(): Token {
    const t = this.current();
    if (this.pos < this.tokens.length - 1) this.pos++;
    return t;
  }

  private expect(type: TokenType): Token {
    const t = this.current();
    if (t.type !== type) {
      this.errors.push(makeDiagnostic(
        `Expected '${type}', got '${t.value || t.type}'`,
        'error',
        { file: this.file, line: t.line, column: t.column },
      ));
    }
    return this.advance();
  }

  private match(type: TokenType): boolean {
    if (this.current().type === type) { this.advance(); return true; }
    return false;
  }

  private checkIdent(name: string): boolean {
    const t = this.current();
    return t.type === 'ident' && t.value === name;
  }

  private loc(): SourceLocation {
    const t = this.current();
    return { file: this.file, line: t.line, column: t.column };
  }

  // Skip NEWLINE tokens
  private skipNewlines(): void {
    while (this.peek().type === 'NEWLINE') this.advance();
  }

  // ---------------------------------------------------------------------------
  // Top-level parsing
  // ---------------------------------------------------------------------------

  parse(): ParseResult {
    this.skipNewlines();

    // Skip `from runar import ...` lines
    while (this.peek().type === 'from') {
      this.parseImportLine();
      this.skipNewlines();
    }

    // Parse class
    const contract = this.parseClass();
    if (!contract) {
      return { contract: null, errors: this.errors };
    }

    const collision = identifierCollisionMessage(this.declared);
    if (collision !== null) {
      this.errors.push(makeDiagnostic(collision, 'error'));
    }

    return { contract, errors: this.errors };
  }

  private parseImportLine(): void {
    // from X import Y, Z, ...
    // or: import X
    if (this.peek().type === 'from') {
      this.advance(); // 'from'
      // consume the module path and the imported names
      while (this.peek().type !== 'NEWLINE' && this.peek().type !== 'eof') {
        if (this.checkIdent('as') && pyImportAliasRenames(this.tokens[this.pos - 1]!.value, this.tokens[this.pos + 1]!.value)) {
          this.errors.push(makeDiagnostic(PY_IMPORT_ALIAS, 'error', this.loc()));
        }
        this.advance();
      }
    } else if (this.peek().type === 'import') {
      this.advance();
      while (this.peek().type !== 'NEWLINE' && this.peek().type !== 'eof') {
        this.advance();
      }
    }
    this.skipNewlines();
  }

  private parseClass(): ContractNode | null {
    this.skipNewlines();

    if (this.peek().type !== 'class') {
      this.errors.push(makeDiagnostic(
        'Expected class declaration',
        'error',
        this.loc(),
      ));
      return null;
    }
    this.advance(); // 'class'

    const nameToken = this.expect('ident');
    const contractName = nameToken.value;

    this.expect('(');
    const parentToken = this.expect('ident');
    const parentClass = parentToken.value;
    this.expect(')');
    this.expect(':');
    this.skipNewlines();
    this.expect('INDENT');
    this.skipNewlines();

    if (
      parentClass !== 'SmartContract' &&
      parentClass !== 'StatefulSmartContract' &&
      parentClass !== 'UnsafeSmartContract'
    ) {
      this.errors.push(makeDiagnostic(
        `unknown parent class: '${parentClass}', expected SmartContract, StatefulSmartContract, or UnsafeSmartContract`,
        'error',
        { file: this.file, line: parentToken.line, column: parentToken.column },
      ));
      return null;
    }

    // Parse class body: properties, constructor, methods
    const properties: PropertyNode[] = [];
    const methods: MethodNode[] = [];
    let constructor: MethodNode | null = null;

    while (this.peek().type !== 'DEDENT' && this.peek().type !== 'eof') {
      this.skipNewlines();
      if (this.peek().type === 'DEDENT' || this.peek().type === 'eof') break;

      // `pass` is a valid (empty) class-body statement.
      if (this.peek().type === 'pass') {
        this.advance();
        this.expectStatementEnd();
        continue;
      }

      // Decorators
      const decorators: string[] = [];
      const unknown: CompilerDiagnostic[] = [];
      const sighashSpecs: Array<string | null> = [];
      while (this.peek().type === '@') {
        this.advance(); // '@'
        const decLoc = this.loc();
        const decName = this.advance().value;
        decorators.push(decName);
        if (!KNOWN_DECORATORS.has(decName)) {
          unknown.push(makeDiagnostic(`unsupported decorator @${decName} (expected @public)`, 'error', decLoc));
        }
        // N-093: `@public(sighash="FLAGS")` is the native spelling of the
        // `@sighash` directive.
        if (decName === 'public' && this.peek().type === '(') {
          sighashSpecs.push(...this.parsePublicDecoratorArgs());
        }
        this.skipNewlines();
      }

      // Method definition
      if (this.peek().type === 'def') {
        const method = this.parseMethodDef(decorators, sighashSpecs);
        if (method.name === 'constructor') {
          if (constructor) this.errors.push(makeDiagnostic('duplicate constructor', 'error', method.sourceLocation));
          constructor = method; // N-303: decorators on __init__ are ignored.
        } else {
          this.errors.push(...unknown);
          methods.push(method);
        }
        this.skipNewlines();
        continue;
      }
      if (decorators.length > 0) {
        this.errors.push(makeDiagnostic(`expected 'def' after @${decorators[decorators.length - 1]} decorator`, 'error', this.loc()));
      }

      // Property: name: Type
      if (this.peek().type === 'ident') {
        const prop = this.parseProperty(parentClass);
        if (prop) {
          properties.push(prop);
        }
        this.skipNewlines();
        continue;
      }

      // N-033: any other token is refused, never skipped (a skipped stray
      // token is how a line of the class body vanished without a word).
      this.refuseClassBodyToken(this.peek());
    }

    this.match('DEDENT');

    // N-410: nothing but blank lines may follow the class (N-004 did this
    // for .runar.rb); a method or class after it used to be dropped unread.
    this.skipNewlines();
    const trailing = this.peek();
    if (trailing.type !== 'eof') {
      this.errors.push(makeDiagnostic(
        unexpectedTokenAfterClassMessage(trailing.type === 'INDENT' ? 'INDENT' : trailing.value || trailing.type),
        'error',
        { file: this.file, line: trailing.line, column: trailing.column },
      ));
    }

    // F-0428 (round 2): a loop variable named like a property.
    const propNames = new Set(properties.map((p) => p.name));
    for (const lv of this.loopVars) {
      if (propNames.has(lv.name)) {
        this.errors.push(makeDiagnostic(loopVariableRebindMessage(lv.raw), 'error', lv.loc));
      }
    }

    // Auto-generate constructor if not provided
    if (!constructor) {
      constructor = this.autoGenerateConstructor(properties);
    }

    return {
      kind: 'contract',
      name: contractName,
      parentClass: parentClass as 'SmartContract' | 'StatefulSmartContract' | 'UnsafeSmartContract',
      properties,
      constructor,
      methods,
      sourceFile: this.file,
    };
  }

  private parseProperty(parentClass: string): PropertyNode | null {
    const loc = this.loc();
    const nameTok = this.advance(); // ident
    const rawName = nameTok.value;

    if (this.peek().type !== ':') {
      // N-033: not a property — a stray identifier line is refused, not skipped.
      this.pos--;
      this.refuseClassBodyToken(nameTok);
      return null;
    }
    this.advance(); // ':'

    // Parse type (possibly Readonly[T]). N-093: `EmbedAlways[T]` is the
    // native spelling of the `@embedAlways` directive; the two wrappers
    // compose in either order.
    let isReadonly = false;
    let embedAlways = false;
    let wrappers = 0;
    while (this.checkIdent('Readonly') || this.checkIdent('EmbedAlways')) {
      if (this.advance().value === 'Readonly') isReadonly = true;
      else embedAlways = true;
      this.expect('[');
      wrappers++;
    }
    const typeNode: TypeNode = this.parseType();
    for (let w = 0; w < wrappers; w++) this.expect(']');

    // In stateless contracts (SmartContract and UnsafeSmartContract),
    // all properties are automatically readonly.
    if (parentClass === 'SmartContract' || parentClass === 'UnsafeSmartContract') {
      isReadonly = true;
    }

    // Check for initializer: = value
    let initializer: Expression | undefined;
    if (this.peek().type === '=') {
      this.advance(); // '='
      initializer = this.parseExpression();
    }

    // F-026: the field declaration ends at its line break.
    this.expectStatementEnd();

    return {
      kind: 'property',
      name: this.declare(rawName),
      type: typeNode,
      readonly: isReadonly,
      initializer,
      ...(embedAlways ? { embedAlways: true } : {}),
      sourceLocation: loc,
    };
  }

  /**
   * N-033: refuse a class-body token that begins no property, method,
   * decorator or `pass`, at that token, then skip the rest of its line.
   * Mirrors N-004's .runar.rb refusal and shares its diagnostic.
   */
  private refuseClassBodyToken(tok: Token): void {
    const text = tok.type === 'INDENT' ? 'INDENT' : tok.value;
    this.errors.push(makeDiagnostic(unexpectedClassBodyTokenMessage(text), 'error', { file: this.file, line: tok.line, column: tok.column }));
    this.advance();
    while (this.peek().type !== 'NEWLINE' && this.peek().type !== 'DEDENT' && this.peek().type !== 'eof') this.advance();
  }

  private parseType(): TypeNode {
    const tok = this.advance();
    const rawName = tok.value;

    // Check for FixedArray-like generic types (not common in Python DSL but support it)
    if (this.peek().type === '[' && rawName !== 'Readonly') {
      // E.g., FixedArray[T, N]
      if (rawName === 'FixedArray') {
        this.advance(); // '['
        const elemType = this.nest.nested(this.loc(), () => this.parseType());
        this.expect(',');
        const sizeTok = this.expect('number');
        const size = parseInt(sizeTok.value, 10);
        this.expect(']');
        return { kind: 'fixed_array_type', element: elemType, length: size };
      }
    }

    const mapped = mapPyType(rawName);
    return makePrimitiveOrCustom(mapped);
  }

  /**
   * N-093: the argument list of `@public(...)`. The only argument is the
   * keyword `sighash=<str>`; each one yields its string, and any other
   * argument (positional, another keyword, a non-str value) yields `null`,
   * which is refused as a malformed spelling.
   */
  private parsePublicDecoratorArgs(): Array<string | null> {
    const specs: Array<string | null> = [];
    this.expect('(');
    while (this.peek().type !== ')' && this.peek().type !== 'NEWLINE' && this.peek().type !== 'eof') {
      const isSighashKw = this.checkIdent('sighash') && this.tokens[this.pos + 1]?.type === '=';
      if (isSighashKw) {
        this.advance(); // 'sighash'
        this.advance(); // '='
      }
      // One argument value: up to the next top-level ',' or ')'.
      const first = this.peek();
      let count = 0;
      let depth = 0;
      while (this.peek().type !== 'NEWLINE' && this.peek().type !== 'eof') {
        const t = this.peek().type;
        if ((t === ',' || t === ')') && depth === 0) break;
        if (t === '(' || t === '[') depth++;
        if (t === ')' || t === ']') depth--;
        this.advance();
        count++;
      }
      specs.push(isSighashKw && count === 1 && first.type === 'string' ? first.value : null);
      if (!this.match(',')) break;
    }
    this.expect(')');
    return specs;
  }

  private parseMethodDef(decorators: string[], sighashSpecs: Array<string | null> = []): MethodNode {
    const loc = this.loc();
    this.expect('def');

    const nameTok = this.advance();
    const rawName = nameTok.value;

    // N-050: @staticmethod / @classmethod declare a class-level function, not
    // a contract method; `@public @staticmethod` used to become an entry point.
    if (decorators.includes('staticmethod') || decorators.includes('classmethod')) {
      this.errors.push(makeDiagnostic(staticMethodMessage(rawName), 'error', loc));
    }

    // N-046: reset local tracking for this method's scope.
    this.declaredLocals = new Set();

    this.expect('(');
    const params = this.parseParams();
    this.expect(')');
    this.methodParams = new Set(params.map(p => p.name));

    // Optional return type annotation: -> Type
    let declaredReturn: TypeNode | undefined;
    if (this.match('->')) {
      // N-331 refuses an unknown name. `None` is Python's spelling of
      // "returns nothing". D12 FE-F4: the declared type is kept on the method.
      const returnType = this.parseType();
      if (!(returnType.kind === 'custom_type' && returnType.name === 'None')) {
        checkReturnType(returnType, rawName, loc, this.errors, decorators.includes('public'));
        declaredReturn = declaredReturnType(returnType);
      }
    }

    this.expect(':');
    this.skipNewlines();
    this.expect('INDENT');

    const body = this.parseStatements();

    this.match('DEDENT');

    // Determine if this is the constructor
    if (rawName === '__init__') {
      // N-093: the constructor is not a spending entry point.
      if (sighashSpecs.length > 0) {
        this.errors.push(makeDiagnostic(lostDirectiveMessage('@sighash'), 'error', loc));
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

    const isPublic = decorators.includes('public');
    const methodName = methodAstName(rawName);
    this.declared.push([rawName, methodName]);
    // F-0284: the class loop finds the constructor by this name.
    if (methodName === 'constructor') {
      this.errors.push(makeDiagnostic(METHOD_NAMED_CONSTRUCTOR, 'error', loc));
    }

    const sighash = resolveNativeSighash(methodName, isPublic, sighashSpecs);
    if (sighash && 'error' in sighash) {
      this.errors.push(makeDiagnostic(sighash.error, 'error', loc));
    }

    return {
      kind: 'method',
      name: methodName,
      params,
      body,
      visibility: isPublic ? 'public' : 'private',
      ...(sighash && 'value' in sighash ? { sighashType: sighash.value } : {}),
      ...(declaredReturn !== undefined ? { returnType: declaredReturn } : {}),
      sourceLocation: loc,
    };
  }

  private parseParams(): ParamNode[] {
    const params: ParamNode[] = [];

    while (this.peek().type !== ')' && this.peek().type !== 'eof') {
      // Skip 'self' parameter
      if (this.peek().type === 'self') {
        this.advance();
        if (this.peek().type === ',') this.advance();
        continue;
      }

      const nameTok = this.advance();
      const rawName = nameTok.value;

      let typeNode: TypeNode | undefined;
      if (this.match(':')) {
        typeNode = this.parseType();
      }

      params.push({
        kind: 'param',
        name: this.declareBinding(rawName),
        type: typeNode ?? { kind: 'custom_type', name: 'unknown' },
      });

      if (!this.match(',')) break;
    }

    return params;
  }

  private autoGenerateConstructor(properties: PropertyNode[]): MethodNode {
    // Only non-initialized properties become constructor params
    const uninitProps = properties.filter(p => !p.initializer);
    const params: ParamNode[] = uninitProps.map(p => ({
      kind: 'param' as const,
      name: p.name,
      type: p.type,
    }));

    const superArgs: Expression[] = params.map(p => ({
      kind: 'identifier' as const,
      name: p.name,
    }));

    const superCall: Statement = {
      kind: 'expression_statement',
      expression: {
        kind: 'call_expr',
        callee: { kind: 'identifier', name: 'super' },
        args: superArgs,
      },
      sourceLocation: { file: this.file, line: 1, column: 0 },
    };

    const assignments: Statement[] = uninitProps.map(p => ({
      kind: 'assignment' as const,
      target: { kind: 'property_access' as const, property: p.name },
      value: { kind: 'identifier' as const, name: p.name },
      sourceLocation: { file: this.file, line: 1, column: 0 },
    }));

    return {
      kind: 'method',
      name: 'constructor',
      params,
      body: [superCall, ...assignments],
      visibility: 'public',
      sourceLocation: { file: this.file, line: 1, column: 0 },
    };
  }

  // ---------------------------------------------------------------------------
  // Statements
  // ---------------------------------------------------------------------------

  private parseStatements(): Statement[] {
    const stmts: Statement[] = [];

    this.blockDepth++;
    while (this.peek().type !== 'DEDENT' && this.peek().type !== 'eof') {
      this.skipNewlines();
      if (this.peek().type === 'DEDENT' || this.peek().type === 'eof') break;

      const stmt = this.parseStatement();
      if (stmt) stmts.push(stmt);
      this.expectStatementEnd();
      this.skipNewlines();
    }
    this.blockDepth--;

    return stmts;
  }

  /**
   * F-026: a simple statement ends at its line break. Compound statements end
   * on a DEDENT / NEWLINE they consumed themselves. Anything else on the same
   * line used to be parsed as a second statement, which is how `lim = 0b1010`
   * became `lim = 0` followed by the expression statement `b1010`.
   */
  private expectStatementEnd(): void {
    const next = this.peek();
    if (next.type === 'NEWLINE' || next.type === 'DEDENT' || next.type === 'eof') return;
    const prev = this.tokens[this.pos - 1];
    if (prev && (prev.type === 'NEWLINE' || prev.type === 'DEDENT')) return;
    this.errors.push(makeDiagnostic(PY_STATEMENT_LINE_BREAK, 'error', { file: this.file, line: next.line, column: next.column }));
    while (this.peek().type !== 'NEWLINE' && this.peek().type !== 'DEDENT' && this.peek().type !== 'eof') this.advance();
  }

  private parseStatement(): Statement | null {
    return this.nest.nested(this.loc(), () => this.parseStatementInner());
  }

  private parseStatementInner(): Statement | null {
    const loc = this.loc();

    // assert statement: assert expr or assert_(expr)
    if (this.peek().type === 'assert') {
      return this.parseAssertStatement(loc);
    }

    // if statement
    if (this.peek().type === 'if') {
      return this.parseIfStatement(loc);
    }

    // for statement
    if (this.peek().type === 'for') {
      return this.parseForStatement(loc);
    }

    // return statement
    if (this.peek().type === 'return') {
      return this.parseReturnStatement(loc);
    }

    // pass statement
    if (this.peek().type === 'pass') {
      this.advance();
      return null;
    }

    // super().__init__(...) — parse as part of constructor
    if (this.peek().type === 'super') {
      return this.parseSuperCall(loc);
    }

    // self.prop = expr (assignment to property)
    if (this.peek().type === 'self') {
      return this.parseSelfStatement(loc);
    }

    // Variable declaration or expression statement
    // Check for: ident : Type = expr or ident = expr
    if (this.peek().type === 'ident') {
      return this.parseIdentStatement(loc);
    }

    // N-053: a token that can begin an expression begins an expression
    // statement; any other token (a stray `elif`, `from`, `@`, an unexpected
    // indent, ...) is refused. Skipping it silently dropped the token.
    if (PY_EXPRESSION_START.has(this.peek().type)) {
      return { kind: 'expression_statement', expression: this.parseExpression(), sourceLocation: loc };
    }
    const tok = this.advance();
    this.errors.push(makeDiagnostic(unsupportedStatementMessage(tok.value || tok.type), 'error', loc));
    return null;
  }

  private parseAssertStatement(loc: SourceLocation): Statement {
    this.advance(); // 'assert'
    const expr = this.parseExpression();
    return {
      kind: 'expression_statement',
      expression: {
        kind: 'call_expr',
        callee: { kind: 'identifier', name: 'assert' },
        args: [expr],
      },
      sourceLocation: loc,
    };
  }

  private parseIfStatement(loc: SourceLocation): Statement {
    this.advance(); // 'if'
    const condition = this.parseExpression();
    this.expect(':');
    this.skipNewlines();
    this.expect('INDENT');
    // N-046: a name first bound inside a branch stays branch-local.
    const localsBefore = new Set(this.declaredLocals);
    const thenBranch = this.parseStatements();
    this.declaredLocals = new Set(localsBefore);
    this.match('DEDENT');
    this.skipNewlines();

    let elseBranch: Statement[] | undefined;

    if (this.peek().type === 'elif') {
      // elif -> else { if ... }
      const elifLoc = this.loc();
      elseBranch = [this.nest.nested(elifLoc, () => this.parseElifStatement(elifLoc))];
      this.declaredLocals = new Set(localsBefore);
    } else if (this.peek().type === 'else') {
      this.advance(); // 'else'
      this.expect(':');
      this.skipNewlines();
      this.expect('INDENT');
      elseBranch = this.parseStatements();
      this.declaredLocals = new Set(localsBefore);
      this.match('DEDENT');
    }

    return {
      kind: 'if_statement',
      condition,
      then: thenBranch,
      else: elseBranch,
      sourceLocation: loc,
    };
  }

  private parseElifStatement(loc: SourceLocation): Statement {
    this.advance(); // 'elif'
    const condition = this.parseExpression();
    this.expect(':');
    this.skipNewlines();
    this.expect('INDENT');
    // N-046: see parseIfStatement.
    const localsBefore = new Set(this.declaredLocals);
    const thenBranch = this.parseStatements();
    this.declaredLocals = new Set(localsBefore);
    this.match('DEDENT');
    this.skipNewlines();

    let elseBranch: Statement[] | undefined;

    if (this.peek().type === 'elif') {
      const elifLoc = this.loc();
      elseBranch = [this.nest.nested(elifLoc, () => this.parseElifStatement(elifLoc))];
      this.declaredLocals = new Set(localsBefore);
    } else if (this.peek().type === 'else') {
      this.advance();
      this.expect(':');
      this.skipNewlines();
      this.expect('INDENT');
      elseBranch = this.parseStatements();
      this.declaredLocals = new Set(localsBefore);
      this.match('DEDENT');
    }

    return {
      kind: 'if_statement',
      condition,
      then: thenBranch,
      else: elseBranch,
      sourceLocation: loc,
    };
  }

  private parseForStatement(loc: SourceLocation): Statement {
    this.advance(); // 'for'

    const iterVar = this.advance(); // loop variable
    if (iterVar.type === 'self') { // F-0466
      this.errors.push(makeDiagnostic(
        "'self' is the contract and cannot be a loop variable",
        'error',
        { file: this.file, line: iterVar.line, column: iterVar.column },
      ));
    }
    const varName = this.declareBinding(iterVar.value);
    // F-0428: Python keeps the loop variable bound after the loop; Rúnar
    // scopes it to the body. A loop variable that names an existing local or
    // parameter would leave reads after the loop on the old value: refuse it.
    if (this.declaredLocals.has(varName) || this.methodParams.has(varName)) {
      this.errors.push(makeDiagnostic(
        loopVariableRebindMessage(iterVar.value),
        'error',
        { file: this.file, line: iterVar.line, column: iterVar.column },
      ));
    } else {
      this.loopVars.push({ name: varName, raw: iterVar.value, loc: { file: this.file, line: iterVar.line, column: iterVar.column } });
    }

    this.expect('in');
    this.expect('range');
    this.expect('(');

    // range(n), range(a, b), or range(a, b, step) with step ∈ {1, -1}.
    //
    // The third argument is what lets the Python surface spell a COUNTDOWN.
    // Until it existed, `range` was the surface's only loop syntax and it
    // could only ascend, so `step = -1` — a shape the ANF loop node has
    // carried since issue #121 and every tier lowers — was unreachable from
    // Python, and no fixture could exercise it across all nine surfaces.
    //
    // Only ±1 is accepted: the ANF loop node synthesizes iteration k as
    // `start + k*step` with a unit step, so `range(0, 10, 2)` has no
    // representation. Refusing it is the same rule the for-header surfaces
    // enforce on `i += 2` (N-061), stated in Python's spelling.
    const firstArg = this.parseExpression();
    let startExpr: Expression;
    let endExpr: Expression;
    let descending = false;

    if (this.match(',')) {
      startExpr = firstArg;
      endExpr = this.parseExpression();
      if (this.match(',')) {
        const stepExpr = this.parseExpression();
        const step = literalIntValue(stepExpr);
        if (step === 1n) {
          descending = false;
        } else if (step === -1n) {
          descending = true;
        } else {
          this.errors.push(makeDiagnostic(
            RANGE_STEP_DIAGNOSTIC,
            'error',
            loc,
          ));
        }
      }
    } else {
      startExpr = { kind: 'bigint_literal', value: 0n };
      endExpr = firstArg;
    }

    this.expect(')');
    this.expect(':');
    this.skipNewlines();
    this.expect('INDENT');
    // N-046: the loop variable and the body's first bindings are body-local;
    // a rebinding of the loop variable inside the body is an assignment.
    const localsBeforeBody = new Set(this.declaredLocals);
    this.declaredLocals.add(varName);
    const body = this.parseStatements();
    this.declaredLocals = new Set(localsBeforeBody);
    this.match('DEDENT');

    // Construct a C-style for loop AST node:
    // for (let varName = startExpr; varName < endExpr; varName++)
    const init = {
      kind: 'variable_decl' as const,
      name: varName,
      type: { kind: 'primitive_type' as const, name: 'bigint' as PrimitiveTypeName },
      mutable: true,
      init: startExpr,
      sourceLocation: loc,
    };

    // `range` is half-open at BOTH ends: `range(5, 1, -1)` yields 5, 4, 3, 2,
    // so the descending guard is `i > stop`, exactly as `<` is for ascending.
    const condition: Expression = {
      kind: 'binary_expr',
      op: (descending ? '>' : '<') as BinaryOp,
      left: { kind: 'identifier', name: varName },
      right: endExpr,
    };

    const update: Statement = {
      kind: 'expression_statement',
      expression: descending
        ? { kind: 'decrement_expr', operand: { kind: 'identifier', name: varName }, prefix: false }
        : { kind: 'increment_expr', operand: { kind: 'identifier', name: varName }, prefix: false },
      sourceLocation: loc,
    };

    return {
      kind: 'for_statement',
      init,
      condition,
      update,
      body,
      sourceLocation: loc,
    };
  }

  private parseReturnStatement(loc: SourceLocation): Statement {
    this.advance(); // 'return'
    let value: Expression | undefined;
    if (this.peek().type !== 'NEWLINE' && this.peek().type !== 'DEDENT' && this.peek().type !== 'eof') {
      value = this.parseExpression();
    }
    return { kind: 'return_statement', value, sourceLocation: loc };
  }

  private parseSuperCall(loc: SourceLocation): Statement {
    // super().__init__(...) or super().__init__(args)
    // In Python: super().__init__(a, b, c) -> super(a, b, c) in AST
    this.advance(); // 'super'
    this.expect('(');
    this.expect(')');
    this.expect('.');

    const methodTok = this.advance(); // __init__
    if (methodTok.value !== '__init__') {
      this.errors.push(makeDiagnostic(
        `Expected __init__ after super(), got '${methodTok.value}'`,
        'error',
        loc,
      ));
    }

    this.expect('(');
    const args: Expression[] = [];
    while (this.peek().type !== ')' && this.peek().type !== 'eof') {
      args.push(this.parseExpression());
      if (!this.match(',')) break;
    }
    this.expect(')');

    return {
      kind: 'expression_statement',
      expression: {
        kind: 'call_expr',
        callee: { kind: 'identifier', name: 'super' },
        args,
      },
      sourceLocation: loc,
    };
  }

  private parseSelfStatement(loc: SourceLocation): Statement {
    // self.prop = expr  or  self.prop += expr  or  self.method(...)
    const expr = this.parseExpression();

    // Assignment: self.x = expr
    if (this.match('=')) {
      const value = this.parseExpression();
      return { kind: 'assignment', target: expr, value, sourceLocation: loc };
    }

    // Compound assignment: self.x += expr, etc.
    const compoundOps: Record<string, BinaryOp> = {
      '+=': '+', '-=': '-', '*=': '*', '/=': '/', '%=': '%', '//=': '/',
    };

    for (const [tok, binOp] of Object.entries(compoundOps)) {
      if (this.peek().type === tok) {
        this.advance();
        const right = this.parseExpression();
        const value: Expression = { kind: 'binary_expr', op: binOp, left: expr, right };
        return { kind: 'assignment', target: expr, value, sourceLocation: loc };
      }
    }

    // Expression statement (method call)
    return { kind: 'expression_statement', expression: expr, sourceLocation: loc };
  }

  private parseIdentStatement(loc: SourceLocation): Statement | null {
    // Could be:
    // 1. name: Type = expr  (variable declaration with type annotation)
    // 2. name = expr  (variable declaration without type, or assignment)
    // 3. name(...)  (expression statement / function call)
    // 4. name += expr (compound assignment)

    const nameTok = this.peek();
    const rawName = nameTok.value;

    // Look ahead: if next token after ident is ':', it's a typed variable decl
    if (this.tokens[this.pos + 1]?.type === ':') {
      // Variable declaration: name: Type = expr
      this.advance(); // ident
      this.advance(); // ':'
      const typeNode = this.parseType();
      let init: Expression;
      if (this.match('=')) {
        init = this.parseExpression();
      } else {
        // F-0260: a bare annotation `fee: Bigint` binds nothing in Python and
        // is refused (spec/grammar.md requires an initializer); the zero
        // placeholder only keeps the AST well-formed after the error.
        this.errors.push(makeDiagnostic(missingInitializerMessage(rawName), 'error', loc));
        init = { kind: 'bigint_literal', value: 0n };
      }
      const name = this.declareBinding(rawName);
      // N-046: rebinding a local of this method is an assignment in Python.
      if (this.declaredLocals.has(name)) {
        return { kind: 'assignment', target: { kind: 'identifier', name }, value: init, sourceLocation: loc };
      }
      this.refuseParameterRebindInBlock(name, rawName, loc);
      this.declaredLocals.add(name);
      return {
        kind: 'variable_decl',
        name,
        type: typeNode,
        mutable: true,
        init,
        sourceLocation: loc,
      };
    }

    // Check for simple name = expr pattern (no type annotation)
    // In Python, `x = expr` on its own is a variable declaration if x is a plain identifier.
    // This is distinct from `self.x = expr` which is an assignment.
    if (this.tokens[this.pos + 1]?.type === '=') {
      this.advance(); // consume ident
      this.advance(); // consume '='
      const value = this.parseExpression();
      const name = this.declareBinding(rawName);
      // N-046: rebinding a local of this method is an assignment in Python.
      if (this.declaredLocals.has(name)) {
        return { kind: 'assignment', target: { kind: 'identifier', name }, value, sourceLocation: loc };
      }
      this.refuseParameterRebindInBlock(name, rawName, loc);
      this.declaredLocals.add(name);
      return {
        kind: 'variable_decl',
        name,
        mutable: true,
        init: value,
        sourceLocation: loc,
      };
    }

    // Parse as expression first
    const expr = this.parseExpression();

    // Simple assignment: name = expr (shouldn't normally reach here for plain idents,
    // but handles cases like a.b = expr)
    if (this.match('=')) {
      const value = this.parseExpression();
      return { kind: 'assignment', target: expr, value, sourceLocation: loc };
    }

    // Compound assignment
    const compoundOps: Record<string, BinaryOp> = {
      '+=': '+', '-=': '-', '*=': '*', '/=': '/', '%=': '%', '//=': '/',
    };

    for (const [tok, binOp] of Object.entries(compoundOps)) {
      if (this.peek().type === tok) {
        this.advance();
        const right = this.parseExpression();
        const value: Expression = { kind: 'binary_expr', op: binOp, left: expr, right };
        return { kind: 'assignment', target: expr, value, sourceLocation: loc };
      }
    }

    // Expression statement
    return { kind: 'expression_statement', expression: expr, sourceLocation: loc };
  }

  // ---------------------------------------------------------------------------
  // Expressions (precedence climbing)
  // ---------------------------------------------------------------------------

  private parseExpression(): Expression {
    return this.nest.nested(this.loc(), () => this.parseTernary());
  }

  // Python conditional expression: x if cond else y
  // We handle this as postfix: parse or-expr first, then check for 'if'
  private parseTernary(): Expression {
    const expr = this.parseOr();

    if (this.peek().type === 'if') {
      this.advance(); // 'if'
      const condition = this.parseOr();
      this.expect('else');
      const alternate = this.nest.nested(this.loc(), () => this.parseTernary());
      return { kind: 'ternary_expr', condition, consequent: expr, alternate };
    }

    return expr;
  }

  private parseOr(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseAnd();
    while (this.peek().type === 'or') {
      this.advance();
      const right = this.parseAnd();
      left = { kind: 'binary_expr', op: '||', left, right, sourceLocation: start };
    }
    return left;
  }

  private parseAnd(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseNot();
    while (this.peek().type === 'and') {
      this.advance();
      const right = this.parseNot();
      left = { kind: 'binary_expr', op: '&&', left, right, sourceLocation: start };
    }
    return left;
  }

  private parseNot(): Expression {
    // N-491: a unary node is located at its operator, as `.runar.ts` locates it.
    const at = this.loc();
    if (this.peek().type === 'not') {
      this.advance();
      const operand = this.nest.nested(this.loc(), () => this.parseNot());
      return { kind: 'unary_expr', op: '!', operand, sourceLocation: at };
    }
    return this.parseBitwiseOr();
  }

  private parseBitwiseOr(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseBitwiseXor();
    while (this.peek().type === '|') {
      this.advance();
      const right = this.parseBitwiseXor();
      left = { kind: 'binary_expr', op: '|', left, right, sourceLocation: start };
    }
    return left;
  }

  private parseBitwiseXor(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseBitwiseAnd();
    while (this.peek().type === '^') {
      this.advance();
      const right = this.parseBitwiseAnd();
      left = { kind: 'binary_expr', op: '^', left, right, sourceLocation: start };
    }
    return left;
  }

  private parseBitwiseAnd(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseEquality();
    while (this.peek().type === '&') {
      this.advance();
      const right = this.parseEquality();
      left = { kind: 'binary_expr', op: '&', left, right, sourceLocation: start };
    }
    return left;
  }

  /** F-0916: the first `<`-class operator of the comparison parsed last. */
  private lastRelational: Token | null = null;

  /**
   * F-0916: Python reads `a == b == c` as `a == b and b == c`, with all comparison
   * operators on one level; this parser folds left over two levels. A second
   * comparison operator in one unparenthesised comparison is refused.
   * noteRelational runs before each token of a parseComparison loop and
   * noteEquality before each token of a parseEquality loop.
   */
  private noteRelational(first: Token | null): Token | null {
    const t = this.peek();
    if (t.type !== '<' && t.type !== '<=' && t.type !== '>' && t.type !== '>=') {
      this.lastRelational = first;
      return first;
    }
    if (first !== null) this.refuseChain(t);
    return first ?? t;
  }

  private noteEquality(count: number): number {
    const rel = this.lastRelational;
    this.lastRelational = null;
    const t = this.peek();
    const isEq = t.type === '==' || t.type === '!=';
    if (isEq && (count > 0 || rel !== null)) this.refuseChain(t);
    else if (count > 0 && rel !== null) this.refuseChain(rel);
    return isEq ? count + 1 : count;
  }

  private refuseChain(t: Token): void {
    this.errors.push(makeDiagnostic(PY_CHAINED_COMPARISON, 'error', { file: this.file, line: t.line, column: t.column }));
  }

  private parseEquality(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseComparison();
    let count = 0;
    while (true) {
      count = this.noteEquality(count);
      if (this.peek().type === '==') {
        this.advance();
        const right = this.parseComparison();
        left = { kind: 'binary_expr', op: '===', left, right, sourceLocation: start };
      } else if (this.peek().type === '!=') {
        this.advance();
        const right = this.parseComparison();
        left = { kind: 'binary_expr', op: '!==', left, right, sourceLocation: start };
      } else {
        break;
      }
    }
    return left;
  }

  private parseComparison(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseShift();
    let first: Token | null = null;
    while (true) {
      first = this.noteRelational(first);
      const t = this.peek().type;
      if (t === '<' || t === '<=' || t === '>' || t === '>=') {
        const op = this.advance().type as BinaryOp;
        const right = this.parseShift();
        left = { kind: 'binary_expr', op, left, right, sourceLocation: start };
      } else {
        break;
      }
    }
    return left;
  }

  private parseShift(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseAddSub();
    while (true) {
      if (this.peek().type === '<<') {
        this.advance();
        const right = this.parseAddSub();
        left = { kind: 'binary_expr', op: '<<', left, right, sourceLocation: start };
      } else if (this.peek().type === '>>') {
        this.advance();
        const right = this.parseAddSub();
        left = { kind: 'binary_expr', op: '>>', left, right, sourceLocation: start };
      } else {
        break;
      }
    }
    return left;
  }

  private parseAddSub(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseMulDiv();
    while (true) {
      if (this.peek().type === '+') {
        this.advance();
        const right = this.parseMulDiv();
        left = { kind: 'binary_expr', op: '+', left, right, sourceLocation: start };
      } else if (this.peek().type === '-') {
        this.advance();
        const right = this.parseMulDiv();
        left = { kind: 'binary_expr', op: '-', left, right, sourceLocation: start };
      } else {
        break;
      }
    }
    return left;
  }

  private parseMulDiv(): Expression {
    // N-491: a binary node is located at its first token, as `.runar.ts` locates it.
    const start = this.loc();
    let left = this.parseUnary();
    while (true) {
      if (this.peek().type === '*') {
        this.advance();
        const right = this.parseUnary();
        left = { kind: 'binary_expr', op: '*', left, right, sourceLocation: start };
      } else if (this.peek().type === '//') {
        // Python integer division // maps to / in AST (OP_DIV)
        this.advance();
        const right = this.parseUnary();
        left = { kind: 'binary_expr', op: '/', left, right, sourceLocation: start };
      } else if (this.peek().type === '/') {
        this.advance();
        const right = this.parseUnary();
        left = { kind: 'binary_expr', op: '/', left, right, sourceLocation: start };
      } else if (this.peek().type === '%') {
        this.advance();
        const right = this.parseUnary();
        left = { kind: 'binary_expr', op: '%', left, right, sourceLocation: start };
      } else {
        break;
      }
    }
    return left;
  }

  private parseUnary(): Expression {
    // N-491: a unary node is located at its operator, as `.runar.ts` locates it.
    const at = this.loc();
    if (this.peek().type === '-') {
      this.advance();
      const operand = this.nest.nested(this.loc(), () => this.parseUnary());
      return { kind: 'unary_expr', op: '-', operand, sourceLocation: at };
    }
    if (this.peek().type === '~') {
      this.advance();
      const operand = this.nest.nested(this.loc(), () => this.parseUnary());
      return { kind: 'unary_expr', op: '~', operand, sourceLocation: at };
    }
    if (this.peek().type === '!') {
      this.advance();
      const operand = this.nest.nested(this.loc(), () => this.parseUnary());
      return { kind: 'unary_expr', op: '!', operand, sourceLocation: at };
    }
    return this.parsePower();
  }

  // `**` is the documented spelling of the builtin `pow(base, exp)` (docs/formats/python.md).
  // It binds tighter than a unary minus on its left and is right-associative; the
  // exponent may itself be unary, as in Python.
  private parsePower(): Expression {
    const base = this.parsePostfix();
    if (this.peek().type === '**') {
      this.advance();
      const exp = this.nest.nested(this.loc(), () => this.parseUnary());
      return { kind: 'call_expr', callee: { kind: 'identifier', name: 'pow' }, args: [base, exp] };
    }
    return base;
  }

  private parsePostfix(): Expression {
    let expr = this.parsePrimary();

    while (true) {
      // Method call or property access: expr.name or expr.name(...)
      if (this.peek().type === '.') {
        this.advance(); // '.'
        const propTok = this.advance();
        const isCall = this.peek().type === '(';
        const propName = isCall ? methodAstName(propTok.value) : snakeToCamel(propTok.value);

        // Check if it's a method call
        if (isCall) {
          const args = this.parseCallArgs();
          // Handle self.method(...) → this.method(...)
          if (expr.kind === 'identifier' && (expr as { name: string }).name === 'self') {
            expr = {
              kind: 'call_expr',
              callee: { kind: 'member_expr', object: { kind: 'identifier', name: 'this' }, property: propName },
              args,
            };
          } else {
            expr = {
              kind: 'call_expr',
              callee: { kind: 'member_expr', object: expr, property: propName },
              args,
            };
          }
        } else {
          // Property access
          if (expr.kind === 'identifier' && (expr as { name: string }).name === 'self') {
            expr = { kind: 'property_access', property: propName };
          } else {
            expr = { kind: 'member_expr', object: expr, property: propName };
          }
        }
        continue;
      }

      // Function call: expr(...)
      if (this.peek().type === '(') {
        const args = this.parseCallArgs();
        expr = { kind: 'call_expr', callee: expr, args };
        continue;
      }

      // Index access: expr[index]
      if (this.peek().type === '[') {
        this.advance();
        const index = this.parseExpression();
        this.expect(']');
        expr = { kind: 'index_access', object: expr, index };
        continue;
      }

      break;
    }

    return expr;
  }

  private parsePrimary(): Expression {
    const tok = this.peek();

    // Number literal
    if (tok.type === 'number') {
      this.advance();
      const val = tok.value.startsWith('0x') || tok.value.startsWith('0X')
        ? BigInt(tok.value)
        : BigInt(tok.value);
      return { kind: 'bigint_literal', value: val };
    }

    // Boolean literals
    if (tok.type === 'ident' && (tok.value === 'true' || tok.value === 'false')) {
      this.errors.push(makeDiagnostic(PY_LOWERCASE_BOOL, 'error', { file: this.file, line: tok.line, column: tok.column }));
    }
    if (tok.type === 'True') {
      this.advance();
      return { kind: 'bool_literal', value: true };
    }
    if (tok.type === 'False') {
      this.advance();
      return { kind: 'bool_literal', value: false };
    }

    // Hex string literal (already parsed by tokenizer)
    if (tok.type === 'hexstring') {
      this.advance();
      return { kind: 'bytestring_literal', value: tok.value, sourceLocation: { file: this.file, line: tok.line, column: tok.column } };
    }

    // String literal
    if (tok.type === 'string') {
      this.advance();
      return { kind: 'bytestring_literal', value: tok.value, sourceLocation: { file: this.file, line: tok.line, column: tok.column } };
    }

    // Array literal: [expr, expr, ...]
    if (tok.type === '[') {
      this.advance();
      const elements: Expression[] = [];
      while (this.peek().type !== ']' && this.peek().type !== 'eof') {
        elements.push(this.parseExpression());
        if (this.peek().type === ',') this.advance();
      }
      this.expect(']');
      return { kind: 'array_literal', elements };
    }

    // bytes.fromhex("...")
    if (tok.type === 'ident' && tok.value === 'bytes') {
      // Check for bytes.fromhex("...")
      if (this.tokens[this.pos + 1]?.type === '.' && this.tokens[this.pos + 2]?.value === 'fromhex') {
        this.advance(); // 'bytes'
        this.advance(); // '.'
        this.advance(); // 'fromhex'
        this.expect('(');
        const strTok = this.current();
        const strLoc = { file: this.file, line: strTok.line, column: strTok.column };
        // F-0432: only a str literal. An identifier, a number, a bytes
        // literal or an empty call used to be taken as hex text.
        if (strTok.type !== 'string') {
          this.errors.push(makeDiagnostic(PY_FROMHEX_STRING_LITERAL, 'error', strLoc));
          if (strTok.type !== ')') this.advance();
          this.expect(')');
          return { kind: 'bytestring_literal', value: '', sourceLocation: strLoc };
        }
        this.advance(); // string literal
        this.expect(')');
        return { kind: 'bytestring_literal', value: strTok.value, sourceLocation: strLoc };
      }
    }

    // F-0254: kept as `self`. The postfix loop folds `self.x` into the contract
    // property, so a source-level `this` (an ordinary name in Python) must not
    // share its spelling.
    if (tok.type === 'self') {
      this.advance();
      return { kind: 'identifier', name: 'self' };
    }

    // Parenthesized expression
    if (tok.type === '(') {
      this.advance();
      const expr = this.parseExpression();
      this.expect(')');
      return expr;
    }

    // Identifier or function call
    if (tok.type === 'ident' || tok.type === 'assert') {
      this.advance();
      const rawName = tok.value;
      const name = mapBuiltinName(rawName);
      return { kind: 'identifier', name, sourceLocation: { file: this.file, line: tok.line, column: tok.column } };
    }

    // X-0014: None as a value is refused (it used to read as 0, so
    // `fee = None` made `assert(paid >= fee)` into `paid >= 0`); the zero
    // placeholder only keeps the AST well-formed after the error. The `-> None`
    // return annotation is parsed as a type, not here.
    if (tok.type === 'None') {
      this.errors.push(makeDiagnostic(PY_NONE_VALUE, 'error', { file: this.file, line: tok.line, column: tok.column }));
      this.advance();
      return { kind: 'bigint_literal', value: 0n };
    }

    this.errors.push(makeDiagnostic(
      `Unexpected token in expression: '${tok.value || tok.type}'`,
      'error',
      this.loc(),
    ));
    this.advance();
    return { kind: 'bigint_literal', value: 0n };
  }

  private parseCallArgs(): Expression[] {
    this.expect('(');
    const args: Expression[] = [];
    while (this.peek().type !== ')' && this.peek().type !== 'eof') {
      args.push(this.parseExpression());
      if (!this.match(',')) break;
    }
    this.expect(')');
    return args;
  }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

export function parsePythonSource(source: string, fileName: string): ParseResult {
  // R-146: this function is exported from the package index, so the
  // dispatcher's size guard has to be here too — see ./source-limits.ts.
  assertSourceWithinLimits(source, 'parsePythonSource');
  // X-0008: the dispatcher's separator refusal, here too (a lone CR stays a
  // line break on .runar.py: X-0006).
  const sep = loneCarriageReturnResult(source, fileName, true);
  if (sep) return sep;
  const errors: CompilerDiagnostic[] = [];
  const tokens = tokenize(source, fileName, errors);
  const parser = new PyParser(tokens, fileName, errors);
  return withNestingLimit(fileName, () => parser.parse());
}
