import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  compile,
  parseGoSource,
  parseJavaSource,
  parseMoveSource,
  parsePythonSource,
  parseRubySource,
  parseRustSource,
  parseSolSource,
  parseZigSource,
} from '../index.js';

/**
 * X-0008: VT (U+000B), FF (U+000C), NEL (U+0085), LINE SEPARATOR (U+2028) and
 * PARAGRAPH SEPARATOR (U+2029) are refused anywhere in a source of every
 * format, `.runar.py` and `.runar.go` included, before any tokenizer runs:
 *
 *   line separator U+XXXX at line N, column M is not allowed in a source file
 *
 * N = 1 + the LFs before it; M = 1 + the UTF-8 bytes since the last LF.
 *
 * The attack: P2PKH with `<hash160 assert>  // c<SEP><checkSig assert>`.
 * Editors (and ECMAScript, for U+2028/U+2029) render the separator as a line
 * break, so a reader sees the checkSig; most tokenizers kept it inside the
 * comment, so the script was `a9008777` (no signature check). Before the fix
 * this was the result in all seven tiers for every format and separator,
 * except `.ts` + U+2028/U+2029 where ts, go and rust refused and the other
 * four tiers emitted `a9008777`.
 *
 * What this proves (reference tier, fold ON and OFF): every format x
 * separator x {after a comment, after a statement, at EOF, as first char} is
 * refused with the shared diagnostic at the right position; the LF copy of
 * every example still compiles to its script; a lone CR keeps its X-0007
 * message on the seven CR-refusing surfaces, and stays allowed on `.go` (raw
 * literal, N-440) and `.py` (X-0006); the first offending character wins; the
 * exported per-format parse functions refuse directly.
 * What it does NOT prove: the other six tiers (their own x0008 tests and
 * conformance/negatives/x0008-line-separator-parity.test.ts cover them).
 */

const EX = resolve(__dirname, '../../../../examples');

const msg = (cp: number, line: number, col: number): string =>
  `line separator U+${cp.toString(16).toUpperCase().padStart(4, '0')} at line ${line}, column ${col} is not allowed in a source file`;
const crMsg = (line: number, col: number): string =>
  `lone carriage return (\\r not followed by \\n) at line ${line}, column ${col} is not allowed in a source file; use \\n or \\r\\n line endings`;

const SEPS = [0x2028, 0x2029, 0x85, 0x0b, 0x0c];

// [format, example path, comment marker, LF script]
const FORMATS: Array<[string, string, string]> = [
  ['ts', 'ts/p2pkh/P2PKH.runar.ts', '//'],
  ['sol', 'sol/p2pkh/P2PKH.runar.sol', '//'],
  ['move', 'move/p2pkh/P2PKH.runar.move', '//'],
  ['rs', 'rust/p2pkh/P2PKH.runar.rs', '//'],
  ['zig', 'zig/p2pkh/P2PKH.runar.zig', '//'],
  ['rb', 'ruby/p2pkh/P2PKH.runar.rb', '#'],
  ['java', 'java/src/main/java/runar/examples/p2pkh/P2PKH.runar.java', '//'],
  ['go', 'go/p2pkh/P2PKH.runar.go', '//'],
  ['py', 'python/p2pkh/P2PKH.runar.py', '#'],
];
const P2PKH = '76a90088ac';

const bytes = (s: string): number => Buffer.byteLength(s, 'utf8');

/** The four shapes of `src` with separator `s`, and where it sits. */
function variants(src: string, cm: string, s: string): Array<[string, string, number, number]> {
  const lines = src.split('\n');
  const hi = lines.findIndex((l) => /hash160\(/i.test(l) && /assert|require/i.test(l));
  const ci = lines.findIndex((l, i) => i > hi && /check_?sig\(/i.test(l));
  if (hi < 0 || ci < 0 || !src.endsWith('\n')) throw new Error('example layout changed');
  const head = lines.slice(0, hi + 1).join('\n');
  const tail = lines.slice(ci).join('\n');
  return [
    ['after a comment', `${head}  ${cm} c${s}${tail}`, hi + 1, bytes(lines[hi]!) + bytes(`  ${cm} c`) + 1],
    ['after a statement', `${head}${s}${tail}`, hi + 1, bytes(lines[hi]!) + 1],
    ['at EOF', `${src}${s}`, lines.length, 1],
    ['as first char', `${s}${src}`, 1, 1],
  ];
}

describe('X-0008: line separators are refused on all nine surfaces', () => {
  for (const disableConstantFolding of [false, true]) {
    const mode = disableConstantFolding ? 'fold OFF' : 'fold ON';
    for (const [fmt, rel, cm] of FORMATS) {
      const src = readFileSync(resolve(EX, rel), 'utf8');
      const fileName = rel.split('/').pop()!;
      for (const cp of SEPS) {
        it(`${mode} .${fmt} U+${cp.toString(16)}: every shape is refused with the shared diagnostic`, () => {
          for (const [name, text, line, col] of variants(src, cm, String.fromCharCode(cp))) {
            const r = compile(text, { fileName, disableConstantFolding });
            expect(r.success, `${name}: compiled to ${r.scriptHex}`).toBe(false);
            expect(r.diagnostics.map((d) => d.message), name).toEqual([msg(cp, line, col)]);
          }
        });
      }
      it(`${mode} .${fmt}: the LF copy still compiles to the P2PKH script`, () => {
        const r = compile(src, { fileName, disableConstantFolding });
        expect(r.success, JSON.stringify(r.diagnostics.map((d) => d.message))).toBe(true);
        expect(r.scriptHex).toBe(P2PKH);
      });
    }
  }

  it('position: the column counts UTF-8 bytes; the first offending character wins', () => {
    expect(compile('// é\u2028', { fileName: 'X.runar.sol' }).diagnostics.map((d) => d.message)).toEqual([msg(0x2028, 1, 6)]);
    expect(compile('a\nb\u{1F600}\u000c', { fileName: 'X.runar.py' }).diagnostics.map((d) => d.message)).toEqual([msg(0x0c, 2, 6)]);
    // Lone CR first: its X-0007 message; separator first: this one.
    expect(compile('a\rb\u0085', { fileName: 'X.runar.move' }).diagnostics.map((d) => d.message)).toEqual([crMsg(1, 2)]);
    expect(compile('a\u0085b\r', { fileName: 'X.runar.move' }).diagnostics.map((d) => d.message)).toEqual([msg(0x85, 1, 2)]);
    // On .go / .py a lone CR is allowed, so the separator after it is reported.
    expect(compile('a\rb\u2029', { fileName: 'X.runar.go' }).diagnostics.map((d) => d.message)).toEqual([msg(0x2029, 1, 4)]);
    expect(compile('a\rb\u000b', { fileName: 'X.runar.py' }).diagnostics.map((d) => d.message)).toEqual([msg(0x0b, 1, 4)]);
  });

  it('no file name means the TypeScript surface, which refuses a separator', () => {
    const r = compile('// c\u2028class X {}');
    expect(r.diagnostics.map((d) => d.message)).toEqual([msg(0x2028, 1, 5)]);
  });

  const goBare = (lit: string): string =>
    'package contract\n\nimport runar "github.com/icellan/runar/packages/runar-go"\n\n' +
    'type Bare struct {\n\trunar.SmartContract\n\tExpected runar.ByteString `runar:"readonly"`\n}\n\n' +
    `func (c *Bare) Check() {\n\tx := runar.HexToBytes(${lit})\n\trunar.Assert(x == c.Expected)\n}\n`;

  it('.go: a lone CR in a raw literal is still discarded (N-440); a separator there is refused', () => {
    const g = compile(goBare('`41\r42`'), { fileName: 'Bare.runar.go' });
    expect(g.success, JSON.stringify(g.diagnostics.map((d) => d.message))).toBe(true);
    expect(g.scriptHex).toBe('0241420087');
    const s = compile(goBare('`41\u202842`'), { fileName: 'Bare.runar.go' });
    expect(s.diagnostics.map((d) => d.message)).toEqual([msg(0x2028, 11, 27)]);
  });
});

describe('X-0008: the exported per-format parse functions refuse a separator too', () => {
  const DIRECT: Array<[string, (src: string, file: string) => { contract: unknown; errors: Array<{ message: string }> }]> = [
    ['sol', parseSolSource],
    ['move', parseMoveSource],
    ['rs', parseRustSource],
    ['zig', parseZigSource],
    ['rb', parseRubySource],
    ['java', parseJavaSource],
    ['go', parseGoSource],
    ['py', parsePythonSource],
  ];
  for (const [fmt, fn] of DIRECT) {
    const [, rel, cm] = FORMATS.find(([f]) => f === fmt)!;
    const src = readFileSync(resolve(EX, rel), 'utf8');
    const fileName = rel.split('/').pop()!;
    it(`.${fmt}: a separator after a comment is refused, no contract`, () => {
      for (const cp of SEPS) {
        const [, text, line, col] = variants(src, cm, String.fromCharCode(cp))[0]!;
        const r = fn(text, fileName);
        expect(r.contract, `U+${cp.toString(16)}`).toBeNull();
        expect(r.errors.map((d) => d.message)).toEqual([msg(cp, line, col)]);
      }
    });
    it(`.${fmt}: the LF copy still parses`, () => {
      const r = fn(src, fileName);
      expect(r.errors.map((d) => d.message)).toEqual([]);
      expect(r.contract).not.toBeNull();
    });
  }
});
