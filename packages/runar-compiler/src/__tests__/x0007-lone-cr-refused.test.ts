import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  compile,
  parseGoSource,
  parseJavaSource,
  parseMoveSource,
  parseRubySource,
  parseRustSource,
  parseSolSource,
  parseZigSource,
} from '../index.js';

/**
 * X-0007 — a lone carriage return (`\r` not followed by `\n`) is refused in a
 * `.runar.ts/.sol/.move/.rs/.zig/.rb/.java/.go` source, before any tokenizer runs.
 *
 * Before the fix a lone CR after a `//` or `#` comment made most surface
 * tokenizers read the next line as part of the comment, so P2PKH's
 * `checkSig` assert disappeared from the script (`a9008777` instead of
 * `76a90088ac`), while an editor showed the check on its own line. The tiers
 * disagreed per format; the rule now is one refusal with one diagnostic in
 * all seven tiers. Line = 1 + the LFs before the CR; column = 1 + the UTF-8
 * bytes between the last LF and the CR.
 *
 * F-0263: `.runar.go` follows the same rule, inside a backtick raw literal too
 * (N-439/N-440 used to discard the CR there, as Go does). Python, Ruby and Java
 * ended a `//` comment at the CR, so the hidden text compiled as code.
 *
 * Out of scope here: `.runar.py` (X-0006: a lone CR is a line break).
 *
 * What this proves (reference tier, fold ON and OFF): for each of the eight
 * formats the comment-CR, statement-CR, CR-at-EOF and CR-as-first-byte P2PKH
 * variants are refused with the shared diagnostic at the right position; the
 * LF and CRLF copies still compile to the P2PKH script; a `.go`
 * backtick literal with a lone CR is refused; a `.py` source with one is not
 * touched by the guard.
 * The exported per-format parse functions (`parseSolSource` and peers) carry
 * the same guard, as they carry the size guard (R-146): called directly on the
 * comment-CR P2PKH they refuse with the shared diagnostic and return no
 * contract, instead of a contract with the checkSig statement missing.
 * What it does NOT prove: the other six tiers (their own x0007 tests and
 * conformance/negatives/x0007-lone-cr-parity.test.ts cover them).
 */

const EX = resolve(__dirname, '../../../../examples');
const P2PKH = '76a90088ac';

const msg = (line: number, col: number): string =>
  `lone carriage return (\\r not followed by \\n) at line ${line}, column ${col} is not allowed in a source file; use \\n or \\r\\n line endings`;

// [format, example path, comment marker]
const FORMATS: Array<[string, string, string]> = [
  ['ts', 'ts/p2pkh/P2PKH.runar.ts', '//'],
  ['sol', 'sol/p2pkh/P2PKH.runar.sol', '//'],
  ['move', 'move/p2pkh/P2PKH.runar.move', '//'],
  ['rs', 'rust/p2pkh/P2PKH.runar.rs', '//'],
  ['zig', 'zig/p2pkh/P2PKH.runar.zig', '//'],
  ['rb', 'ruby/p2pkh/P2PKH.runar.rb', '#'],
  ['java', 'java/src/main/java/runar/examples/p2pkh/P2PKH.runar.java', '//'],
  ['go', 'go/p2pkh/P2PKH.runar.go', '//'],
];

const bytes = (s: string): number => Buffer.byteLength(s, 'utf8');

/** The four lone-CR variants of `src` and where each CR sits. */
function variants(src: string, cm: string): Array<[string, string, number, number]> {
  const lines = src.split('\n');
  const hi = lines.findIndex((l) => /hash160\(/i.test(l) && /assert|require/i.test(l));
  const ci = lines.findIndex((l, i) => i > hi && /check_?sig\(/i.test(l));
  if (hi < 0 || ci < 0) throw new Error('example layout changed');
  const head = lines.slice(0, hi + 1).join('\n');
  const tail = lines.slice(ci).join('\n');
  if (!src.endsWith('\n')) throw new Error('example does not end with LF');
  return [
    ['comment + CR', `${head}  ${cm} c\r${tail}`, hi + 1, bytes(lines[hi]!) + bytes(`  ${cm} c`) + 1],
    ['statement + CR', `${head}\r${tail}`, hi + 1, bytes(lines[hi]!) + 1],
    ['CR at EOF', `${src}\r`, lines.length, 1],
    ['CR as first byte', `\r${src}`, 1, 1],
  ];
}

describe('X-0007: a lone CR is refused on the eight non-Python surfaces', () => {
  for (const disableConstantFolding of [false, true]) {
    const mode = disableConstantFolding ? 'fold OFF' : 'fold ON';
    for (const [fmt, rel, cm] of FORMATS) {
      const src = readFileSync(resolve(EX, rel), 'utf8');
      const fileName = rel.split('/').pop()!;
      for (const [name, text, line, col] of variants(src, cm)) {
        it(`${mode} .${fmt}: ${name} is refused at ${line}:${col}`, () => {
          const r = compile(text, { fileName, disableConstantFolding });
          expect(r.success, `compiled to ${r.scriptHex}`).toBe(false);
          expect(r.diagnostics.map((d) => d.message)).toEqual([msg(line, col)]);
        });
      }
      it(`${mode} .${fmt}: LF and CRLF copies still compile to the P2PKH script`, () => {
        for (const text of [src, src.replace(/\n/g, '\r\n')]) {
          const r = compile(text, { fileName, disableConstantFolding });
          expect(r.success, JSON.stringify(r.diagnostics.map((d) => d.message))).toBe(true);
          expect(r.scriptHex).toBe(P2PKH);
        }
      });
    }
  }

  it('position: LF/CRLF count as one line each, the column counts UTF-8 bytes', () => {
    const one = compile('a\r\nbb\rc', { fileName: 'X.runar.sol' });
    expect(one.diagnostics.map((d) => d.message)).toEqual([msg(2, 3)]);
    const two = compile('// é\r', { fileName: 'X.runar.move' });
    expect(two.diagnostics.map((d) => d.message)).toEqual([msg(1, 6)]);
    // Only the first lone CR is reported; `\r\r\n` holds one lone CR.
    const three = compile('x\r\r\ny\r', { fileName: 'X.runar.java' });
    expect(three.diagnostics.map((d) => d.message)).toEqual([msg(1, 2)]);
  });

  it('no file name means the TypeScript surface, which refuses a lone CR', () => {
    const r = compile('// c\rclass X {}');
    expect(r.diagnostics.map((d) => d.message)).toEqual([msg(1, 5)]);
  });

  it('.runar.go: a lone CR in a backtick string is refused, a CRLF copy compiles (F-0263)', () => {
    const go = (lit: string): string =>
      'package contract\n\nimport runar "github.com/icellan/runar/packages/runar-go"\n\n' +
      'type Bare struct {\n\trunar.SmartContract\n\tExpected runar.ByteString `runar:"readonly"`\n}\n\n' +
      `func (c *Bare) Check() {\n\tx := runar.HexToBytes(\`${lit}\`)\n\trunar.Assert(x == c.Expected)\n}\n`;
    const g = compile(go('41\r42'), { fileName: 'Bare.runar.go' });
    expect(g.success, `compiled to ${g.scriptHex}`).toBe(false);
    expect(g.diagnostics.map((d) => d.message)).toEqual([msg(11, 27)]);
    const crlf = compile(go('4142').replace(/\n/g, '\r\n'), { fileName: 'Bare.runar.go' });
    expect(crlf.success, JSON.stringify(crlf.diagnostics.map((d) => d.message))).toBe(true);
    expect(crlf.scriptHex).toBe('0241420087');
  });

  it('.runar.py is not touched by the guard', () => {
    const py =
      'from runar import SmartContract, PubKey, Sig, public, assert_, check_sig\n\n' +
      'class Escrow(SmartContract):\n    owner: PubKey\n\n' +
      '    def __init__(self, owner: PubKey):\n        super().__init__(owner)\n        self.owner = owner\n\n' +
      '    @public\n    def claim(self, sig: Sig):\n' +
      '        """D."""  # c\r        assert_(check_sig(sig, self.owner))\n        assert_(len(sig) > 0)\n';
    const p = compile(py, { fileName: 'Escrow.runar.py' });
    expect(p.success, JSON.stringify(p.diagnostics.map((d) => d.message))).toBe(true);
    expect(p.scriptHex).toBe('7600ad827700a0');
  });
});

describe('X-0007: the exported per-format parse functions refuse a lone CR too', () => {
  const DIRECT: Array<[string, (src: string, file?: string) => { contract: unknown; errors: Array<{ message: string }> }]> = [
    ['sol', parseSolSource],
    ['move', parseMoveSource],
    ['rs', parseRustSource],
    ['zig', parseZigSource],
    ['rb', parseRubySource],
    ['java', parseJavaSource],
    ['go', parseGoSource],
  ];
  for (const [fmt, fn] of DIRECT) {
    const [, rel, cm] = FORMATS.find(([f]) => f === fmt)!;
    const src = readFileSync(resolve(EX, rel), 'utf8');
    const fileName = rel.split('/').pop()!;
    it(`.${fmt}: comment + CR is refused, no contract`, () => {
      const [, text, line, col] = variants(src, cm)[0]!;
      const r = fn(text, fileName);
      expect(r.contract).toBeNull();
      expect(r.errors.map((d) => d.message)).toEqual([msg(line, col)]);
    });
    it(`.${fmt}: the LF copy still parses`, () => {
      const r = fn(src, fileName);
      expect(r.errors.map((d) => d.message)).toEqual([]);
      expect(r.contract).not.toBeNull();
    });
  }
});
