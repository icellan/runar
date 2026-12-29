import { afterAll, describe, it, expect } from 'vitest';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { REPO, Tier, buildSourceTiers, compileHex, judge } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * X-0007 — a lone carriage return (`\r` not followed by `\n`) in a
 * `.runar.ts/.sol/.move/.rs/.zig/.rb/.java/.go` source is refused by all seven
 * tiers with one diagnostic, before any tokenizer runs:
 *
 *   lone carriage return (\r not followed by \n) at line N, column M is not
 *   allowed in a source file; use \n or \r\n line endings
 *
 * N = 1 + the LFs before the CR; M = 1 + the UTF-8 bytes since the last LF.
 *
 * Before the fix a lone CR after a `//` or `#` comment made most surface
 * tokenizers read the next line as part of the comment: P2PKH with
 * `<hash160 assert>  // c\r<checkSig assert>` compiled to `a9008777` (no
 * signature check) in 43 of 56 non-Python tier/format cells, while an editor
 * showed the check on its own line. The tiers disagreed per format.
 *
 * F-0263: `.runar.go` follows the same rule. Python, Ruby and Java ended a `//`
 * comment at a lone CR, which Go does not, so `// note\rfunc (c *A) Free() {...}`
 * was a public method anyone could spend in those three and a comment in the
 * other four. A lone CR in a backtick raw literal is refused too, where
 * N-439/N-440 used to discard it as Go does.
 *
 * Out of scope, pinned here as a CONTROL so the guard cannot spread to it:
 *   - `.runar.py`: a lone CR is a line break (X-0006); three of its rows are
 *     pinned to the bytes go/py/zig/java emit.
 *
 * What this proves, every available tier, fold ON and OFF:
 *   - for each of the eight formats, the P2PKH example with a lone CR after a
 *     comment, after a statement, at EOF and as the first byte is refused with
 *     the shared diagnostic at the CR's line and column;
 *   - the LF and CRLF copies of each example compile to the P2PKH script;
 *   - the `.go` method behind a comment and the raw literals are refused;
 *   - the `.py` control above.
 * What it does NOT prove: other separators (U+2028, NEL, VT, FF), the
 * per-format parse functions of each tier called directly instead of through
 * the tier's dispatcher, or the `--ir` JSON path (not a surface format).
 */

const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const FOLD_OFF_TIERS: Tier[] = TIERS.map((t) => ({
  ...t,
  argsFor: (s: string) => [...t.argsFor(s), '--disable-constant-folding'],
}));
const MODES = [
  ['fold-on', TIERS],
  ['fold-off', FOLD_OFF_TIERS],
] as const;

const TMP = mkdtempSync(join(tmpdir(), 'x0007-'));
afterAll(() => rmSync(TMP, { recursive: true, force: true }));
let seq = 0;
function write(file: string, text: string): string {
  const dir = join(TMP, String(seq++));
  mkdirSync(dir, { recursive: true });
  const p = join(dir, file);
  writeFileSync(p, text);
  return p;
}

const P2PKH = '76a90088ac';
const msg = (line: number, col: number): string =>
  `lone carriage return (\\r not followed by \\n) at line ${line}, column ${col} is not allowed in a source file; use \\n or \\r\\n line endings`;
const bytes = (s: string): number => Buffer.byteLength(s, 'utf8');

// [format, example under examples/, comment marker]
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

/** The four lone-CR variants of `src` and where each CR sits. */
function variants(src: string, cm: string): Array<[string, string, number, number]> {
  const lines = src.split('\n');
  const hi = lines.findIndex((l) => /hash160\(/i.test(l) && /assert|require/i.test(l));
  const ci = lines.findIndex((l, i) => i > hi && /check_?sig\(/i.test(l));
  if (hi < 0 || ci < 0 || !src.endsWith('\n')) throw new Error('example layout changed');
  const head = lines.slice(0, hi + 1).join('\n');
  const tail = lines.slice(ci).join('\n');
  return [
    ['comment + CR', `${head}  ${cm} c\r${tail}`, hi + 1, bytes(lines[hi]!) + bytes(`  ${cm} c`) + 1],
    ['statement + CR', `${head}\r${tail}`, hi + 1, bytes(lines[hi]!) + 1],
    ['CR at EOF', `${src}\r`, lines.length, 1],
    ['CR as first byte', `\r${src}`, 1, 1],
  ];
}

const goBare = (lit: string): string =>
  'package contract\n\nimport runar "github.com/icellan/runar/packages/runar-go"\n\n' +
  'type Bare struct {\n\trunar.SmartContract\n\tExpected runar.ByteString `runar:"readonly"`\n}\n\n' +
  `func (c *Bare) Check() {\n\tx := runar.HexToBytes(${lit})\n\trunar.Assert(x == c.Expected)\n}\n`;

const PY_HEAD =
  'from runar import SmartContract, PubKey, Sig, public, assert_, check_sig\n\n' +
  'class Escrow(SmartContract):\n    owner: PubKey\n\n' +
  '    def __init__(self, owner: PubKey):\n        super().__init__(owner)\n        self.owner = owner\n\n' +
  '    @public\n    def claim(self, sig: Sig):\n';
const PY_TAIL = '        assert_(len(sig) > 0)\n';
const I = '        ';
const C = 'assert_(check_sig(sig, self.owner))';
// [name, source, bytes go/py/zig/java emit (X-0006)]
const PY_ROWS: Array<[string, string, string]> = [
  ['docstring + comment + CR', PY_HEAD + `${I}"""D."""  # c\r${I}${C}\n` + PY_TAIL, '7600ad827700a0'],
  ['statement + CR', PY_HEAD + `${I}assert_(len(sig) >= 0)\r${I}${C}\n` + PY_TAIL, '76827700a2697600ad827700a0'],
  [
    'CRLF file with one lone CR',
    (PY_HEAD + `${I}assert_(len(sig) >= 0)  # c\r${I}${C}\n` + PY_TAIL).replace(/\n/g, '\r\n'),
    '76827700a2697600ad827700a0',
  ],
];

describe('X-0007 lone CR — one refusal in all seven tiers', () => {
  it('at least two tiers are available (all seven in CI)', () => {
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  for (const [fmt, rel, cm] of FORMATS) {
    const src = readFileSync(join(REPO, 'examples', rel), 'utf8');
    const file = rel.split('/').pop()!;
    const rows = variants(src, cm).map(([name, text, line, col]) => [name, write(file, text), line, col] as const);
    const lf = write(file, src);
    const crlf = write(file, src.replace(/\n/g, '\r\n'));
    for (const [mode, tiers] of MODES) {
      for (const tier of tiers) {
        it(`${tier.id} (${mode}) .${fmt}: refuses each lone CR with the shared diagnostic`, () => {
          for (const [name, path, line, col] of rows) {
            const j = judge(tier, path);
            expect(j.verdict, `${name}: ${j.diag.slice(0, 300)}`).toBe('rejected');
            expect(j.diag, name).toContain(msg(line, col));
          }
        });
        it(`${tier.id} (${mode}) .${fmt}: LF and CRLF copies compile to the P2PKH script`, () => {
          expect(compileHex(tier, lf)).toBe(P2PKH);
          expect(compileHex(tier, crlf)).toBe(P2PKH);
        });
      }
    }
  }

  // .runar.go (F-0263): the CR inside a raw literal, and the hidden method.
  const goRows = ([
    ['raw literal', goBare('`41\r42`'), 11, 27],
    ['raw literal, several CRs', goBare('`4\r1\r\r4\r2`'), 11, 26],
    ['method behind a comment', goBare('`4142`') + '// note\rfunc (c *Bare) Free() { runar.Assert(true) }\n', 14, 8],
  ] as Array<[string, string, number, number]>).map(([name, text, line, col]) => [name, write('Bare.runar.go', text), line, col] as const);
  for (const [mode, tiers] of MODES) {
    for (const tier of tiers) {
      it(`${tier.id} (${mode}) .go: a lone CR in a raw literal or before a method is refused`, () => {
        for (const [name, path, line, col] of goRows) {
          const j = judge(tier, path);
          expect(j.verdict, `${name}: ${j.diag.slice(0, 300)}`).toBe('rejected');
          expect(j.diag, name).toContain(msg(line, col));
        }
      });
    }
  }

  // .runar.py rows (X-0006): a lone CR is a line break.
  const pyRows = PY_ROWS.map(([name, text, hex]) => [name, write('Escrow.runar.py', text), hex] as const);
  for (const [mode, tiers] of MODES) {
    for (const tier of tiers) {
      it(`${tier.id} (${mode}) .py: a lone CR is a line break (X-0006 bytes)`, () => {
        for (const [name, path, hex] of pyRows) expect(compileHex(tier, path), name).toBe(hex);
      });
    }
  }
});
