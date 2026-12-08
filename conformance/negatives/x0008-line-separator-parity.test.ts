import { afterAll, describe, it, expect } from 'vitest';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { REPO, Tier, buildSourceTiers, compileHex, judge } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * X-0008 — VT (U+000B), FF (U+000C), NEL (U+0085), LINE SEPARATOR (U+2028)
 * and PARAGRAPH SEPARATOR (U+2029) are refused anywhere in a source of every
 * format, `.runar.py` and `.runar.go` included, by all seven tiers with one
 * diagnostic, before any tokenizer runs:
 *
 *   line separator U+XXXX at line N, column M is not allowed in a source file
 *
 * N = 1 + the LFs before it; M = 1 + the UTF-8 bytes since the last LF.
 *
 * Before the fix, P2PKH with `<hash160 assert>  // c<SEP><checkSig assert>`
 * (`#` for .rb / .py) compiled to `a9008777` (no signature check) in all seven
 * tiers for every format and separator (301 of 315 cells), except `.ts` +
 * U+2028/U+2029, where ts, go and rust refused and python, zig, ruby and java
 * emitted `a9008777`. An editor (and ECMAScript, for U+2028/U+2029) shows the
 * check on its own line. The other shapes split the tiers between refusing
 * and accepting.
 *
 * Unchanged, pinned here as CONTROLS:
 *   - `.runar.go`: a lone CR inside a backtick raw literal is still discarded
 *     (N-439/N-440): `HexToBytes(`41\r42`)` pushes 4142 in every tier.
 *   - `.runar.py`: a lone CR is still a line break (X-0006 bytes).
 *   - a lone CR on the seven CR-refusing surfaces keeps its X-0007 message
 *     even when a separator follows it (the first offending character wins).
 *
 * What this proves, every available tier, fold ON and OFF: for each of the
 * nine formats and five separators, the P2PKH example with the separator
 * after a comment, after a statement, at EOF and as the first character is
 * refused with the shared diagnostic at the right line and column; the LF
 * and CRLF copies of each example compile to the P2PKH script; the controls
 * above.
 * What it does NOT prove: the per-format parse functions of each tier called
 * directly (each tier's own x0008 unit test covers them), or the `--ir` JSON
 * path (not a surface format).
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

const TMP = mkdtempSync(join(tmpdir(), 'x0008-'));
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
const msg = (cp: number, line: number, col: number): string =>
  `line separator U+${cp.toString(16).toUpperCase().padStart(4, '0')} at line ${line}, column ${col} is not allowed in a source file`;
const crMsg = (line: number, col: number): string =>
  `lone carriage return (\\r not followed by \\n) at line ${line}, column ${col} is not allowed in a source file; use \\n or \\r\\n line endings`;
const bytes = (s: string): number => Buffer.byteLength(s, 'utf8');

const SEPS = [0x2028, 0x2029, 0x85, 0x0b, 0x0c];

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
  ['py', 'python/p2pkh/P2PKH.runar.py', '#'],
];

/** The four shapes of `src` with separator `s` and where it sits. */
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

const goBare = (lit: string): string =>
  'package contract\n\nimport runar "github.com/icellan/runar/packages/runar-go"\n\n' +
  'type Bare struct {\n\trunar.SmartContract\n\tExpected runar.ByteString `runar:"readonly"`\n}\n\n' +
  `func (c *Bare) Check() {\n\tx := runar.HexToBytes(${lit})\n\trunar.Assert(x == c.Expected)\n}\n`;

const PY_SRC =
  'from runar import SmartContract, PubKey, Sig, public, assert_, check_sig\n\n' +
  'class Escrow(SmartContract):\n    owner: PubKey\n\n' +
  '    def __init__(self, owner: PubKey):\n        super().__init__(owner)\n        self.owner = owner\n\n' +
  '    @public\n    def claim(self, sig: Sig):\n' +
  '        """D."""  # c\r        assert_(check_sig(sig, self.owner))\n        assert_(len(sig) > 0)\n';

describe('X-0008 line separators — one refusal in all seven tiers, all nine formats', () => {
  it('at least two tiers are available (all seven in CI)', () => {
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  for (const [fmt, rel, cm] of FORMATS) {
    const src = readFileSync(join(REPO, 'examples', rel), 'utf8');
    const file = rel.split('/').pop()!;
    const rows = SEPS.flatMap((cp) =>
      variants(src, cm, String.fromCharCode(cp)).map(([name, text, line, col]) => [`U+${cp.toString(16)} ${name}`, write(file, text), cp, line, col] as const),
    );
    const lf = write(file, src);
    const crlf = write(file, src.replace(/\n/g, '\r\n'));
    for (const [mode, tiers] of MODES) {
      for (const tier of tiers) {
        it(`${tier.id} (${mode}) .${fmt}: refuses each separator in each shape with the shared diagnostic`, () => {
          for (const [name, path, cp, line, col] of rows) {
            const j = judge(tier, path);
            expect(j.verdict, `${name}: ${j.diag.slice(0, 300)}`).toBe('rejected');
            expect(j.diag, name).toContain(msg(cp, line, col));
          }
        });
        it(`${tier.id} (${mode}) .${fmt}: the LF and CRLF copies compile to the P2PKH script`, () => {
          expect(compileHex(tier, lf)).toBe(P2PKH);
          expect(compileHex(tier, crlf)).toBe(P2PKH);
        });
      }
    }
  }

  // Controls: unchanged by X-0008.
  const goRaw = write('Bare.runar.go', goBare('`41\r42`'));
  const goSepInRaw = write('Bare.runar.go', goBare('`41\u202842`'));
  const pyCr = write('Escrow.runar.py', PY_SRC);
  const crThenSep = write('X.runar.sol', 'a\rb\u2028');
  for (const [mode, tiers] of MODES) {
    for (const tier of tiers) {
      it(`${tier.id} (${mode}) controls: .go raw-literal CR, .py lone CR, lone CR before a separator`, () => {
        expect(compileHex(tier, goRaw)).toBe('0241420087');
        expect(judge(tier, goSepInRaw).diag).toContain(msg(0x2028, 11, 27));
        expect(compileHex(tier, pyCr)).toBe('7600ad827700a0');
        expect(judge(tier, crThenSep).diag).toContain(crMsg(1, 2));
      });
    }
  }
});
