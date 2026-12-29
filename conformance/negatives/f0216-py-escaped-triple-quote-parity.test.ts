import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0216 — in a `.runar.py` triple-quoted string a backslash escapes the next
// character, as in CPython, so `\"""` does not close the string.
//
// The defect. No tier looked at the backslash. CPython reads
//
//     """Note
//     x \"""
//     """
//     assert_(check_sig(sig, pk))
//     """# end"""
//
// as two docstrings with the signature check between them. All seven tiers
// closed the first one at `\"""`, opened another at the third line, and
// compiled the method to `a9008777`: the hash check alone. Go, Python, Zig and
// Java did the same to a one-line `"""Note: \""" """`.
//
// What this proves, per tier, fold ON and OFF: each KEPT shape compiles to the
// hex of the contract without docstrings, signature check included; each
// REFUSED shape is refused at the stated place.
// What it does NOT prove: that a malformed escape in a docstring (`\x`), which
// CPython refuses, is refused here. The text of a docstring is never read.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const HEX = '76a90088ac';

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0216-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const path = join(mkdtempSync(join(dir, `c${n++}-`)), 'T.runar.py');
  writeFileSync(path, text);
  return path;
}

const CHECK = 'assert_(check_sig(sig, pk))';
/** `body` starts on line 13. */
const py = (body: string[]) => `from runar import SmartContract, Addr, PubKey, Sig, public, assert_, hash160, check_sig

class T(SmartContract):
    pkh: Addr

    def __init__(self, pkh: Addr):
        super().__init__(pkh)
        self.pkh = pkh

    @public
    def unlock(self, sig: Sig, pk: PubKey):
        assert_(hash160(pk) == self.pkh)
${body.map((l) => `        ${l}\n`).join('')}`;

const MULTI = ['"""Note', String.raw`x \"""`, '"""', CHECK, '"""# end"""'];

const KEPT: Array<[string, string]> = [
  ['no docstring', py([CHECK])],
  ['escaped quotes on one line', py([String.raw`"""Note: \""" """`, CHECK, '"""# end"""'])],
  ['escaped single quotes on one line', py([String.raw`'''Note: \''' '''`, CHECK, "'''# end'''"])],
  ['escaped quotes on a later line', py(MULTI)],
  ['the same with CRLF line ends', py(MULTI).replace(/\n/g, '\r\n')],
  ['each quote escaped', py([String.raw`"""a \"\"\" b"""`, CHECK, '"""# end"""'])],
  ['an escaped backslash before the closing quotes', py([String.raw`"""path\\"""`, CHECK])],
  ['a backslash at the end of a line', py(['"""Note\\', '"""', CHECK])],
];

const REFUSED: Array<[string, string, string]> = [
  ['the escaped quotes were the only close', py([String.raw`"""Note \"""`, CHECK]), '13'],
  ['the same on a later line', py(['"""Note', String.raw`x \"""`, CHECK]), '13'],
  ['a backslash at the end of the file', `${py([CHECK])}        """Note\\`, '14'],
];

const everyTier = (f: (t: Tier) => string): Record<string, string> =>
  Object.fromEntries(TIERS.flatMap((t) => [[`${t.id} fold on`, f(t)], [`${t.id} fold off`, f(foldOff(t))]]));

describe('F-0216: an escaped quote does not close a triple-quoted string (.runar.py)', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const [name, text] of KEPT) {
    it(`keeps the signature check: ${name}`, () => {
      const path = write(text);
      expect(everyTier((t) => compileHex(t, path))).toEqual(everyTier(() => HEX));
    }, 900_000);
  }

  for (const [name, text, line] of REFUSED) {
    it(`refused: ${name}`, () => {
      const path = write(text);
      const got = everyTier((t) => {
        const r = judge(t, path);
        if (r.verdict !== 'rejected') return 'ACCEPTED';
        // The Ruby tier counts this column from 1, the others from 0.
        const at = `T.runar.py:${line}:${t.id === 'ruby' && r.diag.includes(':9: ') ? 9 : 8}: unterminated string literal`;
        return r.diag.includes(at) ? 'refused' : r.diag.slice(-240);
      });
      expect(got).toEqual(everyTier(() => 'refused'));
    }, 900_000);
  }
});
