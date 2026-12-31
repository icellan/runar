import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0217 — a `.runar.rb` statement ends at its line break.
//
// The defect. No tier asked for a line break between two statements, so the
// modifier in `x = 0 if false` opened a block. With no `end` to spare the
// class came out unterminated and was refused. But a Ruby `begin ... end`
// block, or a call to a helper named `begin`, supplied one:
//
//     x = 0 if false
//     assert check_sig(sig, pub_key)
//     begin()
//     end
//     assert hash160(pub_key) == @pub_key_hash
//
// All seven tiers compiled it to `0000637b5279ad5169677b75687ca9008777`, with
// the signature check inside `OP_0 OP_IF`. Ruby runs the check.
//
// What this proves, per tier, fold ON and OFF: each refused shape gets the
// shared sentence at the stated `line:column` (1-based, 0-based); a block
// closer on the statement's own line still compiles to the bytes of the
// spread-out form.
// What it does NOT prove: that every shape Ruby rejects is refused, for
// example a statement on the line of an `if` condition.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0217-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const path = join(mkdtempSync(join(dir, `c${n++}-`)), 'T.runar.rb');
  writeFileSync(path, text);
  return path;
}

/** `body` starts on line 13; `helper` names the private method. */
const rb = (body: string, helper = 'begin') => `require 'runar'

class T < Runar::SmartContract
  prop :pub_key_hash, Addr

  def initialize(pub_key_hash)
    super(pub_key_hash)
    @pub_key_hash = pub_key_hash
  end

  runar_public sig: Sig, pub_key: PubKey, b: Boolean
  def unlock(sig, pub_key, b)
    ${body.split('\n').join('\n    ')}
    assert hash160(pub_key) == @pub_key_hash
  end

  def ${helper}()
    assert true
  end
end
`;

const CHECK = 'assert check_sig(sig, pub_key)';
const BAD: Array<[string, string, string, string]> = [
  ['the audit probe', rb(`x = 0 if false\n${CHECK}\nbegin()\nend`), '13:10', 'if'],
  ['if modifier', rb(`x = 0 if b\n${CHECK}`), '13:10', 'if'],
  ['unless modifier', rb(`x = 0 unless b\n${CHECK}`), '13:10', 'unless'],
  ['modifier after a call', rb(`self.begin() if b\n${CHECK}`), '13:17', 'if'],
  ['modifier after a block', rb(`if b\n  ${CHECK}\nend if false`), '15:8', 'if'],
  ['modifier in a branch', rb(`if b\n  x = 0 if false\n  ${CHECK}\nend`), '14:12', 'if'],
  ['modifier in the constructor', rb(CHECK).replace('@pub_key_hash = pub_key_hash', '@pub_key_hash = pub_key_hash if true'), '8:33', 'if'],
  ['modifier in the last line of a helper', rb(CHECK).replace('    assert true', '    1 if false'), '18:6', 'if'],
  ['two statements', rb(`x = 0 ${CHECK}`), '13:10', 'assert'],
  ['a while loop', rb(`while b\n  ${CHECK}\nend`), '13:4', 'while'],
  ['a begin block', rb(`begin\n  ${CHECK}\nend`), '13:4', 'begin'],
  ['a call to a helper named after a keyword', rb(`${CHECK}\nredo()`, 'redo'), '14:4', 'redo'],
];

const SPREAD = rb(`if b\n  ${CHECK}\nelse\n  ${CHECK}\nend`);
const SAME: Array<[string, string]> = [
  ['a block closer on the line of an assert', rb(`if b\n  ${CHECK} else ${CHECK} end`)],
  ['a comment after a statement', rb(`if b # one\n  ${CHECK} # two\nelse # three\n  ${CHECK}\nend # four`)],
];

const everyTier = (f: (t: Tier) => string): Record<string, string> =>
  Object.fromEntries(TIERS.flatMap((t) => [[`${t.id} fold on`, f(t)], [`${t.id} fold off`, f(foldOff(t))]]));

describe('F-0217: a statement ends at its line break (.runar.rb)', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const [name, text, at, tok] of BAD) {
    it(`refused: ${name}`, () => {
      const path = write(text);
      const want = `T.runar.rb:${at}: Unsupported statement starting with '${tok}'`;
      const got = everyTier((t) => {
        const r = judge(t, path);
        if (r.verdict !== 'rejected') return `ACCEPTED: ${compileHex(t, path)}`;
        return r.diag.includes(want) ? 'refused' : r.diag.slice(-240);
      });
      expect(got).toEqual(everyTier(() => 'refused'));
    }, 900_000);
  }

  for (const [name, text] of SAME) {
    it(`compiles as before: ${name}`, () => {
      const path = write(text);
      const spread = write(SPREAD);
      const got = everyTier((t) => compileHex(t, path));
      expect(got).toEqual(everyTier((t) => compileHex(t, spread)));
      expect(new Set(TIERS.map((t) => got[`${t.id} fold off`])).size).toBe(1);
    }, 900_000);
  }
});
