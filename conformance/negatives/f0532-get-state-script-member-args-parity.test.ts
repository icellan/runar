import { describe, it, expect } from 'vitest';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, compileHex, judge, type Tier } from './tier-harness.js';

/**
 * F-0532 (CL-BUG-086): a `getStateScript(...)` call that reaches the
 * typecheckers' member-expression branch must be held to the same rules as
 * `this.getStateScript()`: no arguments, and every argument type-checked so
 * the "only Rúnar built-ins and contract methods" rule fires.
 *
 * The defect: the Rust and TS typecheckers returned ByteString from that branch
 * without looking at the arguments, and ANF lowering drops them, so
 * `self.get_state_script(bogus_fn(1), 7)` in .runar.py compiled in Rust and TS
 * while go, python, ruby, java and zig refused it. The `(this).getStateScript(...)`
 * shape the reviewer probed no longer reaches that branch (F-0039 made the TS
 * parsers unwrap the receiver); the .runar.py parser still produces it.
 *
 * What this proves: every available tier refuses the .runar.py shapes (with
 * and without an unknown function in the arguments), and the Rust and TS tiers
 * name the arity rule; the argument-free control compiles to the same bytes in
 * every tier. What it does NOT prove: that every other format's parser routes
 * to the same branch, or a shared diagnostic across all tiers (Java reports the
 * unknown function first).
 */

const TIERS: Tier[] = buildSourceTiers().filter((t) => t.cmd !== null);
const TMP = mkdtempSync(join(tmpdir(), 'f0532-'));
let n = 0;
const write = (text: string): string => {
  const d = mkdtempSync(join(TMP, `c${n++}-`));
  const p = join(d, 'GssArgs.runar.py');
  writeFileSync(p, text);
  return p;
};

const src = (call: string) => `from runar import StatefulSmartContract, Bigint, public, assert_, len_

class GssArgs(StatefulSmartContract):
    count: Bigint

    def __init__(self, count: Bigint):
        super().__init__(count)
        self.count = count

    @public
    def bump(self):
        assert_(len_(${call}) == 8)
        self.count = self.count + 1
`;

const ARITY = 'getStateScript() takes no arguments';
const REFUSED: [string, string][] = [
  ['an unknown function and a literal as arguments', src('self.get_state_script(bogus_fn(1), 7)')],
  ['a literal argument', src('self.get_state_script(7)')],
];

describe('F-0532: getStateScript(...) with arguments is refused by every tier', () => {
  it('at least two tiers are available (all seven in CI)', () => {
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
  });

  for (const [label, text] of REFUSED) {
    const p = write(text);
    it(`${label}: refused by every tier; rust and ts name the arity rule`, () => {
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, p);
        if (r.verdict !== 'rejected') got[tier.id] = 'ACCEPTED';
        else if ((tier.id === 'rust' || tier.id === 'ts') && !r.diag.includes(ARITY)) {
          got[tier.id] = `refused without the arity text: ${r.diag.trim().slice(0, 160)}`;
        } else got[tier.id] = 'refused';
      }
      expect(got).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'refused'])));
    }, 300_000);
  }

  it('control self.get_state_script(): accepted with the same bytes by every tier', () => {
    const p = write(src('self.get_state_script()'));
    const hex: Record<string, string> = {};
    for (const tier of TIERS) hex[tier.id] = compileHex(tier, p);
    const ref = hex[TIERS[0]!.id]!;
    expect(hex).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, ref])));
  }, 300_000);
});
