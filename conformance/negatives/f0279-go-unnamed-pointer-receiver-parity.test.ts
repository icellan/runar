import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0279 (CX-BUG-054) — in `.runar.go`, an unnamed pointer receiver binds no
// name.
//
// The defect. The Rust tier defaulted the receiver name to `c` before it read
// the optional `*`, so in `func (*P) Unlock(a runar.Bigint)` the selector
// `c.K` (`c` is undefined in Go) compiled as a read of the contract property
// K (76009c6375009c67519d007c9c68 in the probe below). The Zig tier carried
// the receiver name over from the previous func for the same shape (reset at
// every func since F-0272). The unnamed VALUE receiver was already handled
// in every tier (N-018). The shadowing half of the item is closed by F-0272.
//
// The rule: an unnamed receiver, value or pointer, binds no name, so no
// selector in its method is a property read. The Go, Rust and Zig tiers
// compile methods with an unnamed pointer receiver; TS, Python, Ruby and Java
// refuse `(*P)` at parse time. That split (valid Go refused by four tiers) is
// NOT resolved here and is not encoded as expected behaviour: the refusal row
// below compares the verdict only, and no control uses `(*P)`.
//
// What this proves, per tier, fold ON and fold OFF: `c.K` under an unnamed
// pointer receiver is refused by all seven tiers, and the same method with a
// named receiver compiles to one hex across all seven (vacuity guard).
// What it does NOT prove: that the four refusing tiers accept valid
// unnamed-pointer-receiver methods (they do not).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0279-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'P.runar.go');
  writeFileSync(path, text);
  return path;
}

const go = (recv: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type P struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}

func (c *P) Check(a runar.Bigint) {
\trunar.Assert(a == c.K)
}

func (${recv}) Unlock(a runar.Bigint) {
\trunar.Assert(c.K == a)
}
`;

const BAD: Array<{ name: string; text: string }> = [
  { name: 'c.K under an unnamed pointer receiver', text: go('*P') },
  { name: 'c.K under an unnamed value receiver', text: go('P') },
];

const SAME: Array<{ name: string; text: string; control: string }> = [
  { name: 'c.K under a named pointer receiver', text: go('c *P'), control: go('c *P') },
];

describe('F-0279: an unnamed .runar.go receiver binds no name', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.text);
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          got[key] =
            r.verdict === 'rejected'
              ? 'rejected'
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  for (const c of SAME) {
    it(`compiles to one hex across tiers: ${c.name}`, () => {
      const path = write(c.text);
      const control = write(c.control);
      for (const off of [false, true]) {
        const got: Record<string, string> = {};
        let want = '';
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          const ref = compileHex(t, control);
          if (want === '') want = ref;
          got[tier.id] =
            r.verdict === 'accepted'
              ? compileHex(t, path) === want
                ? 'same'
                : `differs: ${compileHex(t, path)}`
              : `refused: ${r.diag.slice(-200)}`;
        }
        expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
      }
    }, 900_000);
  }
});
