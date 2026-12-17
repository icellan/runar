import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0274 (CX-BUG-045) — in `.runar.go`, a declared name is never read as a
// boolean literal.
//
// The defect. The Go tier recognised `true` / `false` AFTER camelCase
// conversion, so a helper parameter `True` was read as the constant:
//
//     func pick(True runar.Bool) runar.Bool { return True }
//
// returned `true` (`runar.Assert(pick(b))` compiled to a script that passes
// for any b: 767600877c51879b6951697c009c77 in the Go tier, against
// 767600877c51879b6969009c in the other six), and `False := b` produced a
// declaration with an empty name whose later reads were the literal false.
// Separately, `true` and `false` are predeclared constants in Go, not
// keywords, so `func pick(true runar.Bool) runar.Bool { return true }` is
// legal Go; the Go, Python, Zig, Ruby and Java tiers accepted it and read the
// returned `true` as the literal (same always-true script). TS and Rust
// refused it only with incidental parse errors.
//
// The rule, the same in all seven tiers. Only the source spellings `true` /
// `false` are boolean literals; `True`, `False` are ordinary names. A
// parameter, `var`, `const`, `:=` or `for`-initializer binding spelled `true`
// or `false` is refused at the binding with "'<name>' shadows the predeclared
// constant '<name>'; shadowing true or false is not supported in .runar.go
// source, rename it".
//
// What this proves, per tier, fold ON and fold OFF:
//   - each binding form spelled `true` / `false` is refused with the shared
//     sentence, so no tier emits an always-true (or always-false) script for
//     a read of such a binding;
//   - a parameter `True` and a local `False` compile to the hex of the same
//     contract with the name renamed, one value across all seven tiers.
// What it does NOT prove:
//   - other predeclared identifiers (`nil`, `iota`, built-in type names);
//   - spend behaviour of the accepted shapes beyond byte equality with their
//     renamed control.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const MSG = (name: string) =>
  `'${name}' shadows the predeclared constant '${name}'; ` +
  'shadowing true or false is not supported in .runar.go source, rename it';

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0274-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'B.runar.go');
  writeFileSync(path, text);
  return path;
}

const go = (helper: string, body: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type B struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}
${helper}
func (c *B) Unlock(a runar.Bigint, b runar.Bool) {
${body}
\trunar.Assert(a == c.K)
}
`;

const BAD: Array<{ name: string; text: string; bound: string }> = [
  { name: 'parameter true, returned', text: go('\nfunc pick(true runar.Bool) runar.Bool {\n\treturn true\n}\n', '\trunar.Assert(pick(b))'), bound: 'true' },
  { name: 'false := b', text: go('', '\tfalse := b\n\trunar.Assert(false)'), bound: 'false' },
  { name: 'var true', text: go('', '\tvar true runar.Bool = b\n\trunar.Assert(true)'), bound: 'true' },
  { name: 'for initializer true', text: go('', '\tfor true := 0; true < 2; true++ {\n\t\trunar.Assert(b)\n\t}'), bound: 'true' },
];

const SAME: Array<{ name: string; text: string; control: string }> = [
  {
    name: 'helper parameter True (audit shape)',
    text: go('\nfunc pick(True runar.Bool) runar.Bool {\n\treturn True\n}\n', '\trunar.Assert(pick(b))'),
    control: go('\nfunc pick(x runar.Bool) runar.Bool {\n\treturn x\n}\n', '\trunar.Assert(pick(b))'),
  },
  {
    name: 'False := b',
    text: go('', '\tFalse := b\n\trunar.Assert(False)'),
    control: go('', '\ty := b\n\trunar.Assert(y)'),
  },
];

describe('F-0274: a .runar.go name is never read as a boolean literal', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused at the binding: ${c.name}`, () => {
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
              ? r.diag.includes(MSG(c.bound))
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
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
