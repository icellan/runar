import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0256 (CL-BUG-145) — in a `.runar.go` file, package-scope text that belongs
// to no declaration is refused in every tier, never skipped.
//
// Measured before the fix: TS, Python, Zig, Ruby and Java compiled the
// stray-brace source below to `00a077` (`x > 0`, no OP_CHECKSIG), because the
// top-level loop advanced over every token it did not recognise. The first
// Rust fix refused that source but let an unfinished `const` / `var` / `type`
// run over the next method: `const A = 1 +` before `Unlock` compiled to
// `00a0`, the script of `Other` alone.
//
// The rule: a `const`, `var` or non-contract `type` declaration is ignored as
// a whole, up to a `;` or a line break where Go inserts one. A declaration
// keyword outside brackets, or `func Name` / `func (...) Name(` anywhere in
// it, means that it is unfinished, and is refused.
//
// What this proves, per tier, fold ON and fold OFF: every BAD source is
// refused by a diagnostic, and every ignored declaration in IGNORED leaves the
// control's script unchanged, with one hex across the seven tiers.
// What it does NOT prove: shared wording (verdict only), or that extra text on
// the same line inside an ignored declaration is refused.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const CRASH_RE = /panic:|Traceback \(most recent call last\)|Exception in thread|thread '.*' panicked|SIGABRT/;

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0256-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'SB.runar.go');
  writeFileSync(path, text);
  return path;
}

const HEAD = `package contract

import runar "github.com/icellan/runar/packages/runar-go"

`;
const STRUCT = `type SB struct {
	runar.SmartContract
	PubKey runar.PubKey \`runar:"readonly"\`
}

`;
const UNLOCK = `func (c *SB) Unlock(sig runar.Sig, x runar.Bigint) {
	runar.Assert(x > 0)
	runar.Assert(runar.CheckSig(sig, c.PubKey))
}
`;
const OTHER = `
func (c *SB) Other(y runar.Bigint) {
	runar.Assert(y > 0)
}
`;
const FILE = HEAD + STRUCT;
const CONTROL = FILE + UNLOCK + OTHER;

const BAD: [string, string][] = [
  ['a stray `}` before the signature check', FILE + UNLOCK.replace('(x > 0)\n', '(x > 0)\n\t}\n') + OTHER],
  ['an extra `}` after the last method', `${CONTROL}}\n`],
  ['a statement at package scope', `${FILE}const A = 1\nrunar.Assert(A > 0)\n${UNLOCK}${OTHER}`],
  ['text after the import', `${HEAD}}\n${STRUCT}${UNLOCK}${OTHER}`],
  ['an unclosed bracket', `${FILE}var a = (1\n${UNLOCK}${OTHER}`],
  ['an unfinished const at the end of the file', `${CONTROL}const A = 1 +\n`],
  // An unfinished declaration must not take the next method with it.
  ['const A = 1 +', `${FILE}const A = 1 +\n${UNLOCK}${OTHER}`],
  ['var a, b = 1,', `${FILE}var a, b = 1,\n${UNLOCK}${OTHER}`],
  ['var a =', `${FILE}var a =\n${UNLOCK}${OTHER}`],
  ['const A = 1 func ... on one line', `${FILE}const A = 1 ${UNLOCK}${OTHER}`],
  ['const A = 1 ++', `${FILE}const A = 1 ++\n${UNLOCK}${OTHER}`],
  ['const A = "s" .', `${FILE}const A = "s" .\n${UNLOCK}${OTHER}`],
  ['type X = int +', `${FILE}${OTHER}type X = int +\n${UNLOCK}`],
  ['var a = 1 +, before Other', `${FILE}var a = 1 +\n${OTHER}${UNLOCK}`],
  ['an unclosed helper struct', `${FILE}type H struct {\n\tN runar.Bigint\n${UNLOCK}${OTHER}`],
  ['const A = 1 + before the contract struct', `${HEAD}const A = 1 +\n${STRUCT}${UNLOCK}${OTHER}`],
];

const IGNORED = [
  'const Limit = 5',
  'const Limit = 5;',
  'const (\n\tA = 1\n\tB = (2 + 3)\n)',
  'const Sum = 1 +\n\t2',
  'var a, b runar.Bigint = 1, 2',
  'var (\n\ta = 1\n)',
  'var f = func(n int) int {\n\treturn n\n}',
  'type Alias = runar.Bigint',
  'type Fn func(a int) int',
  'type Doc interface {\n\tName() string\n}',
  'type Helper struct {\n\tN runar.Bigint\n}',
  'type (\n\tP int\n\tQ int\n)',
];

describe('F-0256: package-scope text in .runar.go is refused, never skipped', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const [name, text] of BAD) {
    it(`refused: ${name}`, () => {
      const path = write(text);
      const wrong: string[] = [];
      for (const base of TIERS) {
        for (const [mode, tier] of [['fold ON', base], ['fold OFF', foldOff(base)]] as const) {
          const v = judge(tier, path);
          if (v.verdict !== 'rejected' || CRASH_RE.test(v.diag)) {
            wrong.push(`${base.id} ${mode}: ${v.verdict}: ${v.diag}`);
          }
        }
      }
      expect(wrong, wrong.join('\n')).toEqual([]);
    }, 900_000);
  }

  for (const extra of ['', ...IGNORED]) {
    it(`one hex in every tier with ${JSON.stringify(extra)}`, () => {
      const sources = extra === '' ? [CONTROL] : [`${FILE}${extra}\n${UNLOCK}${OTHER}`, `${CONTROL}\n${extra}\n`];
      const got: string[] = [];
      for (const path of sources.map(write)) {
        for (const base of TIERS) {
          for (const tier of [base, foldOff(base)]) got.push(`${base.id} ${compileHex(tier, path)}`);
        }
      }
      expect([...new Set(got.map((g) => g.split(' ').slice(1).join(' ')))], got.join('\n')).toHaveLength(1);
      expect(got[0]).toContain('ac'); // the signature check is there
    }, 900_000);
  }
});
