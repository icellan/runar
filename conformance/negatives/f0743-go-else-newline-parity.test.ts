import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0743 (CX-BUG-042) — in `.runar.go`, an `else` that starts on a later
// line than the closing `}` of its `if` block is refused in every tier.
//
// The defect. Go inserts a semicolon after a `}` that ends a line, so
// `}\n else {` is an if statement followed by a stray `else`; the Go
// toolchain (and the Go tier, through go/parser) says "expected statement,
// found 'else'". The TS, Rust, Python, Zig, Ruby and Java tiers attached the
// `else` to the preceding `if` and compiled the conditional
// (767855a0637c8c7677677c8b7677687c75009c). Those six now refuse it at the
// `else` with "'else' must directly follow the closing '}' of the if block
// on the same line in .runar.go source (Go ends the if statement at a line
// break or ';')".
//
// Round 2 (review): `}; else {` on ONE line. An explicit `;` ends the if
// statement as a line break does (gofmt: "expected statement, found
// 'else'"). The Python and Java tiers skipped explicit `;` tokens together
// with the inserted ones and compiled it (7600a063009c67008b9c68); they now
// skip only the semicolons their lexers inserted, and refuse it with the
// shared sentence. TS, Rust, Zig and Ruby already refused it in their own
// words (their block parser does not skip the `;`), so that row compares the
// verdict only. A `}` and `else` separated by a multi-line block comment is
// refused too (gofmt agrees), unpinned.
//
// What this proves, per tier, fold ON and fold OFF: `else {` and `else if`
// on the next line, and `else` after a trailing line comment, are refused by
// a diagnostic (not a crash); the six non-Go tiers give the shared sentence;
// `} else {` on one line compiles to one hex in all seven (control).
// Round 3 (review): `}; else if` is refused at parse in Ruby (and in Zig, by
// reading) too: a statement that starts with `else` is now an error with the
// shared sentence there. Before, Ruby refused it only in the type checker as
// "Undefined variable 'else'", and compiled it when a parameter was named
// `else` (Ruby, Python and Java accept that parameter name).
//
// What it does NOT prove: a shared sentence on the `;` rows.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0; the host Zig cannot build
// the repo).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const CRASH_RE = /panic:|Traceback \(most recent call last\)|Exception in thread|thread '.*' panicked|SIGABRT/;
const MSG =
  "'else' must directly follow the closing '}' of the if block on the same line in .runar.go source " +
  "(Go ends the if statement at a line break or ';')";

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0743-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'A.runar.go');
  writeFileSync(path, text);
  return path;
}

const ELSE_BLOCK = 'else {\n\t\ty = x + 1\n\t}';
const ELSE_IF = 'else if x > 2 {\n\t\ty = x + 1\n\t}';

const src = (between: string, tail: string) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}

func (c *A) Unlock(x runar.Bigint) {
\ty := x
\tif x > 5 {
\t\ty = x - 1
\t}${between}${tail}
\trunar.Assert(y == c.K)
}
`;

const BAD = [
  { name: 'else { on the next line', text: src('\n\t', ELSE_BLOCK), shared: true },
  { name: 'else if on the next line', text: src('\n\t', ELSE_IF), shared: true },
  { name: 'else after a trailing line comment', text: src(' // done\n\t', ELSE_BLOCK), shared: true },
  { name: '}; else { on one line (round 2)', text: src('; ', ELSE_BLOCK), shared: false },
  // Round 3 (review): Ruby read `else` here as an identifier statement and the
  // if as a separate statement; refused only by its type checker, and with a
  // parameter named `else` it compiled (78527955a063...).
  { name: '}; else if (round 3)', text: src('; ', ELSE_IF), shared: false },
  {
    name: '}; else if with a parameter named else (round 3)',
    text: src('; ', ELSE_IF).replace('Unlock(x runar.Bigint)', 'Unlock(x runar.Bigint, else runar.Bigint)'),
    shared: false,
  },
];

describe('F-0743: a .runar.go else on a later line is refused in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  it('control: } else { on one line compiles to one hex across tiers', () => {
    const path = write(src(' ', ELSE_BLOCK));
    for (const off of [false, true]) {
      const hexes = TIERS.map((tier) => compileHex(off ? foldOff(tier) : tier, path));
      expect(new Set(hexes).size, `fold ${off ? 'off' : 'on'}: ${hexes.join(' ')}`).toBe(1);
    }
  }, 900_000);

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.text);
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          // The Go tier refuses through go/parser in its own words.
          expected[key] = tier.id === 'go' || !c.shared ? 'rejected' : 'rejected, shared sentence';
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          got[key] =
            r.verdict !== 'rejected'
              ? `ACCEPTED: ${compileHex(t, path)}`
              : CRASH_RE.test(r.diag)
                ? `CRASHED: ${r.diag.slice(0, 200)}`
                : tier.id === 'go' || !c.shared
                  ? 'rejected'
                  : r.diag.includes(MSG)
                    ? 'rejected, shared sentence'
                    : `other: ${r.diag.slice(0, 200)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }
});
