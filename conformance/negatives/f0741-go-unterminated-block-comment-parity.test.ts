import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0741 (CX-BUG-040) — a `.runar.go` block comment still open at end of
// file is refused in every tier.
//
// The defect. Go refuses an unclosed `/*` ("comment not terminated"). The
// Go tier (go/scanner) and the Rust tier already refused it; the TS, Python,
// Zig, Ruby and Java tiers' Go lexers stopped the comment scan at EOF with no
// diagnostic, so a complete contract followed by an unclosed `/*` compiled to
// the control's script (009c). Those five now report "unterminated block
// comment" at the opening `/*` (the F-0183 sentence; Go block comments do
// not nest, so only the unterminated half of F-0183 applies here).
//
// What this proves, per tier, fold ON and fold OFF: both unclosed shapes are
// refused with a diagnostic (not a crash), and the same contract with the
// comment closed, or written `/* a /* b */` (no nesting in Go), compiles to
// the control's hex in all seven.
// What it does NOT prove: a shared sentence (the Go tier keeps go/scanner's
// wording), or the comment scanners of the other eight formats.
//
// Locally the Zig row fails until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0; the host Zig cannot build
// the repo).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const CRASH_RE = /panic:|Traceback \(most recent call last\)|Exception in thread|thread '.*' panicked|SIGABRT/;

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0741-'));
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

const BASE = `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
\trunar.SmartContract
\tK runar.Bigint \`runar:"readonly"\`
}

func (c *A) Unlock(x runar.Bigint) {
\trunar.Assert(x == c.K)
}
`;

const BAD: Array<{ name: string; text: string }> = [
  { name: 'unclosed comment on its own line', text: `${BASE}\n/* never closed\n` },
  { name: 'bare /* as the last two bytes', text: `${BASE}/*` },
];

const SAME: Array<{ name: string; text: string }> = [
  { name: 'closed comment', text: `${BASE}\n/* closed */\n` },
  { name: 'non-nesting /* a /* b */', text: `${BASE}\n/* a /* b */\n` },
];

describe('F-0741: an unclosed .runar.go block comment is refused in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of SAME) {
    it(`compiles to the control hex in every tier: ${c.name}`, () => {
      const path = write(c.text);
      const control = write(BASE);
      for (const off of [false, true]) {
        const got: Record<string, string> = {};
        let want = '';
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          const ref = compileHex(t, control);
          if (want === '') want = ref;
          const r = judge(t, path);
          got[tier.id] =
            r.verdict === 'accepted'
              ? compileHex(t, path) === want && ref === want
                ? 'same'
                : `differs: ${compileHex(t, path)}`
              : `refused: ${r.diag.slice(-200)}`;
        }
        expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
      }
    }, 900_000);
  }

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
              ? CRASH_RE.test(r.diag)
                ? `CRASHED: ${r.diag.slice(0, 200)}`
                : 'rejected'
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }
});
