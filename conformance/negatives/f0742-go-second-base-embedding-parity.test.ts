import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0742 (CX-BUG-041) — a `.runar.go` struct that embeds a second Rúnar base
// is refused, at that embedding, by every tier with one sentence.
//
// The defect. Each tier picked a parent for a struct embedding two bases,
// and they disagreed. For `runar.StatefulSmartContract` then
// `runar.SmartContract` (then `K runar.Bigint readonly`) the TS and Ruby
// tiers built a STATEFUL contract (9295ea...) and the other five a stateless
// one (dc2b14...): one source, two different spending conditions. Native Go
// accepts two different embedded types (it rejects only the same type twice),
// so it settles nothing. All seven tiers now refuse any second recognized
// base embedding, the same base twice included, with "a second Rúnar base
// embedding 'runar.<second>' (after 'runar.<first>'); a contract struct
// embeds exactly one of runar.SmartContract, runar.StatefulSmartContract or
// runar.UnsafeSmartContract". No tracked source embeds two bases.
//
// What this proves, per tier, fold ON and fold OFF: every two-base order is
// refused with the shared sentence (not a crash); each single base compiles
// to one hex across the seven tiers (controls).
// What it does NOT prove: anything about a pointer embedding
// (`*runar.SmartContract`) or a named base field; those are F-0273, held for
// a user decision, and this change leaves them alone.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0; the host Zig cannot build
// the repo).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();
const CRASH_RE = /panic:|Traceback \(most recent call last\)|Exception in thread|thread '.*' panicked|SIGABRT/;
const msg = (first: string, second: string) =>
  `a second Rúnar base embedding 'runar.${second}' (after 'runar.${first}'); ` +
  'a contract struct embeds exactly one of runar.SmartContract, runar.StatefulSmartContract or runar.UnsafeSmartContract';

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0742-'));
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

const src = (bases: string[]) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type A struct {
${bases.map((b) => `\trunar.${b}\n`).join('')}\tK runar.Bigint \`runar:"readonly"\`
}

func (c *A) Unlock(x runar.Bigint) {
\trunar.Assert(x == c.K)
}
`;

const PAIRS: Array<[string, string]> = [
  ['SmartContract', 'StatefulSmartContract'],
  ['StatefulSmartContract', 'SmartContract'],
  ['SmartContract', 'UnsafeSmartContract'],
  ['UnsafeSmartContract', 'StatefulSmartContract'],
  ['SmartContract', 'SmartContract'],
];

describe('F-0742: a second Rúnar base embedding is refused in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const base of ['SmartContract', 'StatefulSmartContract']) {
    it(`control: runar.${base} alone compiles to one hex across tiers`, () => {
      const path = write(src([base]));
      for (const off of [false, true]) {
        const hexes = TIERS.map((tier) => compileHex(off ? foldOff(tier) : tier, path));
        expect(new Set(hexes).size, `fold ${off ? 'off' : 'on'}: ${hexes.join(' ')}`).toBe(1);
      }
    }, 900_000);
  }

  for (const [a, b] of PAIRS) {
    it(`refused: runar.${a} then runar.${b}`, () => {
      const path = write(src([a, b]));
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected, shared sentence';
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          got[key] =
            r.verdict !== 'rejected'
              ? `ACCEPTED: ${compileHex(t, path)}`
              : CRASH_RE.test(r.diag)
                ? `CRASHED: ${r.diag.slice(0, 200)}`
                : r.diag.includes(msg(a, b))
                  ? 'rejected, shared sentence'
                  : `other: ${r.diag.slice(0, 200)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }
});
