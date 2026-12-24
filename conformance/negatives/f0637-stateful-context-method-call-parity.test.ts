import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0637 (CL-BUG-408) — on the `.runar.zig` surface, `ctx.<method>()` on a
 * StatefulContext handle, other than its output intrinsics and
 * getStateScript, is refused by every tier with "unknown function
 * 'ctx.<method>'".
 *
 * The defect was Zig-only: typecheck.zig typed `ctx.bump()` as a call to the
 * contract method `bump`, which lowering cannot handle. Measured at HEAD
 * e97a9684b (stale local Zig binary): both probes below fail in Zig with
 * "stack lowering error: SilentOpZeroRefused / error: StackLowerFailed"
 * (RecCtx2 with no recursion diagnostic either); ts, go, rust, python, ruby
 * and java print "unknown function 'ctx.bump'" (ts capitalises "Unknown";
 * the peers also print "Undefined variable 'ctx'", which Zig does not).
 *
 * What this proves: every tier refuses both probes with a diagnostic naming
 * `ctx.bump` (compared case-insensitively), fold ON and fold OFF; the control
 * (`self.bump()` plus `ctx.addOutput(...)`) compiles to one hex in all seven
 * tiers.
 * What it does NOT prove: the "Undefined variable 'ctx'" companion
 * diagnostic; other surfaces (StatefulContext is a `.runar.zig` spelling).
 *
 * Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
 * rebuilt from this source (CI pins Zig 0.16.0).
 */

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

const RULE = "unknown function 'ctx.bump'";

const contract = (name: string, bump: string, go: string) => `const runar = @import("runar");

pub const ${name} = struct {
    pub const Contract = runar.StatefulSmartContract;

    count: i64 = 0,

    pub fn init(count: i64) ${name} {
        return .{ .count = count };
    }

${bump}

${go}
};
`;

const PLAIN_BUMP = `    fn bump(self: *CtxCall) void {
        self.count = self.count + 1;
    }`;

const BAD: { name: string; file: string; text: string }[] = [
  {
    name: 'audit probe CtxCall: ctx.bump() in a public method',
    file: 'CtxCall.runar.zig',
    text: contract('CtxCall', PLAIN_BUMP, `    pub fn go(self: *CtxCall, ctx: runar.StatefulContext, n: i64) void {
        _ = n;
        ctx.bump();
        self.count = self.count + 1;
    }`),
  },
  {
    name: 'audit probe RecCtx2: ctx.bump() inside bump itself',
    file: 'RecCtx2.runar.zig',
    text: contract('RecCtx2', `    fn bump(self: *RecCtx2, ctx: runar.StatefulContext) void {
        ctx.bump();
        self.count = self.count + 1;
    }`, `    pub fn go(self: *RecCtx2, ctx: runar.StatefulContext) void {
        self.bump(ctx);
    }`),
  },
];

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0637-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});
function write(file: string, text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, file);
  writeFileSync(path, text);
  return path;
}

describe('F-0637: ctx.<contract method>() on a StatefulContext handle is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.file, c.text);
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
              ? r.diag.toLowerCase().includes(RULE)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  it('control compiles to one hex in all seven tiers: self.bump() and ctx.addOutput(...)', () => {
    const path = write(
      'CtxCall.runar.zig',
      contract('CtxCall', PLAIN_BUMP, `    pub fn go(self: *CtxCall, ctx: runar.StatefulContext, n: i64) void {
        self.bump();
        ctx.addOutput(n, .{self.count});
    }`),
    );
    for (const off of [false, true]) {
      const got: Record<string, string> = {};
      let want = '';
      for (const tier of TIERS) {
        const t = off ? foldOff(tier) : tier;
        const hex = compileHex(t, path);
        if (want === '') want = hex;
        got[tier.id] = hex === want ? 'same' : `differs: ${hex}`;
      }
      expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
      expect(want.length, `fold ${off ? 'off' : 'on'}`).toBeGreaterThan(0);
    }
  }, 900_000);
});
