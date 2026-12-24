import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0636 (CL-BUG-407) — a public method that ends with a call to a METHOD
 * named `assert` (`this.assert(...)`) does not end with the built-in
 * assert(), and every tier's validator refuses it.
 *
 * The defect was Zig-only: validate.zig's `isAssertCall` accepted any method
 * call named `assert`, so the probe passed validation and was refused only
 * in ANF lowering, with a different message and `ANFLowerFailed`. Measured
 * at HEAD e97a9684b (stale local Zig binary): Zig prints "anf lowering error:
 * IR validation: public method 'unlock' must end with an assert() call (or
 * ...)"; ts, go, rust, python, ruby and java print "public method 'unlock'
 * must end with an assert() call" from their validators.
 *
 * The rule. Every tier refuses the probe, fold ON and fold OFF, and no tier
 * reaches ANF lowering ("anf lowering error" / "ANFLowerFailed" must not
 * appear). The needle is "must end with an assert()" (java appends "/
 * assertThat()"; zig names no method).
 * What this proves: the terminal-assert rule is a validation-time rule in
 * every tier for this shape; the control (the same method ending with the
 * built-in assert(this.assert(...))) compiles to `009c` in all seven tiers.
 * What it does NOT prove: other surfaces.
 *
 * Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
 * rebuilt from this source (CI pins Zig 0.16.0).
 */

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

const RULE = 'must end with an assert()';

const src = (body: string) => `import { SmartContract, assert } from 'runar-lang';

class ThisAssert extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  private assert(c: boolean): boolean { return c; }
  public unlock(a: bigint) { ${body} }
}
`;

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0636-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});
function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'ThisAssert.runar.ts');
  writeFileSync(path, text);
  return path;
}

describe('F-0636: a public method ending with this.assert(...) is refused at validation by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  it('refused: audit probe ThisAssert (this.assert(a === this.k))', () => {
    const path = write(src('this.assert(a === this.k);'));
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
            ? r.diag.includes(RULE) && !/anf lowering error|ANFLowerFailed/.test(r.diag)
              ? 'rejected'
              : `rejected with wrong diagnostic: ${r.diag.slice(-300)}`
            : `ACCEPTED: ${compileHex(t, path)}`;
      }
    }
    expect(got).toEqual(expected);
  }, 900_000);

  it('control compiles to one hex in all seven tiers: assert(this.assert(...))', () => {
    const path = write(src('assert(this.assert(a === this.k));'));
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
      expect(want, `fold ${off ? 'off' : 'on'}`).toBe('009c');
    }
  }, 900_000);
});
