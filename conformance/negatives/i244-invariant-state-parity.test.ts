import { afterAll, describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ALL_TIER_IDS, BrokenTier, type Tier, buildSourceTiers } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * #244 — `stateFields[].invariant`: `true` on a state field that every
 * continuation the contract builds carries over unchanged, absent otherwise.
 *
 * A client treats such a field as a fixed term of the instance, so a wrong
 * `true` is the dangerous answer. Most shapes below are ways a field CAN
 * change that a careless analysis would miss.
 *
 * Proves: each tier's source-compiled artifact flags exactly the expected
 * fields, with constant folding on and off.
 * Does not prove: anything about a raw output or about what is created after a
 * method that ends the contract. The flag does not cover those (see the field's
 * doc comment in packages/runar-ir-schema/src/artifact.ts).
 */
const SHAPES: Array<{ name: string; invariant: string[]; source: string }> = [
  {
    // Continuation built by the compiler from property writes.
    name: 'Writes',
    invariant: ['keep'],
    source: `
class Writes extends StatefulSmartContract {
  keep: bigint; branch: bigint; helper: bigint; nested: bigint; looped: bigint;
  constructor(keep: bigint, branch: bigint, helper: bigint, nested: bigint, looped: bigint) {
    super(keep, branch, helper, nested, looped);
    this.keep = keep; this.branch = branch; this.helper = helper; this.nested = nested; this.looped = looped;
  }
  private inner(d: bigint): void { this.nested = this.nested + d; }
  private bump(d: bigint): void { this.helper = this.helper + d; this.inner(d); }
  public one(c: boolean, x: bigint) { if (c) { this.branch = x; } assert(x > this.keep); }
  public two(x: bigint) { assert(x > 0n); this.bump(x); }
  public three(x: bigint) { for (let i = 0n; i < 2n; i++) { this.looped = this.looped + x; } assert(x > 0n); }
}`,
  },
  {
    // Outputs the method builds itself: the value at the field's position counts.
    name: 'Outputs',
    invariant: ['owner', 'aliased', 'inHelper'],
    source: `
class Outputs extends StatefulSmartContract {
  owner: bigint; aliased: bigint; inHelper: bigint; arg: bigint; rebound: bigint; swapA: bigint; swapB: bigint; sum: bigint;
  constructor(owner: bigint, aliased: bigint, inHelper: bigint, arg: bigint, rebound: bigint, swapA: bigint, swapB: bigint, sum: bigint) {
    super(owner, aliased, inHelper, arg, rebound, swapA, swapB, sum);
    this.owner = owner; this.aliased = aliased; this.inHelper = inHelper; this.arg = arg;
    this.rebound = rebound; this.swapA = swapA; this.swapB = swapB; this.sum = sum;
  }
  private send(s: bigint, v: bigint): void {
    this.addOutput(s, this.owner, this.aliased, this.inHelper, v, this.rebound, this.swapA, this.swapB, this.sum);
  }
  public same(s: bigint) {
    const a = this.aliased;
    this.addOutput(s, this.owner, a, this.inHelper, this.arg, this.rebound, this.swapA, this.swapB, this.sum);
  }
  public viaHelper(s: bigint, x: bigint) { this.send(s, x); }
  public rebind(s: bigint, c: boolean, x: bigint) {
    let v = this.rebound;
    if (c) { v = x; }
    this.addOutput(s, this.owner, this.aliased, this.inHelper, this.arg, v, this.swapA, this.swapB, this.sum);
  }
  public swap(s: bigint) {
    this.addOutput(s, this.owner, this.aliased, this.inHelper, this.arg, this.rebound, this.swapB, this.swapA, this.sum + 1n);
  }
}`,
  },
  {
    // A parameter overwritten with the field on one path only.
    name: 'ParamRebound',
    invariant: ['keep'],
    source: `
class ParamRebound extends StatefulSmartContract {
  keep: bigint; n: bigint;
  constructor(keep: bigint, n: bigint) { super(keep, n); this.keep = keep; this.n = n; }
  public m(s: bigint, c: boolean, x: bigint) {
    if (c) { x = this.n; }
    this.addOutput(s, this.keep, x);
  }
}`,
  },
  {
    // One output of several changes the field; one of several methods too.
    name: 'OneOfMany',
    invariant: ['keep'],
    source: `
class OneOfMany extends StatefulSmartContract {
  keep: bigint; second: bigint; inArm: bigint;
  constructor(keep: bigint, second: bigint, inArm: bigint) { super(keep, second, inArm); this.keep = keep; this.second = second; this.inArm = inArm; }
  public split(s: bigint, x: bigint) {
    this.addOutput(s, this.keep, this.second, this.inArm);
    this.addOutput(s, this.keep, x, this.inArm);
  }
  public arm(s: bigint, c: boolean, x: bigint) {
    if (c) { this.addOutput(s, this.keep, this.second, this.inArm); } else { this.addOutput(s, this.keep, this.second, x); }
  }
}`,
  },
  {
    // A FixedArray is invariant only if every element is.
    name: 'Arrays',
    invariant: ['fixed'],
    source: `
class Arrays extends StatefulSmartContract {
  fixed: FixedArray<bigint, 2> = [1n, 2n];
  partly: FixedArray<bigint, 2> = [3n, 4n];
  byIndex: FixedArray<bigint, 2> = [5n, 6n];
  constructor() { super(); }
  public one(x: bigint) { assert(x > this.fixed[0]); this.partly[1] = x; }
  public two(i: bigint, x: bigint) { assert(x > 0n); this.byIndex[i] = x; }
}`,
  },
  {
    // No method continues the contract.
    name: 'EndsOnly',
    invariant: ['a', 'b'],
    source: `
class EndsOnly extends StatefulSmartContract {
  a: bigint; b: bigint;
  constructor(a: bigint, b: bigint) { super(a, b); this.a = a; this.b = b; }
  public close(x: bigint) { assert(x === this.a + this.b); }
}`,
  },
  {
    // A raw output does not remove the flag. A writer nobody calls does not either.
    name: 'RawAndUncalled',
    invariant: ['keep'],
    source: `
class RawAndUncalled extends StatefulSmartContract {
  keep: bigint; n: bigint;
  constructor(keep: bigint, n: bigint) { super(keep, n); this.keep = keep; this.n = n; }
  private unused(x: bigint): void { this.keep = x; }
  public m(s: bigint, x: bigint, b: ByteString) {
    this.addOutput(s, this.keep, x);
    this.addRawOutput(s, b);
  }
}`,
  },
];

const OUT = mkdtempSync(join(tmpdir(), 'i244-invariant-'));
afterAll(() => rmSync(OUT, { recursive: true, force: true }));
const IMPORTS =
  "import { StatefulSmartContract, assert } from 'runar-lang';\nimport type { ByteString, FixedArray } from 'runar-lang';\n";

function stateFields(tier: Tier, src: string, extra: string[]): Array<Record<string, unknown>> {
  if (tier.cmd === null) throw new BrokenTier(`${tier.id}: no toolchain`);
  const dir = mkdtempSync(join(OUT, `${tier.id}-`));
  const args =
    tier.id === 'ts' ? [src, '-o', dir]
    : tier.id === 'zig' ? ['compile', src]
    : tier.id === 'java' ? ['--source', src, '--emit-artifact', join(dir, 'a.json')]
    : ['--source', src];
  const res = spawnSync(tier.cmd, [...tier.prefix, ...args, ...extra], {
    cwd: tier.cwd, encoding: 'utf-8', timeout: tier.timeoutMs, maxBuffer: 64 * 1024 * 1024,
  });
  if (res.error || res.status !== 0) {
    throw new BrokenTier(`${tier.id} exited ${res.status}: ${res.error?.message ?? ''}${`${res.stderr}\n${res.stdout}`.slice(0, 600)}`);
  }
  const file = readdirSync(dir).find((f) => f.endsWith('.json'));
  const artifact = JSON.parse(file ? readFileSync(join(dir, file), 'utf8') : res.stdout);
  return artifact.stateFields;
}

const TIERS = buildSourceTiers();
const available = TIERS.filter((t) => t.cmd !== null);

describe('#244: stateFields[].invariant, seven tiers', () => {
  it('every tier is built (strict in CI, ">=2" locally)', () => {
    expect(TIERS.map((t) => t.id).sort()).toEqual([...ALL_TIER_IDS].sort());
    const missing = TIERS.filter((t) => t.cmd === null).map((t) => t.id);
    if (isCiEnv(process.env)) expect(missing).toEqual([]);
    expect(available.length).toBeGreaterThanOrEqual(2);
  });

  for (const shape of SHAPES) {
    const src = join(OUT, `${shape.name}.runar.ts`);
    writeFileSync(src, IMPORTS + shape.source);
    for (const tier of available) {
      it(`${tier.id}: ${shape.name}`, () => {
        for (const extra of [[], ['--disable-constant-folding']]) {
          const fields = stateFields(tier, src, extra);
          expect(fields.filter((f) => f.invariant === true).map((f) => f.name)).toEqual(shape.invariant);
          // Absent, never `false`: a reader must not need to tell "may change"
          // from "compiled before the flag existed".
          for (const f of fields) expect(['undefined', 'true']).toContain(String(f.invariant));
        }
      }, 120_000);
    }
  }
});
