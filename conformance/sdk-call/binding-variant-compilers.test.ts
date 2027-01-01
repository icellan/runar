/**
 * F-0901: `abi.methods[].bindingVariant`, all seven compilers.
 *
 * Proves: a public method that reaches a checkPreimage of the `@bindingVariant
 * all` construction carries `"bindingVariant": "all"`, no other method carries
 * the field, and each compiler built on this machine writes the same ABI and
 * the same script. The SDKs read the field to choose the transaction version.
 * Every tier also writes the ABI and the script recorded in
 * `binding-variant-spend.json`, whose spends @bsv/sdk Spend accepts.
 * Does not prove: anything about a tier that is not built (CI requires all seven).
 */
import { describe, it, expect, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../../packages/runar-compiler/src/index.js';
import { validateArtifact } from '../../packages/runar-ir-schema/src/validators.js';
import { isCiEnv } from '../env.js';
import { ALL_TIER_IDS, buildSourceTiers, type Tier } from '../negatives/tier-harness.js';

const STATELESS = `
import { SmartContract, assert, checkPreimage } from 'runar-lang';
import type { SigHashPreimage } from 'runar-lang';

export class VariantStateless extends SmartContract {
  readonly limit: bigint;
  constructor(limit: bigint) { super(limit); this.limit = limit; }

  private checkIt(p: SigHashPreimage) { assert(checkPreimage(p)); }

  /** @bindingVariant all */
  public direct(preimage: SigHashPreimage) {
    assert(checkPreimage(preimage));
    assert(this.limit > 0n);
  }

  /** @bindingVariant all */
  public inBranches(preimage: SigHashPreimage, which: boolean) {
    if (which) { assert(checkPreimage(preimage)); } else { assert(checkPreimage(preimage)); }
    assert(this.limit > 0n);
  }

  /** @bindingVariant lowS */
  public low(preimage: SigHashPreimage) {
    assert(checkPreimage(preimage));
    assert(this.limit > 0n);
  }

  /**
   * The helper's check is compiled to the default construction, whatever the caller declares.
   * @bindingVariant all
   */
  public viaHelper(preimage: SigHashPreimage) {
    this.checkIt(preimage);
    assert(this.limit > 0n);
  }

  /** @bindingVariant all */
  public noCheck(x: bigint) { assert(x === this.limit); }
}
`;

const STATEFUL = `
import { StatefulSmartContract, assert } from 'runar-lang';

export class VariantStateful extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }

  /** @bindingVariant all */
  public bump() { this.count = this.count + 1n; }

  public plain() { this.count = this.count + 2n; }

  /**
   * @sighash ALL|FORKID
   * @bindingVariant all
   */
  public close(x: bigint) { assert(x === this.count); }
}
`;

const PLAIN = STATEFUL.replaceAll('@bindingVariant all', 'default').replaceAll('VariantStateful', 'VariantNone');

/**
 * The N-264 shape: 127 helpers, each called under 120 nested ifs. A walk that
 * recurses once per nested if overflows the host stack here.
 */
const DEEP = `
import { SmartContract, assert } from 'runar-lang';

export class VariantDeep extends SmartContract {
  readonly t: bigint;
  constructor(t: bigint) { super(t); this.t = t; }
${Array.from({ length: 127 }, (_, i) => `
  private m${i}(x: bigint): bigint {
    let r: bigint = x;
    ${Array.from({ length: 120 }, (_, j) => `if (x > ${j}n) {`).join(' ')} r = this.m${i + 1}(x); ${'}'.repeat(120)}
    return r;
  }`).join('')}
  private m127(x: bigint): bigint { return x; }

  public verify(a: bigint) { assert(this.m0(a) === this.t); }
}
`;

const SHAPES: { name: string; source: string; expected: Record<string, 'all' | undefined> }[] = [
  {
    name: 'VariantStateless',
    source: STATELESS,
    expected: { direct: 'all', inBranches: 'all', low: undefined, viaHelper: undefined, noCheck: undefined },
  },
  { name: 'VariantStateful', source: STATEFUL, expected: { bump: 'all', plain: undefined, close: 'all' } },
  { name: 'VariantNone', source: PLAIN, expected: { bump: undefined, plain: undefined, close: undefined } },
  { name: 'VariantDeep', source: DEEP, expected: { verify: undefined } },
];

type Method = { name: string; isPublic: boolean; bindingVariant?: string };
type Compiled = { script: string; abi: { methods: Method[] } };

const OUT = mkdtempSync(join(tmpdir(), 'binding-variant-'));
afterAll(() => rmSync(OUT, { recursive: true, force: true }));

const TIERS = buildSourceTiers().filter((t) => t.id !== 'ts');

function compileArtifact(tier: Tier, src: string): Compiled {
  const out = join(OUT, `${tier.id}.json`);
  const args = tier.id === 'zig' ? ['compile', src]
    : tier.id === 'java' ? ['--source', src, '--emit-artifact', out]
      : ['--source', src];
  const res = spawnSync(tier.cmd!, [...tier.prefix, ...args], {
    cwd: tier.cwd, encoding: 'utf-8', timeout: tier.timeoutMs, maxBuffer: 64 * 1024 * 1024,
  });
  if (res.status !== 0) throw new Error(`${tier.id} exited ${res.status}: ${res.error ?? ''}${res.stderr}`);
  return JSON.parse(tier.id === 'java' ? readFileSync(out, 'utf8') : res.stdout) as Compiled;
}

const variants = (a: Compiled): Record<string, string | undefined> =>
  Object.fromEntries(a.abi.methods.filter((m) => m.isPublic).map((m) => [m.name, m.bindingVariant]));
/** Methods without the field must not have the key at all. */
const keyed = (a: Compiled): string[] => a.abi.methods.filter((m) => 'bindingVariant' in m).map((m) => m.name);

describe('F-0901: abi.methods[].bindingVariant in all seven compilers', () => {
  it('every tier is built (strict in CI)', () => {
    expect([...TIERS.map((t) => t.id), 'ts'].sort()).toEqual([...ALL_TIER_IDS].sort());
    if (isCiEnv(process.env)) expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const shape of SHAPES) {
    const fileName = `${shape.name}.runar.ts`;
    const ts = compile(shape.source, { fileName });
    const all = Object.keys(shape.expected).filter((m) => shape.expected[m] === 'all');
    it(`ts: ${shape.name}`, () => {
      expect(ts.diagnostics.filter((d) => d.severity === 'error')).toEqual([]);
      const artifact = ts.artifact as unknown as Compiled;
      expect(variants(artifact)).toEqual(shape.expected);
      expect(keyed(artifact)).toEqual(all);
      const json = JSON.parse(JSON.stringify(ts.artifact, (_, v: unknown) => (typeof v === 'bigint' ? `${v}n` : v)));
      expect(validateArtifact(json)).toMatchObject({ valid: true });
    });
    for (const tier of TIERS.filter((t) => t.cmd !== null)) {
      it(`${tier.id}: ${shape.name}`, () => {
        const src = join(OUT, fileName);
        writeFileSync(src, shape.source);
        const got = compileArtifact(tier, src);
        expect(got.script).toBe(ts.artifact!.script);
        expect(variants(got)).toEqual(shape.expected);
        expect(keyed(got)).toEqual(all);
      }, 180_000);
    }
  }

  const here = dirname(fileURLToPath(import.meta.url));
  const recorded: Record<string, { artifact: Compiled }> =
    JSON.parse(readFileSync(join(here, 'binding-variant-spend.json'), 'utf8')).contracts;
  for (const [name, { artifact }] of Object.entries(recorded)) {
    const src = join(here, `${name}.runar.ts`);
    it(`ts: ${name} is the recorded artifact`, () => {
      const got = compile(readFileSync(src, 'utf8'), { fileName: src }).artifact!;
      expect(got.script).toBe(artifact.script);
      expect(got.abi).toEqual(artifact.abi);
      expect(validateArtifact(artifact)).toMatchObject({ valid: true });
    });
    for (const tier of TIERS.filter((t) => t.cmd !== null)) {
      it(`${tier.id}: ${name} has the recorded ABI and script`, () => {
        const got = compileArtifact(tier, src);
        expect(got.script).toBe(artifact.script);
        expect(got.abi).toEqual(artifact.abi);
      }, 180_000);
    }
  }
});
