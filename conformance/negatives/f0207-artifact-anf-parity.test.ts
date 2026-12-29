import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { computeNewState } from '../../packages/runar-sdk/src/anf-interpreter.js';
import type { RunarArtifact } from '../../packages/runar-ir-schema/src/index.js';
import { buildSourceTiers, type Tier } from './tier-harness.js';

/**
 * F-0207 -- the ANF a stateful artifact carries for the SDK interpreters.
 *
 * Each tier writes it with a serializer of its own, apart from --emit-ir. Zig's
 * dropped a loop's start and step, so the TS SDK replayed `for (i = 10; i > 7;
 * i--)` as 0, 1, 2 and built a continuation the script refuses. It also dropped
 * the auto-injected-assert marker, the base class, the method sighash mode, the
 * result slots of an if, the FixedArray chain and an add_output's preimage. Zig
 * and Python dropped the elements of an array literal. Ruby wrote a small loop
 * start as "10n" where its --emit-ir writes 10. The --emit-ir of Zig, Python and
 * Ruby wrote a loop start past 2^53 - 1 as a bare number, which JSON.parse rounds.
 *
 * WHAT THIS PROVES: for the contracts below, which use every one of those
 * fields, each tier's artifact `anf` equals Go's, source locations apart, with
 * constant folding on and off; the TS SDK computes the right next state for the
 * countdown from each; and six tiers compile their own artifact's `anf` back to
 * the artifact's script. Six tiers write a small loop start as a bare number.
 *
 * WHAT IT DOES NOT PROVE: that TS writes integers as the others do. It quotes
 * every one ("10n"), which the SDKs read; the comparison treats 10 and "10n" as
 * equal. KNOWN GAP, not closed here: Java writes a loop start past 2^53 - 1 as a
 * bare number, in the artifact and in its --emit-ir, and JSON.parse rounds it.
 * The last test holds that; it fails when Java is fixed. Nor how the other six SDKs replay the ANF, nor anything about a
 * `runar-zig` not built from this source.
 */

const HEADER = `import { StatefulSmartContract, assert, checkMultiSig, checkSig } from 'runar-lang';
import type { FixedArray, PubKey, Sig } from 'runar-lang';
`;

const CONTRACTS: Record<string, string> = {
  Countdown: `${HEADER}
class Countdown extends StatefulSmartContract {
  acc: bigint;
  constructor(acc: bigint) { super(acc); this.acc = acc; }
  public go() {
    for (let i = 10n; i > 7n; i--) { this.acc = this.acc + i; }
    assert(true);
  }
}
`,
  MultiSig: `${HEADER}
class MultiSig extends StatefulSmartContract {
  readonly a: PubKey;
  readonly b: PubKey;
  count: bigint;
  constructor(a: PubKey, b: PubKey, count: bigint) { super(a, b, count); this.a = a; this.b = b; this.count = count; }
  public go(s1: Sig, s2: Sig) {
    this.count = this.count + 1n;
    assert(checkMultiSig([s1, s2], [this.a, this.b]));
  }
}
`,
  Shapes: `${HEADER}
class Shapes extends StatefulSmartContract {
  readonly owner: PubKey;
  grid: FixedArray<FixedArray<bigint, 2>, 2> = [[1n, 2n], [3n, 4n]];
  count: bigint;
  constructor(owner: PubKey, count: bigint) { super(owner, count); this.owner = owner; this.count = count; }

  private twice(x: bigint): bigint { return x + x; }

  public arms(v: bigint) {
    let a = 0n;
    let b = 0n;
    if (v > 5n) { a = v; b = 1n; } else { a = 2n; b = -v; }
    this.grid[0][1] = this.twice(a);
    this.count = b;
  }

  /** @sighash ALL|FORKID */
  public split(sig: Sig, sats: bigint) {
    assert(checkSig(sig, this.owner));
    this.addOutput(sats, 1n, 2n, 3n, 4n, this.count);
  }

  /** @sighash SINGLE|FORKID */
  public bump() { this.count = this.count + 1n; }
}
`,
};

const BIG_START = CONTRACTS.Countdown!
  .replace('let i = 10n; i > 7n', 'let i = 9007199254740995n; i > 9007199254740992n')
  .replaceAll('Countdown', 'BigCountdown');

const TIERS = buildSourceTiers();
const GO = TIERS.find((t) => t.id === 'go')!;
const FOLD_OFF = '--disable-constant-folding';

let dir = '';
const artifacts = new Map<string, string>();
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0207-artifact-anf-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function run(tier: Tier, args: string[]): string {
  if (tier.cmd === null) throw new Error(`${tier.id}: compiler not built`);
  const r = spawnSync(tier.cmd, [...tier.prefix, ...args], {
    cwd: tier.cwd, timeout: tier.timeoutMs, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024,
  });
  if (r.status !== 0) throw new Error(`${tier.id}: exit ${r.status}: ${r.stderr}`);
  return r.stdout;
}

function artifactText(tier: Tier, name: string, fold: 'on' | 'off', source = CONTRACTS[name]!): string {
  const key = `${tier.id}-${name}-${fold}`;
  if (!artifacts.has(key)) {
    const input = join(dir, `${name}.runar.ts`);
    writeFileSync(input, source);
    const file = tier.id === 'ts' ? join(dir, key, `${name}.runar.json`) : join(dir, `${key}.json`);
    const args =
      tier.id === 'ts' ? [input, '-o', join(dir, key)]
      : tier.id === 'java' ? ['--source', input, '--emit-artifact', file]
      : tier.id === 'zig' ? ['compile', input]
      : ['--source', input];
    const stdout = run(tier, fold === 'off' ? [...args, FOLD_OFF] : args);
    artifacts.set(key, tier.id === 'ts' || tier.id === 'java' ? readFileSync(file, 'utf8') : stdout);
  }
  return artifacts.get(key)!;
}
const artifactOf = (tier: Tier, name: string, fold: 'on' | 'off'): any => JSON.parse(artifactText(tier, name, fold));

/** `anf` without source locations, and with "10n" read as 10. */
function comparable(v: any): any {
  if (Array.isArray(v)) return v.map(comparable);
  if (typeof v === 'string' && /^-?\d+n$/.test(v) && Number.isSafeInteger(Number(v.slice(0, -1)))) return Number(v.slice(0, -1));
  if (v === null || typeof v !== 'object') return v;
  return Object.fromEntries(Object.entries(v).filter(([k]) => k !== 'sourceLoc').map(([k, x]) => [k, comparable(x)]));
}

/** Every object in `v` whose kind is `kind`. */
function nodes(v: any, kind: string): any[] {
  if (Array.isArray(v)) return v.flatMap((x) => nodes(x, kind));
  if (v === null || typeof v !== 'object') return [];
  return [...(v.kind === kind ? [v] : []), ...Object.values(v).flatMap((x) => nodes(x, kind))];
}

describe('F-0207: the ANF in a stateful artifact', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
    expect(TIERS).toHaveLength(7);
  });

  it('the contracts use every field this test is about', () => {
    const [countdown, multiSig, shapes] = ['Countdown', 'MultiSig', 'Shapes'].map((n) => artifactOf(GO, n, 'off').anf);
    expect(nodes(countdown, 'loop')).toMatchObject([{ start: 10, step: -1 }]);
    expect(nodes(countdown, 'assert').filter((a) => a.isAutoInjectedStateCheck)).toHaveLength(1);
    expect(nodes(multiSig, 'array_literal').map((a) => a.elements.length)).toEqual([2, 2]);
    expect(shapes.parentClass).toBe('StatefulSmartContract');
    expect(shapes.properties.filter((p: any) => p.syntheticArrayChain)).toHaveLength(4);
    expect(shapes.methods.filter((m: any) => m.sigHashType === 0x43)).toHaveLength(1);
    expect(nodes(shapes, 'if').some((n) => n.results?.length === 2)).toBe(true);
    expect(nodes(shapes, 'method_call').every((n) => 'object' in n)).toBe(true);
    expect(nodes(shapes, 'method_call').length).toBeGreaterThan(0);
    expect(nodes(shapes, 'add_output').every((n) => 'preimage' in n)).toBe(true);
    expect(nodes(shapes, 'add_output').length).toBeGreaterThan(0);
  }, 200_000);

  for (const tier of TIERS) {
    for (const name of Object.keys(CONTRACTS)) {
      for (const fold of ['off', 'on'] as const) {
        it(`${tier.id} writes the ANF Go writes: ${name}, folding ${fold}`, () => {
          const artifact = artifactOf(tier, name, fold);
          expect(artifact.script).toBe(artifactOf(GO, name, fold).script);
          expect(comparable(artifact.anf)).toEqual(comparable(artifactOf(GO, name, fold).anf));
        }, 200_000);
      }

      // The TS CLI reads an IR with other flags; f0290-artifact-big-int-parity covers it.
      if (tier.id === 'ts') continue;
      it(`${tier.id} compiles its own artifact's ANF back to the script: ${name}`, () => {
        const artifact = artifactOf(tier, name, 'off');
        const irFile = join(dir, `${tier.id}-${name}.ir.json`);
        writeFileSync(irFile, JSON.stringify(artifact.anf));
        const out = `${irFile}.out`;
        const stdout = run(tier,
          tier.id === 'zig' ? ['compile-ir', irFile]
          : tier.id === 'java' ? ['--ir', irFile, '--emit-artifact', out, FOLD_OFF]
          : ['--ir', irFile, FOLD_OFF]);
        const again = JSON.parse(tier.id === 'java' ? readFileSync(out, 'utf8') : stdout);
        expect(again.script).toBe(artifact.script);
      }, 200_000);
    }

    it(`the TS SDK counts down from the ${tier.id} artifact`, () => {
      const artifact = artifactOf(tier, 'Countdown', 'off') as RunarArtifact;
      const next = computeNewState(artifact.anf!, 'go', { acc: 1n, _spentOutpointHash: '00'.repeat(32) }, {}, []);
      expect(String(next.acc)).toBe(String(1 + 10 + 9 + 8));
    }, 200_000);

    if (tier.id === 'ts') continue;
    it(`${tier.id} writes a small loop start as a bare number`, () => {
      expect(nodes(artifactOf(tier, 'Countdown', 'off').anf, 'loop').map((n) => n.start)).toEqual([10]);
    }, 200_000);

    it(`${tier.id} writes a loop start past 2^53 - 1 as recorded, in the artifact and in --emit-ir`, () => {
      const starts = (text: string) => [...text.matchAll(/"start":\s*("?-?\d+n?"?)/g)].map((m) => m[1]);
      const want = [tier.id === 'java' ? '9007199254740995' : '"9007199254740995n"'];
      expect(starts(artifactText(tier, 'BigCountdown', 'off', BIG_START))).toEqual(want);
      expect(starts(run(tier, ['--source', join(dir, 'BigCountdown.runar.ts'), '--emit-ir']))).toEqual(want);
    }, 200_000);
  }
});
