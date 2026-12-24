import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { RunarContract } from '../../packages/runar-sdk/src/contract.js';
import { computeNewState } from '../../packages/runar-sdk/src/anf-interpreter.js';
import type { RunarArtifact } from '../../packages/runar-ir-schema/src/index.js';
import { buildSourceTiers, type Tier } from './tier-harness.js';

/**
 * F-0290 -- an integer past 2^53 - 1 in the artifact JSON.
 *
 * Zig wrote the constants of the embedded ANF as bare JSON numbers. JSON.parse
 * rounds those, so the TS SDK computed a continuation state the script refuses.
 *
 * WHAT THIS PROVES: every tier writes the method constants of
 * `f0290-artifact-big-int.json` as recorded there, and the TS SDK computes the
 * recorded next state from each tier's artifact. TS, Rust, Java and Zig also
 * write the initial values as recorded, and the SDK starts from the right state.
 *
 * WHAT IT DOES NOT PROVE: anything about a `runar-zig` not built from this
 * source. A local build that predates the fix fails the Zig rows.
 *
 * KNOWN GAP, not closed here: Go, Python and Ruby write an initialValue past
 * 2^53 - 1 as a bare number, so the TS SDK starts from a rounded state. The
 * last test holds that list; it fails when one of them is fixed.
 */

interface Case {
  name: string;
  source: string;
  constants: string[];
  initialValues: string[];
  initialState: Record<string, string>;
  nextState: Record<string, string>;
}
const { cases } = JSON.parse(
  readFileSync(join(__dirname, 'f0290-artifact-big-int.json'), 'utf8'),
) as { cases: Case[] };

const BARE_INITIAL_VALUE = ['go', 'python', 'ruby'];
const TIERS = buildSourceTiers();

let dir = '';
const artifacts = new Map<string, string>();
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0290-bigint-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

/** The artifact text `tier` writes for `c`, constant folding off. */
function artifactText(tier: Tier, c: Case): string {
  const key = `${tier.id}/${c.name}`;
  const known = artifacts.get(key);
  if (known !== undefined) return known;
  if (tier.cmd === null) throw new Error(`${tier.id}: compiler not built`);
  const input = join(dir, `${c.name}.runar.ts`);
  writeFileSync(input, c.source);
  const file = tier.id === 'ts' ? join(dir, 'ts', `${c.name}.runar.json`) : join(dir, `${key.replace('/', '-')}.json`);
  const args =
    tier.id === 'ts' ? [input, '-o', join(dir, 'ts')]
    : tier.id === 'java' ? ['--source', input, '--emit-artifact', file]
    : tier.id === 'zig' ? ['compile', input]
    : ['--source', input];
  const r = spawnSync(tier.cmd, [...tier.prefix, ...args, '--disable-constant-folding'], {
    cwd: tier.cwd, timeout: tier.timeoutMs, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024,
  });
  if (r.status !== 0) throw new Error(`${tier.id}: exit ${r.status}: ${r.stderr}`);
  const text = tier.id === 'ts' || tier.id === 'java' ? readFileSync(file, 'utf8') : r.stdout;
  artifacts.set(key, text);
  return text;
}

/** The artifact with every number replaced by its JSON text, so nothing is rounded here. */
function parseKeepingNumberText(text: string): any {
  return (JSON.parse as any)(text, (_k: string, v: unknown, ctx: { source?: string }) =>
    typeof v === 'number' ? { text: ctx.source } : v);
}
/** JSON text of a written integer. TS quotes every integer; a small one is reported bare. */
function written(v: { text?: string } | string): string {
  if (typeof v !== 'string') return String(v.text);
  const n = /^(-?\d+)n$/.exec(v)?.[1];
  return n !== undefined && Number.isSafeInteger(Number(n)) ? n : JSON.stringify(v);
}
const asStrings = (state: Record<string, unknown>) =>
  Object.fromEntries(Object.entries(state).map(([k, v]) => [k, String(v)]));

describe('F-0290: integers past 2^53 - 1 in the artifact', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
    expect(TIERS).toHaveLength(7);
    expect(cases.length).toBeGreaterThan(0);
  });

  for (const c of cases) {
    const initialValuesOf = (tier: Tier) => {
      const a = parseKeepingNumberText(artifactText(tier, c));
      return [a.anf.properties, a.stateFields].map((fields: any[]) => fields.map((f) => written(f.initialValue)));
    };

    for (const tier of TIERS) {
      it(`${tier.id} writes the method constants as recorded: ${c.name}`, () => {
        const go = parseKeepingNumberText(artifactText(tier, c)).anf.methods.find((m: any) => m.name === 'go');
        // The compiler adds small constants of its own, such as the sighash byte.
        const consts = go.body.map((b: any) => b.value).filter((v: any) => v.kind === 'load_const').map((v: any) => v.value);
        const integers = consts.filter((v: any) => (typeof v === 'string' ? /^-?\d+n$/.test(v) : v.text !== undefined)).map(written);
        expect(integers.filter((t: string) => t.replace(/\D/g, '').length >= 16)).toEqual(c.constants);
      }, 200_000);

      it(`the TS SDK computes the next state from the ${tier.id} artifact: ${c.name}`, () => {
        const artifact = JSON.parse(artifactText(tier, c)) as RunarArtifact;
        const current = Object.fromEntries(Object.entries(c.initialState).map(([k, v]) => [k, BigInt(v)]));
        const next = computeNewState(artifact.anf!, 'go', current, { x: 0n }, []);
        expect(asStrings(next)).toEqual(c.nextState);
      }, 200_000);
    }

    for (const tier of TIERS.filter((t) => !BARE_INITIAL_VALUE.includes(t.id))) {
      it(`${tier.id} writes the initial values as recorded, and the TS SDK starts from them: ${c.name}`, () => {
        expect(initialValuesOf(tier)).toEqual([c.initialValues, c.initialValues]);
        const contract = new RunarContract(JSON.parse(artifactText(tier, c)) as RunarArtifact, []);
        expect(asStrings(contract.state)).toEqual(c.initialState);
      }, 200_000);
    }

    it(`only the listed tiers write a bare initial value (known gap): ${c.name}`, () => {
      const bare = c.initialValues.map((t) => t.replace(/^"(.*)n"$/, '$1'));
      for (const tier of TIERS.filter((t) => BARE_INITIAL_VALUE.includes(t.id))) {
        expect(initialValuesOf(tier), tier.id).toEqual([bare, bare]);
      }
    }, 200_000);
  }
});
