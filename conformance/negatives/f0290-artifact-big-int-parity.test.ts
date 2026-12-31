import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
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
 * Go, Python and Ruby did the same with a property's initial value, so the TS
 * SDK started from a rounded state.
 *
 * WHAT THIS PROVES: every tier writes the method constants of
 * `f0290-artifact-big-int.json` as recorded there, and the TS SDK computes the
 * recorded next state from each tier's artifact. Every tier also writes the
 * initial values as recorded, and the SDK starts from the right state. For
 * `f0290-initial-value-shapes.json` (readonly, FixedArray, ByteString) every
 * tier writes them so in the artifact and in its `--emit-ir`, and compiles that
 * IR, and the same IR with bare numbers as older compilers wrote it, to the
 * same script and the same initial values.
 *
 * WHAT IT DOES NOT PROVE: anything about a `runar-zig` not built from this
 * source. A local build that predates the fix fails the Zig rows. Nor how the
 * other six SDKs read the texts: that is sdk-output's
 * `state-initializer-above-2p53` and anf-interpreter's `initial-value-consts`.
 *
 * KNOWN GAP, not closed here: Zig writes no initialValue at all for a FixedArray
 * in stateFields, so an SDK refuses to deploy the artifact. The values are in
 * its anf.properties. `stateFieldTexts` holds that; it fails when Zig is fixed.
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

interface ShapeCase {
  name: string;
  source: string;
  properties: unknown[];
  stateFields: unknown[];
}
const { cases: shapeCases } = JSON.parse(
  readFileSync(join(__dirname, 'f0290-initial-value-shapes.json'), 'utf8'),
) as { cases: ShapeCase[] };

const TIERS = buildSourceTiers();

let dir = '';
const artifacts = new Map<string, string>();
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0290-bigint-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function run(tier: Tier, args: string[]): string {
  const r = spawnSync(tier.cmd!, [...tier.prefix, ...args], {
    cwd: tier.cwd, timeout: tier.timeoutMs, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024,
  });
  if (r.status !== 0) throw new Error(`${tier.id}: exit ${r.status}: ${r.stderr}`);
  return r.stdout;
}

/** The artifact text `tier` writes for `c`, constant folding off. */
function artifactText(tier: Tier, c: { name: string; source: string }): string {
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
  const stdout = run(tier, [...args, '--disable-constant-folding']);
  const text = tier.id === 'ts' || tier.id === 'java' ? readFileSync(file, 'utf8') : stdout;
  artifacts.set(key, text);
  return text;
}

/** The IR JSON `tier` writes for `c`. The TS CLI has no --emit-ir; its artifact carries the ANF. */
function irText(tier: Tier, c: ShapeCase): string {
  const text = artifactText(tier, c);
  if (tier.id === 'ts') return JSON.stringify(JSON.parse(text).anf);
  const input = join(dir, `${c.name}.runar.ts`);
  return run(tier, ['--source', input, '--emit-ir', '--disable-constant-folding']);
}

/** The artifact text `tier` writes for an IR file; for TS only contractName, script and asm. */
function artifactTextFromIr(tier: Tier, irFile: string): string {
  if (tier.id === 'ts') {
    run(tier, ['--from-ir', irFile, '-o', `${irFile}.out`]);
    const [name] = readdirSync(`${irFile}.out`);
    return readFileSync(join(`${irFile}.out`, name!), 'utf8');
  }
  if (tier.id === 'java') {
    run(tier, ['--ir', irFile, '--emit-artifact', `${irFile}.out`]);
    return readFileSync(`${irFile}.out`, 'utf8');
  }
  return run(tier, tier.id === 'zig' ? ['compile-ir', irFile] : ['--ir', irFile]);
}

/** The artifact with every number replaced by its JSON text, so nothing is rounded here. */
function parseKeepingNumberText(text: string): any {
  return (JSON.parse as any)(text, (_k: string, v: unknown, ctx: { source?: string }) =>
    typeof v === 'number' ? { text: ctx.source } : v);
}
/** JSON text of a written integer. TS quotes every integer; a small one is reported bare. */
function written(v: { text?: string } | string | boolean): string {
  if (typeof v === 'boolean') return String(v);
  if (typeof v !== 'string') return String(v.text);
  const n = /^(-?\d+)n$/.exec(v)?.[1];
  return n !== undefined && Number.isSafeInteger(Number(n)) ? n : JSON.stringify(v);
}
/** The same for an initial value, an array element by element. */
function writtenInitial(fields: any[]): unknown[] {
  const text = (v: any): unknown => (Array.isArray(v) ? v.map(text) : written(v));
  return fields.map((f) => (f.initialValue === undefined ? 'absent' : text(f.initialValue)));
}
/** What `tier` must write in stateFields. */
function stateFieldTexts(tier: Tier, c: ShapeCase): unknown[] {
  return c.stateFields.map((t) => (tier.id === 'zig' && Array.isArray(t) ? 'absent' : t));
}
const asStrings = (state: Record<string, unknown>) =>
  Object.fromEntries(Object.entries(state).map(([k, v]) => [k, String(v)]));

describe('F-0290: integers past 2^53 - 1 in the artifact', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
    expect(TIERS).toHaveLength(7);
    expect(cases.length).toBeGreaterThan(0);
    expect(shapeCases.length).toBeGreaterThan(0);
  });

  for (const c of cases) {
    const initialValuesOf = (tier: Tier) => {
      const a = parseKeepingNumberText(artifactText(tier, c));
      return [a.anf.properties, a.stateFields].map(writtenInitial);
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
        const current = Object.fromEntries(Object.entries(c.initialState).map(([k, v]) => [k, k === '_spentOutpointHash' ? v : BigInt(v)]));
        const next = computeNewState(artifact.anf!, 'go', current, { x: 0n }, []);
        expect(asStrings(next)).toEqual(c.nextState);
      }, 200_000);
    }

    for (const tier of TIERS) {
      it(`${tier.id} writes the initial values as recorded, and the TS SDK starts from them: ${c.name}`, () => {
        expect(initialValuesOf(tier)).toEqual([c.initialValues, c.initialValues]);
        const contract = new RunarContract(JSON.parse(artifactText(tier, c)) as RunarArtifact, []);
        expect(asStrings(contract.state)).toEqual(c.initialState);
      }, 200_000);
    }
  }

  for (const c of shapeCases) {
    for (const tier of TIERS) {
      it(`${tier.id} writes every initial value as recorded, from source and from IR: ${c.name}`, () => {
        const direct = parseKeepingNumberText(artifactText(tier, c));
        expect(writtenInitial(direct.anf.properties)).toEqual(c.properties);
        expect(writtenInitial(direct.stateFields)).toEqual(stateFieldTexts(tier, c));

        const ir = irText(tier, c);
        expect(writtenInitial(parseKeepingNumberText(ir).properties)).toEqual(c.properties);

        const bare = ir.replace(/("initialValue":\s*)"(-?\d+)n"/g, '$1$2');
        expect(bare).not.toBe(ir);
        for (const [form, text] of [['own', ir], ['bare', bare]] as const) {
          const irFile = join(dir, `${tier.id}-${c.name}-${form}.ir.json`);
          writeFileSync(irFile, text);
          const viaIr = parseKeepingNumberText(artifactTextFromIr(tier, irFile));
          expect(viaIr.script, form).toBe(direct.script);
          if (tier.id === 'ts') continue;
          expect(writtenInitial(viaIr.anf.properties), form).toEqual(c.properties);
          expect(writtenInitial(viaIr.stateFields), form).toEqual(stateFieldTexts(tier, c));
        }
      }, 200_000);
    }
  }
});
