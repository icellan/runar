/**
 * F-0204 / F-0250: the artifact fields `scriptCodeParams` and
 * `scriptCodePaths`, all seven compilers.
 *
 * Proves: for every shape of `script-code/shapes.ts` the TS compiler records
 * the hand-written expectation, and each other compiler built on this machine
 * writes the same JSON text and the same script.
 * Does not prove: what an SDK does with the field (script-code-params.test.ts),
 * nor anything about a tier that is not built (CI requires all seven).
 */
import { describe, it, expect, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compile } from '../../packages/runar-compiler/src/index.js';
import { isCiEnv } from '../env.js';
import { ALL_TIER_IDS, buildSourceTiers, type Tier } from '../negatives/tier-harness.js';
import { SCRIPT_CODE_SHAPES } from './script-code/shapes.js';

type Entry = { method: string; param: string; separator: number };
type Path = { method: string; params: string[] };

const OUT = mkdtempSync(join(tmpdir(), 'script-code-'));
afterAll(() => rmSync(OUT, { recursive: true, force: true }));

const TIERS = buildSourceTiers().filter((t) => t.id !== 'ts');

function compileArtifact(tier: Tier, src: string): { script: string; scriptCodeParams?: Entry[]; scriptCodePaths?: Path[] } {
  const out = join(OUT, `${tier.id}.json`);
  const args = tier.id === 'zig' ? ['compile', src]
    : tier.id === 'java' ? ['--source', src, '--emit-artifact', out]
      : ['--source', src];
  const res = spawnSync(tier.cmd!, [...tier.prefix, ...args], {
    cwd: tier.cwd, encoding: 'utf-8', timeout: tier.timeoutMs, maxBuffer: 64 * 1024 * 1024,
  });
  if (res.status !== 0) throw new Error(`${tier.id} exited ${res.status}: ${res.error ?? ''}${res.stderr}`);
  return JSON.parse(tier.id === 'java' ? readFileSync(out, 'utf8') : res.stdout);
}

describe('F-0204: scriptCodeParams in all seven compilers', () => {
  it('every tier is built (strict in CI)', () => {
    expect([...TIERS.map((t) => t.id), 'ts'].sort()).toEqual([...ALL_TIER_IDS].sort());
    if (isCiEnv(process.env)) expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const shape of SCRIPT_CODE_SHAPES) {
    const fileName = `${shape.name}.runar.ts`;
    const ts = compile(shape.source, { fileName });
    it(`ts: ${shape.name}`, () => {
      expect(ts.diagnostics.filter((d) => d.severity === 'error')).toEqual([]);
      const got = ts.artifact!.scriptCodeParams;
      expect(got?.map((e) => [e.method, e.param, e.separator]) ?? null).toEqual(shape.expected);
      expect(ts.artifact!.scriptCodePaths?.map((e) => [e.method, e.params])).toEqual(shape.paths);
    });
    for (const tier of TIERS.filter((t) => t.cmd !== null)) {
      it(`${tier.id}: ${shape.name}`, () => {
        const src = join(OUT, fileName);
        writeFileSync(src, shape.source);
        const got = compileArtifact(tier, src);
        expect(got.script).toBe(ts.artifact!.script);
        expect(JSON.stringify(got.scriptCodeParams)).toBe(JSON.stringify(ts.artifact!.scriptCodeParams));
        expect(JSON.stringify(got.scriptCodePaths)).toBe(JSON.stringify(ts.artifact!.scriptCodePaths));
      }, 180_000);
    }
  }
});
