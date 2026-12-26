/**
 * F-1392: docs/compiler-architecture.md quoted script sizes, module locations
 * and optimizer/CLI behaviour that no longer matched the code.
 *
 * Proves: the quoted SHA-256, SLH-DSA and WOTS+ sizes are within 10% of the
 * conformance golden byte lengths, the listed pass/codegen files include 03b
 * and wots-codegen.ts, and the doc no longer claims arithmetic rotation, an
 * unconditionally-on optimizer or --no-source-map in every tier.
 * Does not prove: the other prose in the document.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const read = (p: string) => readFileSync(resolve(__dirname, '..', p), 'utf8');
const doc = read('docs/compiler-architecture.md');
const golden = (name: string) => read(`conformance/tests/${name}/expected-script.hex`).trim().length / 2;
const quoted = (re: RegExp) => {
  const m = doc.match(re);
  expect(m, `${re} not found`).not.toBeNull();
  return m!.slice(1).map((n) => Number(n) * 1000);
};
const within10 = (claim: number, actual: number) => expect(Math.abs(claim - actual) / actual).toBeLessThan(0.1);

describe('F-1392: compiler-architecture.md', () => {
  it('SHA-256 compression size matches the golden', () => {
    const [kb] = quoted(/one round of SHA-256 compression \(~(\d+) KB/);
    within10(kb, golden('sha256-compress'));
  });

  it('SLH-DSA size range matches the goldens', () => {
    const [lo, hi] = quoted(/Emits (\d+)-(\d+) KB of Bitcoin Script depending on parameter set/);
    const sizes = ['', '-128f', '-192s', '-192f', '-256s', '-256f'].map((s) => golden(`post-quantum-slhdsa${s}`));
    within10(lo, Math.min(...sizes));
    within10(hi, Math.max(...sizes));
  });

  it('WOTS+ size matches the golden', () => {
    const [kb] = quoted(/Emits ~(\d+) KB of Bitcoin Script with 67/);
    within10(kb, golden('post-quantum-wots'));
  });

  it('lists the passes and codegen modules where they live', () => {
    expect(doc).toContain('`03b-expand-fixed-arrays.ts`');
    expect(doc).toContain('`wots-codegen.ts`');
    expect(doc).not.toContain('Inline in `05-stack-lower.ts`');
    expect(doc).not.toContain('structured as six');
  });

  it('does not overstate rotation, optimizer gating or --no-source-map', () => {
    expect(doc).not.toMatch(/Rotation uses arithmetic/);
    expect(doc).not.toMatch(/Always enabled|always-on/i);
    expect(doc).toContain('--disable-peephole');
    expect(doc).toContain('--disable-ec-optimizer');
    expect(doc).not.toMatch(/Every tier's artifact carries a `sourceMap` by default; the `--no-source-map`/);
  });
});
