/**
 * F-1964: the published npm packages declared no `engines`, while the locked
 * @bsv/sdk requires Node 22, so a user on Node 18 or 20 got no warning.
 *
 * Proves: each public package under packages/ declares the root's Node floor,
 * and that floor is not below the one @bsv/sdk declares in the lockfile.
 */
import { describe, it, expect } from 'vitest';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const ROOT = resolve(__dirname, '..');
const pkg = (p: string) => JSON.parse(readFileSync(join(ROOT, p), 'utf8'));
const floor = (range: string) => {
  const m = /^>=(\d+)(?:\.(\d+)\.(\d+))?$/.exec(range)!;
  return [m[1], m[2] ?? 0, m[3] ?? 0].map(Number);
};

const published = readdirSync(join(ROOT, 'packages'))
  .map((d) => `packages/${d}/package.json`)
  .filter((p) => existsSync(join(ROOT, p)) && pkg(p).publishConfig?.access === 'public');

describe('F-1964: Node floor of the published packages', () => {
  const root = pkg('package.json').engines.node as string;

  it('finds the packages', () => expect(published.length).toBeGreaterThanOrEqual(7));

  it('the root floor is not below the @bsv/sdk floor', () => {
    const lock = readFileSync(join(ROOT, 'pnpm-lock.yaml'), 'utf8');
    const sdk = [...lock.matchAll(/'@bsv\/sdk@[^']+':\n\s+resolution:.*\n\s+engines: \{node: '([^']+)'\}/g)].map((m) => m[1]!);
    expect(sdk.length).toBeGreaterThan(0);
    const [a, b, c] = floor(root);
    for (const s of sdk) {
      const [x, y, z] = floor(s);
      expect(a! * 1e6 + b! * 1e3 + c!).toBeGreaterThanOrEqual(x! * 1e6 + y! * 1e3 + z!);
    }
  });

  for (const p of published) it(p, () => expect(pkg(p).engines?.node).toBe(root));
});
