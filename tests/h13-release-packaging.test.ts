/**
 * F-0287 and F-0295: what the manifests and release messages tell a user has to
 * be true.
 *
 * Proves: the root `engines.node` floor is at least the floor of every package
 * in pnpm-lock.yaml; publish-all.sh no longer claims the Go modules are
 * available, and neither it nor the Zig README points at a release tag or
 * archive URL that no script creates.
 * Does not prove: that any install, `go get` or `zig fetch` works.
 */
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const ROOT = resolve(__dirname, '..');
const read = (f: string): string => readFileSync(join(ROOT, f), 'utf8');

type Version = [number, number, number];
const parse = (v: string): Version => {
  const [major = 0, minor = 0, patch = 0] = v.split('.').map(Number);
  return [major, minor, patch];
};
const compare = (a: Version, b: Version): number => a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
/** Lowest version a range such as `^20.19.0 || >=22.12.0` or `>=22` admits. */
const floor = (range: string): Version =>
  range
    .split('||')
    .map((part) => parse(/(\d+(\.\d+)*)/.exec(part)?.[1] ?? '0'))
    .sort(compare)[0]!;

describe('F-0287: the root engines.node floor covers the locked dependencies', () => {
  it('is not below the floor of any package in the lockfile', () => {
    const declared = floor((JSON.parse(read('package.json')) as { engines: { node: string } }).engines.node);
    const locked = [...read('pnpm-lock.yaml').matchAll(/engines: \{[^}]*node: '?([^'},]+)'?/g)].map((m) => m[1]!);
    expect(locked.length).toBeGreaterThan(10);
    expect(locked.filter((range) => compare(floor(range), declared) > 0)).toEqual([]);
  });

  it('docs/getting-started.md states the same floor', () => {
    const declared = (JSON.parse(read('package.json')) as { engines: { node: string } }).engines.node;
    expect(read('docs/getting-started.md')).toContain(`| **Node.js** | ${declared.replace('>=', '')}+`);
  });

  it.each([
    ['README.md', (v: string) => `**Node.js** >= ${v},`],
    ['CONTRIBUTING.md', (v: string) => `(Node >= ${v},`],
    ['packages/runar-sdk/README.md', (v: string) => `requires Node.js ${v} or newer`],
  ])('%s states the same floor', (file, sentence) => {
    const declared = (JSON.parse(read('package.json')) as { engines: { node: string } }).engines.node;
    expect(read(file)).toContain(sentence(declared.replace('>=', '').replace(/\.0$/, '')));
  });
});

describe('F-0295: release messages and the Zig install instructions', () => {
  it('publish-all.sh does not claim the Go modules are available', () => {
    expect(read('scripts/publish-all.sh')).not.toContain('Available on pkg.go.dev');
  });

  it('publish-all.sh does not say Zig is consumed by URL', () => {
    expect(read('scripts/publish-all.sh')).not.toMatch(/URL \(\\?`zig fetch/);
  });

  it('the Zig README uses a path dependency, not a release archive nothing provides', () => {
    const readme = read('packages/runar-zig/README.md');
    expect(readme).not.toContain('/archive/refs/tags/');
    expect(readme).toContain('.path = "../runar/packages/runar-zig"');
  });
});
