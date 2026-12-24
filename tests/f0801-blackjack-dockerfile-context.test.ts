/**
 * F-0801 (CL-BUG-431): examples/end2end-example/webapp-blackjack/Dockerfile
 * copied only compilers/go and the blackjack app, with no go.work and no
 * packages/runar-go. compilers/go/compiler/groth16_wa.go imports
 * github.com/icellan/runar/packages/runar-go/bn254witness, and no go.mod in
 * that context requires or replaces the module (compilers/go/go.mod does not
 * list it; it resolves only through the repo's go.work), so `go build` failed
 * before any of the runtime problems.
 *
 * No docker daemon is assumed. This is a static check of the Dockerfile's build
 * context against the imports the compiler packages actually have: every
 * in-repo module a non-test compilers/go file imports must be COPYed, and the
 * three modules must be joined by a workspace the Dockerfile creates.
 *
 * Proves: the Dockerfile ships packages/runar-go and builds in a workspace that
 * contains the app, compilers/go and packages/runar-go.
 * Does not prove: that `docker build` succeeds (CI has no docker smoke step;
 * adding one means editing .github/workflows, left to the owner).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';

const ROOT = resolve(__dirname, '..');
const DOCKERFILE = join(ROOT, 'examples/end2end-example/webapp-blackjack/Dockerfile');

const live = readFileSync(DOCKERFILE, 'utf8')
  .split('\n')
  .filter((l) => !l.trimStart().startsWith('#'))
  .join('\n');

function goFiles(dir: string, out: string[] = []): string[] {
  for (const e of readdirSync(dir)) {
    const p = join(dir, e);
    if (statSync(p).isDirectory()) {
      if (e === 'node_modules' || e === 'testdata') continue;
      goFiles(p, out);
    } else if (e.endsWith('.go') && !e.endsWith('_test.go')) out.push(p);
  }
  return out;
}

describe('F-0801: blackjack Dockerfile build context', () => {
  it('copies every in-repo package module the compiler imports (non-test sources)', () => {
    const mods = new Set<string>();
    for (const f of [
      ...goFiles(join(ROOT, 'compilers/go')),
      ...goFiles(join(ROOT, 'examples/end2end-example/webapp-blackjack')),
    ]) {
      for (const m of readFileSync(f, 'utf8').matchAll(/"github\.com\/icellan\/runar\/(packages\/[a-z0-9-]+)/g)) {
        mods.add(m[1]!);
      }
    }
    expect([...mods], 'the compiler no longer imports packages/*; revisit this test').toContain('packages/runar-go');
    for (const m of mods) {
      expect(live, `Dockerfile does not COPY ${m}/ although the build imports it`).toMatch(
        new RegExp(`^COPY\\s+${m}/\\s+${m}/`, 'm'),
      );
    }
  });

  it('copies runar-go go.mod/go.sum before `go mod download` so the layer caches', () => {
    expect(live).toMatch(/^COPY\s+packages\/runar-go\/go\.mod\s+packages\/runar-go\/go\.sum\s+packages\/runar-go\//m);
  });

  it('creates a workspace joining the app, compilers/go and packages/runar-go', () => {
    const init = live.match(/^RUN\s+go work init\s+(.+)$/m);
    expect(init, 'no `go work init` in the Dockerfile').not.toBeNull();
    const args = init![1]!.split(/\s+/).map((a) => a.replace(/^\.\//, ''));
    expect(args).toEqual(
      expect.arrayContaining([
        'compilers/go',
        'packages/runar-go',
        'examples/end2end-example/webapp-blackjack',
      ]),
    );
    // The workspace must exist before the first `go mod download` / `go build`.
    expect(live.indexOf('go work init')).toBeLessThan(live.indexOf('go mod download'));
  });
});
