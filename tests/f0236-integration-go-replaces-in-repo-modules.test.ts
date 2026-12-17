/**
 * F-0236 (AG-BUG-068, Go part): integration/go/go.mod required
 * `github.com/icellan/runar/packages/runar-go v0.3.2` but replaced only
 * `compilers/go`. In workspace mode (go.work, the supported build path, see
 * F-308) the require is ignored and the checkout is used. With `GOWORK=off`
 * Go resolved runar-go to the PUBLISHED v0.3.2 from the module cache
 * (verified: `GOWORK=off GOPROXY=off go list -m` printed
 * `.../pkg/mod/github.com/icellan/runar/packages/runar-go@v0.3.2`), so the
 * regtest suite exercised stale SDK code while looking like it tested this
 * tree.
 *
 * What this proves: every in-repo module integration/go requires carries a
 * `replace` to a local path that exists and whose go.mod declares that module
 * path. What it does not prove: that the suite builds or passes (needs the
 * module cache / regtest, neither of which this test touches), or anything
 * about the published modules' own go.mod files (R79 / F-308 leaves those as
 * documented workspace-only).
 */
import { describe, it, expect } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

const REPO = resolve(__dirname, '..');
const MODULE_DIR = join(REPO, 'integration/go');
const IN_REPO = 'github.com/icellan/runar/';

function stripComments(text: string): string {
  return text.replace(/\/\/[^\n]*/g, '');
}

/** Module paths named in `require` lines / blocks. */
function requires(text: string): string[] {
  const out: string[] = [];
  const body = stripComments(text);
  for (const block of body.matchAll(/require\s*\(([^)]*)\)/g)) {
    for (const line of block[1]!.split('\n')) {
      const m = /^\s*(\S+)\s+v\S+/.exec(line);
      if (m) out.push(m[1]!);
    }
  }
  for (const m of body.matchAll(/^\s*require\s+(\S+)\s+v\S+/gm)) out.push(m[1]!);
  return out;
}

/** `replace <path> [version] => <target>` with a local (relative) target. */
function localReplaces(text: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const m of stripComments(text).matchAll(/^\s*replace\s+(\S+)(?:\s+v\S+)?\s*=>\s*(\.{1,2}\/\S*)/gm)) {
    out.set(m[1]!, m[2]!);
  }
  return out;
}

describe('F-0236: integration/go/go.mod pins every in-repo module to the checkout', () => {
  const goMod = readFileSync(join(MODULE_DIR, 'go.mod'), 'utf8');
  const inRepoRequires = requires(goMod).filter((p) => p.startsWith(IN_REPO));
  const replaces = localReplaces(goMod);

  it('requires at least runar-go and the Go compiler (non-vacuity)', () => {
    expect(inRepoRequires).toContain('github.com/icellan/runar/packages/runar-go');
    expect(inRepoRequires).toContain('github.com/icellan/runar/compilers/go');
  });

  for (const mod of inRepoRequires) {
    it(`${mod} is replaced by a local checkout path`, () => {
      const target = replaces.get(mod);
      expect(target, `go.mod requires ${mod} but has no local replace (GOWORK=off would use the published module)`).toBeDefined();
      const dir = resolve(MODULE_DIR, target!);
      expect(existsSync(join(dir, 'go.mod')), `${target} has no go.mod`).toBe(true);
      expect(readFileSync(join(dir, 'go.mod'), 'utf8')).toMatch(new RegExp(`^module ${mod}\\s*$`, 'm'));
    });
  }
});
