/**
 * F-0109: no runar-zig test may be compiled only when a file OUTSIDE the
 * repository exists, and no doc may describe such a test as "skipping".
 *
 * `packages/runar-zig/src/script_integration_test.zig` was imported by
 * `src/root.zig` only under `if (build_options.has_bsvz_runar_harness)`,
 * and `build.zig` set that option only when the sibling checkout file
 * `../../../bsvz/tests/support/runar_harness.zig` existed. No CI job (and no
 * ordinary checkout) has that sibling, so the file was never compiled: its
 * six tests appeared in no `zig build test` run, it used pre-0.16 std APIs
 * (`std.fs.cwd().access`, `std.process.Child.run`, `.Exited`) nobody noticed,
 * and `docs/test-skips.md` + `packages/runar-zig/README.md` §13b still
 * described it as a test that "skips cleanly" with `error.SkipZigTest`.
 * Project policy (CLAUDE.md "Off-chain Script VM") is that the Zig tier ships
 * no Script VM, so the harness it needed can never be wired up in-repo.
 *
 * What this proves:
 *  - no path literal in a runar-zig / integration-zig build.zig resolves
 *    outside the repository root (the shape of the dead gate);
 *  - every `src/*_test.zig` in packages/runar-zig is either imported
 *    UNCONDITIONALLY (directly in root.zig's `test {}` block, not under an
 *    `if`) or is itself a build.zig root, so `zig build test` compiles it;
 *  - every packages/runar-zig/src path cited by docs/test-skips.md or the
 *    runar-zig README exists, and the README no longer documents the
 *    `bsvz_runar_harness` gate.
 *
 * What this does NOT prove: that the compiled tests pass (that is
 * `zig build test`'s job), or that a test imported unconditionally from a
 * file other than root.zig is reachable; the check is textual.
 */

import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join, dirname, resolve, relative, isAbsolute } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const PKG = join(ROOT, 'packages/runar-zig');
const BUILD_FILES = [join(PKG, 'build.zig'), join(ROOT, 'integration/zig/build.zig')];

describe('F-0109: runar-zig tests are never gated on files outside the repo', () => {
  it('no build.zig path literal escapes the repository root', () => {
    const offenders: string[] = [];
    for (const file of BUILD_FILES) {
      const src = readFileSync(file, 'utf-8');
      for (const m of src.matchAll(/(?:b\.path|pathFromRoot)\(\s*"([^"]+)"\s*\)/g)) {
        const rel = relative(ROOT, resolve(dirname(file), m[1]));
        if (rel.startsWith('..') || isAbsolute(rel)) {
          offenders.push(`${relative(ROOT, file)}: "${m[1]}"`);
        }
      }
    }
    expect(offenders).toEqual([]);
  });

  it('every src/*_test.zig is compiled unconditionally by zig build test', () => {
    const rootZig = readFileSync(join(PKG, 'src/root.zig'), 'utf-8');
    const buildZig = readFileSync(join(PKG, 'build.zig'), 'utf-8');
    const testFiles = readdirSync(join(PKG, 'src')).filter((f) => f.endsWith('_test.zig'));
    expect(testFiles.length).toBeGreaterThan(0);
    const unreachable = testFiles.filter((f) => {
      const esc = f.replace(/\./g, '\\.');
      // Four-space indent = a direct statement of root.zig's `test {}` block;
      // deeper indentation means it sits under an `if`/other guard.
      const unconditional = new RegExp(`^    _ = @import\\("${esc}"\\);$`, 'm').test(rootZig);
      const buildRoot = buildZig.includes(`"src/${f}"`);
      return !unconditional && !buildRoot;
    });
    expect(unreachable).toEqual([]);
  });

  it('docs cite only runar-zig sources that exist and do not document the harness gate', () => {
    const docs = [join(ROOT, 'docs/test-skips.md'), join(PKG, 'README.md')];
    const missing: string[] = [];
    for (const doc of docs) {
      const text = readFileSync(doc, 'utf-8');
      for (const m of text.matchAll(/packages\/runar-zig\/(src\/[\w./-]+\.zig)/g)) {
        if (!existsSync(join(PKG, m[1]))) missing.push(`${relative(ROOT, doc)}: ${m[0]}`);
      }
      // README links are package-relative: `](src/foo.zig)`.
      for (const m of text.matchAll(/\]\((src\/[\w./-]+\.zig)\)/g)) {
        if (doc.endsWith('README.md') && !existsSync(join(PKG, m[1]))) {
          missing.push(`${relative(ROOT, doc)}: ${m[1]}`);
        }
      }
    }
    expect(missing).toEqual([]);
    expect(readFileSync(join(PKG, 'README.md'), 'utf-8')).not.toMatch(/bsvz_runar_harness/);
  });
});
