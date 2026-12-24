/**
 * F-0707 (AG-BUG-085, the StateCovenantMechanics member): the TypeScript
 * example used `hash256` and `cat` without importing them from 'runar-lang',
 * so `tsc --noEmit -p examples/tsconfig.json` rejected it
 * (TS2304 "Cannot find name 'hash256'" / 'cat').
 *
 * What this proves: tsc reports no diagnostic at all for
 * examples/ts/state-covenant-mechanics/StateCovenantMechanics.runar.ts under
 * the examples tsconfig. It also pins the example in the compiler: the file
 * still compiles to a script with the Rúnar compiler.
 * What this does NOT prove: that the rest of examples/ typechecks. Other files
 * under examples/ still carry tsc diagnostics today (other missing imports,
 * rootDir noise from the sdk sources), so the whole-project `tsc` exit status
 * is not asserted; only this file's own diagnostics are.
 * Needs the workspace packages built (examples/tsconfig.json resolves
 * runar-lang through packages/runar-lang/dist).
 */
import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { compile } from 'runar-compiler';

const ROOT = resolve(__dirname, '..');
const REL = 'examples/ts/state-covenant-mechanics/StateCovenantMechanics.runar.ts';

describe('F-0707 StateCovenantMechanics.runar.ts', () => {
  it('has no tsc diagnostics under examples/tsconfig.json', () => {
    const r = spawnSync(
      join(ROOT, 'node_modules', '.bin', 'tsc'),
      ['--noEmit', '-p', 'examples/tsconfig.json', '--pretty', 'false'],
      { cwd: ROOT, encoding: 'utf-8', maxBuffer: 64 * 1024 * 1024 },
    );
    const own = (r.stdout + r.stderr)
      .split('\n')
      .filter((l) => l.startsWith(REL + '('));
    expect(own).toEqual([]);
  }, 120_000);

  it('still compiles with the Rúnar compiler', () => {
    const source = readFileSync(join(ROOT, REL), 'utf-8');
    const result = compile(source, { fileName: REL });
    expect(result.success, JSON.stringify(result.diagnostics)).toBe(true);
  });
});
