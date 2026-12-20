/**
 * F-0832 (CL-BUG-207): the "run main() only when invoked directly" guards in
 * conformance/scripts/check-bn254-pairing-invariants.mjs and
 * conformance/scripts/wire-format-pr-audit.ts compared `import.meta.url`
 * (percent-encoded, symlinks resolved) with the RAW `process.argv[1]`. Run
 * through a symlinked directory, or (for the BN254 script) a directory with a
 * space, the two differed, main() never ran, and the gate exited 0 with no
 * output: it failed open on a failing input.
 *
 * Each case copies the script into a real directory, reaches it through a
 * symlink to that directory (and through a name containing a space), and runs
 * it against an input that must fail.
 *
 * Proves: every invocation path fails the failing input with a non-zero status
 * and output, exactly as the direct path does.
 * Does not prove: behaviour on Windows path spellings.
 */
import { describe, it, expect, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const SCRIPTS = resolve(__dirname, '..');
const TSX = resolve(__dirname, '../../node_modules/.bin/tsx');
const made: string[] = [];
afterAll(() => {
  for (const d of made) rmSync(d, { recursive: true, force: true });
});

function layout(name: string): { direct: string; viaSymlink: string; viaSpace: string; cwd: string } {
  const base = realpathSync(mkdtempSync(join(tmpdir(), 'f0832-')));
  made.push(base);
  const real = join(base, 'real');
  mkdirSync(real);
  copyFileSync(join(SCRIPTS, name), join(real, name));
  symlinkSync(real, join(base, 'link'));
  const spaced = join(base, 'probe sp');
  mkdirSync(spaced);
  copyFileSync(join(SCRIPTS, name), join(spaced, name));
  const cwd = join(base, 'cwd');
  mkdirSync(cwd);
  return { direct: join(real, name), viaSymlink: join(base, 'link', name), viaSpace: join(spaced, name), cwd };
}

describe('F-0832: check-bn254-pairing-invariants.mjs main guard', () => {
  const name = 'check-bn254-pairing-invariants.mjs';
  const run = (script: string, cwd: string) => {
    const vectors = join(cwd, 'empty.json');
    writeFileSync(vectors, '{"vectors":[]}');
    const r = spawnSync('node', [script, '--file', vectors], { cwd, encoding: 'utf8' });
    return { status: r.status, out: `${r.stdout}${r.stderr}` };
  };
  const l = layout(name);

  it.each([
    ['the direct path', l.direct],
    ['a symlinked directory', l.viaSymlink],
    ['a directory name containing a space', l.viaSpace],
  ])('fails an empty vector file via %s', (_label, script) => {
    const r = run(script, l.cwd);
    expect(r.status, `gate stayed silent / green:\n${r.out}`).toBe(1);
    expect(r.out).toContain('INVARIANTS VIOLATED');
  });

  it('self-test still runs through a symlinked directory', () => {
    const r = spawnSync('node', [l.viaSymlink, '--self-test'], { cwd: l.cwd, encoding: 'utf8' });
    expect(r.status, `${r.stdout}${r.stderr}`).toBe(0);
    expect(r.stdout).toContain('SELF-TEST PASSED');
  });
});

describe('F-0832: wire-format-pr-audit.ts main guard', () => {
  const name = 'wire-format-pr-audit.ts';
  const l = layout(name);
  const run = (script: string) => {
    const list = join(l.cwd, 'changed.txt');
    writeFileSync(list, 'packages/runar-sdk/src/state.ts\n');
    const r = spawnSync(TSX, [script, '--changed-file', list], { cwd: l.cwd, encoding: 'utf8' });
    return { status: r.status, out: `${r.stdout}${r.stderr}` };
  };

  it.each([
    ['the direct path', l.direct],
    ['a symlinked directory', l.viaSymlink],
    ['a directory name containing a space', l.viaSpace],
  ])('fails a wire change with no golden move via %s', (_label, script) => {
    const r = run(script);
    expect(r.status, `gate stayed silent / green:\n${r.out}`).toBe(1);
    expect(r.out).toMatch(/state\.ts/);
  });
});
