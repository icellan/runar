/**
 * F-0292: two blind spots of scripts/lint-no-silent-skips.sh.
 *
 *   - The Zig silent-skip patterns were matched only against
 *     integration/zig/src/*_test.zig, while most Zig tests live in compilers/zig,
 *     packages/runar-zig, examples and conformance.
 *   - Every ci.yml line that carried a deferred-work marker was excluded, so a
 *     marker added to the workflow that runs the lint was never reported.
 *
 * Runs the real script in a scratch tree. Does not prove that the three Zig
 * patterns find every way to write a silent skip.
 */
import { afterAll, describe, expect, it } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

const REPO = resolve(__dirname, '..');
const LINT = 'scripts/lint-no-silent-skips.sh';
const CI = '.github/workflows/ci.yml';
// Assembled, so that this file does not carry the markers the lint looks for.
const MARKERS = ['TO' + 'DO', 'FIX' + 'ME'];

const made: string[] = [];
afterAll(() => {
  for (const d of made) rmSync(d, { recursive: true, force: true });
});

function lint(files: Record<string, string>): { status: number | null; out: string } {
  const repo = realpathSync(mkdtempSync(join(tmpdir(), 'f0292-')));
  made.push(repo);
  mkdirSync(join(repo, 'scripts'));
  copyFileSync(join(REPO, LINT), join(repo, LINT));
  writeFileSync(join(repo, 'scripts/audit-test-skips.py'), 'import sys\nsys.exit(0)\n');
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, rel)), { recursive: true });
    writeFileSync(join(repo, rel), body);
  }
  const r = spawnSync('bash', [join(repo, LINT)], { cwd: repo, encoding: 'utf8' });
  return { status: r.status, out: `${r.stdout}${r.stderr}` };
}

const zigTest = (line: string) => `test "t" {\n    ${line}\n}\n`;
const SKIP = zigTest('std.debug.print("no node, skipping test\\n", .{});');

describe('F-0292: the Zig silent-skip patterns cover every Zig test directory', () => {
  it.each([
    'integration/zig/src/a_test.zig',
    'integration/zig/src/helpers.zig',
    'compilers/zig/src/tests/a.zig',
    'compilers/zig/src/passes/emit.zig',
    'packages/runar-zig/src/a_test.zig',
    'examples/zig/p2pkh/P2PKH_test.zig',
    'examples/end2end-example/zig/a_test.zig',
    'conformance/sdk-output/tools/zig-sdk-tool/src/main.zig',
  ])('%s', (path) => {
    const r = lint({ [path]: SKIP });
    expect(r.out).toContain(path);
    expect(r.status).not.toBe(0);
    expect(lint({ [path]: zigTest('try run();') }).status).toBe(0);
  });

  it('all three patterns fire outside integration/zig', () => {
    for (const line of [
      'std.debug.print("skipping, no node\\n", .{});',
      'std.debug.print("Could not compile: {any}\\n", .{err});',
      'std.debug.print("spend unexpectedly succeeded\\n", .{});',
    ]) {
      const r = lint({ 'packages/runar-zig/src/a_test.zig': zigTest(line) });
      expect(r.status, line).not.toBe(0);
    }
  });

  it('every tracked Zig file is under a scanned root', () => {
    const roots = /^zig_roots=\( (.+) \)$/m.exec(readFileSync(join(REPO, LINT), 'utf8'))![1]!.split(' ');
    const zig = execFileSync('git', ['ls-files', '*.zig'], { cwd: REPO, encoding: 'utf8' }).split('\n').filter(Boolean);
    expect(zig.length).toBeGreaterThan(300);
    expect(zig.filter((f) => !roots.includes(f.split('/')[0]!))).toEqual([]);
  });

  it('skips the fetched dependencies and build output', () => {
    const r = lint({
      'packages/runar-zig/zig-pkg/bsvz/src/a_test.zig': SKIP,
      'compilers/zig/.zig-cache/o/a_test.zig': SKIP,
    });
    expect(r.status, r.out).toBe(0);
  });
});

describe('F-0292: ci.yml is not excluded from the marker rule', () => {
  const ci = readFileSync(join(REPO, CI), 'utf8');

  it('the real ci.yml is clean', () => {
    const r = lint({ [CI]: ci });
    expect(r.status, r.out).toBe(0);
  });

  it.each(MARKERS)('a %s comment added to it fails', (marker) => {
    const r = lint({ [CI]: `${ci}\n# ${marker}: finish this job\n` });
    expect(r.out).toContain('finish this job');
    expect(r.status).not.toBe(0);
  });

  it('only the exact job name line is exempt', () => {
    const name = `    name: Lint — no silent test skips, no active ${MARKERS[0]} markers`;
    expect(ci.split('\n')).toContain(name);
    expect(lint({ [CI]: `${name}\n` }).status).toBe(0);
    expect(lint({ [CI]: `${name} # ${MARKERS[0]}: rename\n` }).status).not.toBe(0);
    expect(lint({ '.github/workflows/other.yml': `${name}\n` }).status).not.toBe(0);
  });
});
