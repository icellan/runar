/**
 * F-0833 (CL-BUG-208): the wire gate defaulted its root to `process.cwd()`.
 * `git diff` returns repo-root-relative paths, but `pinContent` read the
 * "after" content from `join(root, path)`. Run from a subdirectory (or with
 * `--root <repo>/conformance`) that file did not exist, `after` was null, and
 * `pinDiffIsMaterial(before, null)` is true, and the witness's kind could not be
 * read either, so a witness edit that DID move the evidence was judged wrongly:
 * the honest edit failed the gate from a subdirectory (a false alarm; the
 * note-only edit stays a failure by accident of fail-closed kind handling).
 * (check-golden-provenance.mjs fixed the same bug with
 * `git rev-parse --show-toplevel`.)
 *
 * The gate now resolves its root to the repository top level, from `--root` or
 * from cwd; outside a git work tree the given root is used as is.
 *
 * Proves: over a throwaway repo, a wire change plus a note-only witness edit
 * exits 1 whether the CLI runs from the top level, from a subdirectory by cwd,
 * or with `--root` pointing at a subdirectory; and the honest edit (witness
 * evidence moved) exits 0 from the subdirectory (with `--root` too) exactly as
 * from the top level. The honest-edit cases are the ones that fail without the
 * fix.
 * Does not prove: behaviour in a worktree whose .git is a file other than the
 * common layouts (git's own toplevel answer is trusted).
 */
import { describe, it, expect, afterAll } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

const REPO_ROOT = resolve(__dirname, '../../..');
const SCRIPT = resolve(__dirname, '../wire-format-pr-audit.ts');
const TSX = resolve(__dirname, '../../node_modules/.bin/tsx');
const WITNESS_REL = 'conformance/witnesses/real-crypto/stateful-counter.json';
const WITNESS_BEFORE = readFileSync(join(REPO_ROOT, WITNESS_REL), 'utf8');
const WITNESS_NOTE_ONLY = WITNESS_BEFORE.replace('"note": "count 5->6"', '"note": "count 5->6 (increment path)"');
const WITNESS_STATE_MOVED = WITNESS_BEFORE.replace('"count": "6n"', '"count": "7n"');

const made: string[] = [];
afterAll(() => {
  for (const d of made) rmSync(d, { recursive: true, force: true });
});

function makeRepo(witnessAfter: string): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'f0833-')));
  made.push(root);
  const git = (...a: string[]) => execFileSync('git', ['-C', root, ...a], { encoding: 'utf8' });
  const write = (rel: string, body: string) => {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), body);
  };
  git('init', '-q', '-b', 'main');
  git('config', 'user.email', 'gate@example.invalid');
  git('config', 'user.name', 'gate');
  git('config', 'commit.gpgsign', 'false');
  write('packages/runar-sdk/src/state.ts', 'export const width = 8;\n');
  write(WITNESS_REL, WITNESS_BEFORE);
  git('add', '-A');
  git('commit', '-q', '--no-verify', '-m', 'base');
  write('packages/runar-sdk/src/state.ts', 'export const width = 9;\n');
  write(WITNESS_REL, witnessAfter);
  git('add', '-A');
  git('commit', '-q', '--no-verify', '-m', 'wire change + witness touch');
  return root;
}

function gate(cwd: string, extra: string[] = []): { status: number | null; out: string } {
  const r = spawnSync(TSX, [SCRIPT, '--base', 'HEAD~1', ...extra], { cwd, encoding: 'utf8' });
  return { status: r.status, out: `${r.stdout}${r.stderr}` };
}

describe('F-0833: the wire gate resolves its root to the repository top level', () => {
  it('control: from the top level, a note-only witness edit does not launder a wire change', () => {
    const r = gate(makeRepo(WITNESS_NOTE_ONLY));
    // (makeRepo is cheap; each case gets its own)
    expect(r.status, r.out).toBe(1);
    expect(r.out).toContain('MUST-MOVE-A-GOLDEN GATE FAILED');
  });

  it('from a subdirectory (cwd), the same edit still fails the gate', () => {
    const root = makeRepo(WITNESS_NOTE_ONLY);
    const r = gate(join(root, 'conformance'));
    expect(r.status, `the gate was laundered from a subdirectory:\n${r.out}`).toBe(1);
    expect(r.out).toContain('MUST-MOVE-A-GOLDEN GATE FAILED');
  });

  it('with --root <repo>/conformance, the same edit still fails the gate', () => {
    const root = makeRepo(WITNESS_NOTE_ONLY);
    const r = gate(root, ['--root', join(root, 'conformance')]);
    expect(r.status, `the gate was laundered via --root:\n${r.out}`).toBe(1);
    expect(r.out).toContain('MUST-MOVE-A-GOLDEN GATE FAILED');
  });

  it('from a subdirectory, the honest edit (witness evidence moved) passes', () => {
    const root = makeRepo(WITNESS_STATE_MOVED);
    const r = gate(join(root, 'conformance'));
    expect(r.status, r.out).toBe(0);
  });

  it('with --root <repo>/conformance, the honest edit passes', () => {
    const root = makeRepo(WITNESS_STATE_MOVED);
    const r = gate(root, ['--root', join(root, 'conformance')]);
    expect(r.status, r.out).toBe(0);
  });

  it('control: from the top level, the honest edit passes', () => {
    const root = makeRepo(WITNESS_STATE_MOVED);
    expect(gate(root).status).toBe(0);
  });
});
