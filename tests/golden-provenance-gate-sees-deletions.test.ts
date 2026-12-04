/**
 * F-0123: the golden-provenance gate must see DELETED goldens.
 *
 * `gitChangedFiles` diffed with `--diff-filter=ACMRT`, on the theory that
 * "removing a golden is not a regeneration risk". It is one: every runner
 * golden read sits behind `existsSync`, so deleting `expected-ir.json` or
 * `expected-script.hex` silently turns that fixture's comparison rows VACUOUS
 * and the runner still exits 0. Renaming a golden away is the same hole
 * (the old path disappears). The gate exited 0 for both, saying "no
 * golden/vector files changed — nothing to justify".
 *
 * Each case builds a throwaway git repo with a committed golden on `main`,
 * then deletes / renames it on a branch and runs the real gate script with
 * `--root <repo> --base main`, i.e. the exact `--base` code path CI runs.
 *
 * What this proves:
 *   - a deleted golden fails the gate in `--base` mode and is named;
 *   - a golden renamed to a non-golden path fails the gate and is named;
 *   - a deletion is justified ONLY by an allowlist tombstone
 *     (`deleted: true`, no `sha256`, `review-status: "reviewed"`), and a
 *     tombstone whose path still exists, or that omits `review-status`, or
 *     that also carries a `sha256`, justifies nothing;
 *   - `--files` mode gives the same verdicts as `--base` mode.
 * What this does NOT prove:
 *   - that a deletion was the right call: like every allowlist entry, the
 *     tombstone records a reviewable sign-off, it does not verify one;
 *   - anything about the runner's `existsSync` vacuity itself (F-0113) or the
 *     wire-format gate's separate deletion handling.
 */

import { describe, it, expect, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const GATE = join(ROOT, 'conformance', 'scripts', 'check-golden-provenance.mjs');
const GOLDEN = 'conformance/tests/demo/expected-ir.json';
const ALLOWLIST = 'conformance/golden-provenance-allowlist.json';

const tmps: string[] = [];
afterAll(() => {
  for (const t of tmps) rmSync(t, { recursive: true, force: true });
});

// Drop inherited GIT_* variables (e.g. GIT_DIR / GIT_INDEX_FILE set by a git
// hook) so every git call below targets the scratch repo, never the real one.
const ENV = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')));

function git(repo: string, ...args: string[]): string {
  return execFileSync(
    'git',
    ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'commit.gpgsign=false', ...args],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], env: ENV },
  );
}

function write(repo: string, rel: string, body: string): void {
  const abs = join(repo, rel);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, body);
}

/** A repo whose `main` holds GOLDEN, checked out on branch `pr`. */
function repoWithGolden(): string {
  const repo = mkdtempSync(join(tmpdir(), 'golden-gate-deletion-'));
  tmps.push(repo);
  execFileSync('git', ['init', '-q', '-b', 'main', repo], { env: ENV });
  write(repo, GOLDEN, '{"contractName":"Demo"}\n');
  write(repo, ALLOWLIST, JSON.stringify({ entries: [] }));
  git(repo, 'add', '-A');
  git(repo, 'commit', '-q', '-m', 'base');
  git(repo, 'checkout', '-q', '-b', 'pr');
  return repo;
}

function setAllowlist(repo: string, entries: unknown[]): void {
  write(repo, ALLOWLIST, JSON.stringify({ entries }, null, 2));
}

function commitAll(repo: string): void {
  git(repo, 'add', '-A');
  git(repo, 'commit', '-q', '-m', 'pr');
}

function runGate(repo: string, args: string[]): { code: number; out: string } {
  try {
    const out = execFileSync('node', [GATE, '--root', repo, ...args], {
      cwd: repo,
      env: ENV,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { code: 0, out };
  } catch (e) {
    const err = e as { status?: number; stdout?: string; stderr?: string };
    return { code: err.status ?? -1, out: (err.stdout ?? '') + (err.stderr ?? '') };
  }
}

const TOMBSTONE = {
  path: GOLDEN,
  deleted: true,
  'verified-against': 'intentional-spec-change',
  reason: 'demo fixture retired; its rows are removed from the suite on purpose',
  reviewer: 'gh:reviewer',
  'review-status': 'reviewed',
};

describe('F-0123: the golden-provenance gate sees deleted goldens', () => {
  it('--base: a deleted golden with no justification FAILS and is named', () => {
    const repo = repoWithGolden();
    unlinkSync(join(repo, GOLDEN));
    commitAll(repo);
    const r = runGate(repo, ['--base', 'main']);
    expect(r.out).toContain(GOLDEN);
    expect(r.code).toBe(1);
  });

  it('--base: a golden renamed to a non-golden path FAILS and names the old path', () => {
    const repo = repoWithGolden();
    git(repo, 'mv', GOLDEN, 'conformance/tests/demo/old-ir.json.bak');
    commitAll(repo);
    const r = runGate(repo, ['--base', 'main']);
    expect(r.out).toContain(GOLDEN);
    expect(r.code).toBe(1);
  });

  it('--base: a deletion with a reviewed allowlist tombstone PASSES (control)', () => {
    const repo = repoWithGolden();
    unlinkSync(join(repo, GOLDEN));
    setAllowlist(repo, [TOMBSTONE]);
    commitAll(repo);
    const r = runGate(repo, ['--base', 'main']);
    expect(r.out).toContain(GOLDEN);
    expect(r.code).toBe(0);
  });

  it('--files: same verdicts as --base (unjustified fails, tombstone passes)', () => {
    const repo = repoWithGolden();
    unlinkSync(join(repo, GOLDEN));
    expect(runGate(repo, ['--files', GOLDEN]).code).toBe(1);
    setAllowlist(repo, [TOMBSTONE]);
    expect(runGate(repo, ['--files', GOLDEN]).code).toBe(0);
  });

  it('a tombstone justifies nothing while the golden still exists', () => {
    const repo = repoWithGolden();
    write(repo, GOLDEN, '{"contractName":"Demo","regenerated":true}\n');
    setAllowlist(repo, [TOMBSTONE]);
    commitAll(repo);
    const r = runGate(repo, ['--base', 'main']);
    expect(r.out).toContain(GOLDEN);
    expect(r.code).toBe(1);
  });

  it('a tombstone without review-status: "reviewed" is rejected', () => {
    const repo = repoWithGolden();
    unlinkSync(join(repo, GOLDEN));
    const { ['review-status']: _omit, ...unreviewed } = TOMBSTONE;
    setAllowlist(repo, [unreviewed]);
    commitAll(repo);
    expect(runGate(repo, ['--base', 'main']).code).toBe(1);
  });

  it('a tombstone that also carries a sha256 is rejected (ambiguous entry)', () => {
    const repo = repoWithGolden();
    unlinkSync(join(repo, GOLDEN));
    setAllowlist(repo, [{ ...TOMBSTONE, sha256: 'a'.repeat(64) }]);
    commitAll(repo);
    expect(runGate(repo, ['--base', 'main']).code).toBe(1);
  });
});
