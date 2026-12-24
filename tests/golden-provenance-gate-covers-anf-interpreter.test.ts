/**
 * F-0124: the golden-provenance gate must guard EVERY
 * `conformance/anf-interpreter/expected*` golden family, not only
 * `expected-strict/`.
 *
 * `GOLDEN_MATCHERS` registered `conformance/anf-interpreter/expected-strict/`
 * alone. The lenient `expected/` goldens (39 files) and the
 * `expected-real-crypto/` goldens (3 files) are stamped by the same TS
 * reference interpreter and replayed by every per-tier driver, and the
 * wire-format gate already treats `conformance/anf-interpreter/expected*\/*.json`
 * as a strong byte-artifact pin. Yet a PR could rewrite any of them with no
 * provenance entry: the gate answered "no golden/vector files changed" and
 * exited 0.
 *
 * Part 1 builds a throwaway git repo with goldens committed on `main`, edits
 * them on a branch, and runs the real gate script with `--root <repo> --base
 * main` (the CI code path) and with `--files --json`.
 *
 * Part 2 pins the matcher list against the REAL tree: every tracked file under
 * `conformance/anf-interpreter/expected*\/` must be classified as a golden, and
 * each of the three families must be present, so dropping or narrowing the
 * matcher later turns this test red.
 *
 * What this proves:
 *   - an edit to an `expected/` or `expected-real-crypto/` golden with no
 *     justification fails the gate and is named;
 *   - `checkProvenance` counts such a path as a golden change;
 *   - every tracked `anf-interpreter/expected*` file is guarded today, and the
 *     inputs/programs/drivers beside them are not.
 * What this does NOT prove:
 *   - that the existing 42 newly-guarded goldens are correct: registration
 *     only makes FUTURE changes to them reviewable; their current bytes carry
 *     no allowlist entry and were never independently verified;
 *   - anything about the cross-interpreter tests creating missing goldens on
 *     their own (a separate item), or about the wire-format gate's handling
 *     of reformatted JSON pins.
 */

import { describe, it, expect, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const GATE = join(ROOT, 'conformance', 'scripts', 'check-golden-provenance.mjs');
const ALLOWLIST = 'conformance/golden-provenance-allowlist.json';
const LENIENT = 'conformance/anf-interpreter/expected/stateful-counter-increment.json';
const REAL_CRYPTO = 'conformance/anf-interpreter/expected-real-crypto/real-crypto-p2pkh-pass.json';
const STRICT = 'conformance/anf-interpreter/expected-strict/stateful-counter-increment.json';

const tmps: string[] = [];
afterAll(() => {
  for (const t of tmps) rmSync(t, { recursive: true, force: true });
});

// Drop inherited GIT_* variables so every git call targets the scratch repo.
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

function runGate(cwd: string, args: string[]): { code: number; out: string } {
  try {
    const out = execFileSync('node', [GATE, ...args], {
      cwd,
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

/** A repo whose `main` holds the three goldens, checked out on branch `pr`. */
function repoWithGoldens(): string {
  const repo = mkdtempSync(join(tmpdir(), 'golden-gate-anf-'));
  tmps.push(repo);
  execFileSync('git', ['init', '-q', '-b', 'main', repo], { env: ENV });
  for (const g of [LENIENT, REAL_CRYPTO, STRICT]) write(repo, g, '{"result":"ok"}\n');
  write(repo, ALLOWLIST, JSON.stringify({ entries: [] }));
  git(repo, 'add', '-A');
  git(repo, 'commit', '-q', '-m', 'base');
  git(repo, 'checkout', '-q', '-b', 'pr');
  return repo;
}

describe('F-0124: the gate guards every anf-interpreter/expected* family', () => {
  it('--base: rewriting expected/ and expected-real-crypto/ goldens with no entry FAILS and names both', () => {
    const repo = repoWithGoldens();
    // A plausible silent re-stamp: the golden now says the spend fails.
    write(repo, LENIENT, '{"result":"fail"}\n');
    write(repo, REAL_CRYPTO, '{"result":"fail"}\n');
    git(repo, 'add', '-A');
    git(repo, 'commit', '-q', '-m', 'restamp');
    const r = runGate(repo, ['--root', repo, '--base', 'main']);
    expect(r.out).toContain(LENIENT);
    expect(r.out).toContain(REAL_CRYPTO);
    expect(r.code).toBe(1);
  });

  it('--files --json: an expected/ path is counted as exactly one golden change', () => {
    const repo = repoWithGoldens();
    const r = runGate(repo, ['--root', repo, '--json', '--files', LENIENT]);
    const res = JSON.parse(r.out) as { goldenChanges: string[]; unjustified: unknown[] };
    expect(res.goldenChanges).toEqual([LENIENT]);
    expect(res.unjustified).toHaveLength(1);
    expect(r.code).toBe(1);
  });

  it('every tracked anf-interpreter/expected* file in the real tree is classified as a golden', () => {
    const tracked = execFileSync('git', ['-C', ROOT, 'ls-files', 'conformance/anf-interpreter'], {
      encoding: 'utf8',
      env: ENV,
    })
      .split('\n')
      .filter(Boolean);
    const goldens = tracked.filter((p) => /^conformance\/anf-interpreter\/expected[^/]*\//.test(p));
    const others = tracked.filter((p) => !goldens.includes(p));

    // The families the title names must exist, so an empty match cannot pass.
    const families = new Set(goldens.map((p) => p.split('/')[2]));
    expect([...families].sort()).toEqual(['expected', 'expected-real-crypto', 'expected-strict']);

    const r = runGate(ROOT, ['--root', ROOT, '--json', '--files', [...goldens, ...others].join(',')]);
    const res = JSON.parse(r.out) as { goldenChanges: string[] };
    expect(res.goldenChanges).toEqual([...goldens].sort());
  });
});
